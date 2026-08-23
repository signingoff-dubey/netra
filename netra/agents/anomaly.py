"""Anomaly agent -- per-MAC behavioural baselining and deviation scoring.

Two passes, deliberately simple and explainable:

* **z-score** against the per-MAC baseline built from benign synthetic traffic.
  Cheap enough to sit on the fast path inside the 1s kill budget.
* **isolation forest** over the same feature vector, fitted once the baseline
  has enough samples, as a second opinion.

The output is a score *plus the features that produced it* -- that explanation is
what the LLM tiers reason over, so it has to be legible, not just numeric.

Two details matter for correctness, both learned the hard way:

1. A flow is scored repeatedly as its byte count grows. If the baseline only
   ever learns from the first observation of a flow, every later observation of
   an ordinary flow looks like a spike. During ``learning`` mode the baseline
   therefore observes every sample, and it always keys on transfer *rate* as
   well as total volume.
2. Beaconing is regularity of contact with **one destination**, not of a host's
   flow starts in general -- a busy workstation starts flows constantly.
"""

from __future__ import annotations

import asyncio
import logging
import math
import statistics
from collections import defaultdict, deque
from typing import Any, Optional

from ..core.bus import MessageBus, Topics
from ..core.models import AnomalyScore, FlowEvent, Severity, now

log = logging.getLogger("netra.anomaly")

MIN_BASELINE_SAMPLES = 40
FEATURES = ("bytes_out", "rate_bps", "dest_entropy", "new_dest_rate", "beacon_regularity")

# Ports that appear in ordinary business traffic.
BENIGN_PORTS = {443, 80, 445, 3306, 53, 22}

# Fan-out: a burst of distinct new destinations from one identity is a scan,
# even though each individual flow is tiny and unremarkable.
FANOUT_WINDOW_S = 4.0
FANOUT_THRESHOLD = 8

# Beaconing thresholds: enough contacts, human-implausible regularity.
BEACON_MIN_CONTACTS = 5
BEACON_MAX_CV = 0.18
BEACON_MIN_GAP_S = 0.08


class HostBaseline:
    """Rolling behavioural baseline for a single MAC."""

    def __init__(self, window: int = 600) -> None:
        self.samples: dict[str, deque] = {f: deque(maxlen=window) for f in FEATURES}
        self.destinations: set[str] = set()
        self.dest_counts: dict[str, int] = defaultdict(int)
        self.dest_starts: dict[str, deque] = defaultdict(lambda: deque(maxlen=24))
        self.recent_new_dests: deque = deque(maxlen=200)  # (dst_ip, at)
        self.seen_flows: set[str] = set()
        self.total_flows = 0

    def observe(self, features: dict[str, float], flow: FlowEvent) -> None:
        for name, value in features.items():
            if name in self.samples:
                self.samples[name].append(value)
        self.destinations.add(flow.dst_ip)
        if flow.flow_id not in self.seen_flows:
            self.seen_flows.add(flow.flow_id)
            self.dest_counts[flow.dst_ip] += 1
            self.dest_starts[flow.dst_ip].append(flow.started_at)
            self.total_flows += 1

    def note_new_destination(self, dst_ip: str, at: float) -> None:
        if all(d != dst_ip for d, _ in self.recent_new_dests):
            self.recent_new_dests.append((dst_ip, at))

    def fanout(self, at: float) -> int:
        """Distinct never-before-seen destinations contacted in the window."""
        cutoff = at - FANOUT_WINDOW_S
        return sum(1 for _, seen in self.recent_new_dests if seen >= cutoff)

    def note_contact(self, flow: FlowEvent) -> None:
        """Record contact timing even for flows we refuse to learn from."""
        if flow.flow_id not in self.seen_flows:
            self.seen_flows.add(flow.flow_id)
            self.dest_starts[flow.dst_ip].append(flow.started_at)

    @property
    def ready(self) -> bool:
        return self.total_flows >= MIN_BASELINE_SAMPLES

    def z(self, name: str, value: float) -> float:
        series = self.samples.get(name)
        if not series or len(series) < 10:
            return 0.0
        mean = statistics.fmean(series)
        stdev = statistics.pstdev(series)
        if stdev < 1e-9:
            if abs(value - mean) < 1e-9:
                return 0.0
            # Flat baseline: express deviation as a ratio, capped so a constant
            # feature cannot dominate the score.
            return min(6.0, abs(value - mean) / max(abs(mean), 1.0))
        return (value - mean) / stdev

    def beacon_regularity(self, dst_ip: str) -> float:
        """0..1 -- how metronome-regular contact with this destination is."""
        starts = list(self.dest_starts.get(dst_ip, ()))
        if len(starts) < BEACON_MIN_CONTACTS:
            return 0.0
        gaps = [b - a for a, b in zip(starts, starts[1:]) if b - a > BEACON_MIN_GAP_S]
        if len(gaps) < BEACON_MIN_CONTACTS - 1:
            return 0.0
        mean_gap = statistics.fmean(gaps)
        if mean_gap <= 0:
            return 0.0
        cv = statistics.pstdev(gaps) / mean_gap
        if cv > BEACON_MAX_CV:
            return 0.0
        return round(1.0 - (cv / BEACON_MAX_CV), 3)


class AnomalyAgent:
    """Scores flows against the baseline of the identity that produced them."""

    def __init__(self, bus: MessageBus, hour_of_day: Optional[int] = None) -> None:
        self.bus = bus
        self.baselines: dict[str, HostBaseline] = defaultdict(HostBaseline)
        self.global_baseline = HostBaseline(window=6000)
        self.running = False
        self.scored = 0
        # In learning mode every sample trains the baseline. Outside it, only
        # flows that already look benign do -- an attack must not be able to
        # teach NETRA that it is normal.
        self.learning = False
        self._forest = None
        self._forest_rows = 0
        self._hour_override = hour_of_day

    # --------------------------------------------------------------- features

    def features_for(self, flow: FlowEvent, baseline: HostBaseline) -> dict[str, float]:
        duration = max(0.05, (flow.observed_at or now()) - flow.started_at)
        counts = list(baseline.dest_counts.values())
        total = sum(counts) or 1
        entropy = -sum((c / total) * math.log2(c / total) for c in counts) if counts else 0.0
        hour = self._hour_override if self._hour_override is not None else _hour_now()

        observed = flow.observed_at or now()
        if flow.dst_ip not in baseline.destinations:
            baseline.note_new_destination(flow.dst_ip, observed)

        return {
            "bytes_out": float(flow.bytes_out),
            "rate_bps": float(flow.bytes_out) / duration,
            "dest_entropy": float(entropy),
            "new_dest_rate": 0.0 if flow.dst_ip in baseline.destinations else 1.0,
            "beacon_regularity": baseline.beacon_regularity(flow.dst_ip),
            "off_hours": 1.0 if (hour < 7 or hour >= 20) else 0.0,
            "unusual_port": 0.0 if flow.dst_port in BENIGN_PORTS else 1.0,
            "fanout": float(baseline.fanout(observed)),
            "known_dests": float(len(baseline.destinations)),
            "duration_s": duration,
        }

    # ------------------------------------------------------------------ score

    def score_flow(self, flow: FlowEvent, mac: Optional[str]) -> AnomalyScore:
        baseline = self.baselines[mac] if mac else self.global_baseline
        features = self.features_for(flow, baseline)
        reasons: list[str] = []
        score = 0.0

        z_bytes = baseline.z("bytes_out", features["bytes_out"])
        z_rate = baseline.z("rate_bps", features["rate_bps"])

        if z_bytes > 6:
            contribution = min(0.5, 0.08 * z_bytes)
            score += contribution
            reasons.append(
                f"transfer volume {int(features['bytes_out']):,}B is {z_bytes:.1f} sigma above "
                f"this identity's baseline"
            )
        if z_rate > 6:
            contribution = min(0.35, 0.06 * z_rate)
            score += contribution
            reasons.append(
                f"transfer rate {features['rate_bps'] / 1_000_000:.1f}MB/s is {z_rate:.1f} sigma "
                f"above baseline"
            )

        if baseline.ready and features["new_dest_rate"] > 0:
            score += 0.15
            reasons.append(f"destination {flow.dst_ip} never contacted by this identity before")

        if baseline.ready and features["unusual_port"] > 0:
            score += 0.15
            reasons.append(f"destination port {flow.dst_port} is outside this network's profile")

        if features["beacon_regularity"] >= 0.5:
            score += 0.3
            reasons.append(
                f"contact with {flow.dst_ip} repeats at machine-regular intervals "
                f"(regularity {features['beacon_regularity']:.2f}) -- beaconing"
            )

        if baseline.ready and features["fanout"] >= FANOUT_THRESHOLD:
            score += 0.45
            reasons.append(
                f"{int(features['fanout'])} distinct new destinations contacted in "
                f"{FANOUT_WINDOW_S:.0f}s -- scanning behaviour, not user traffic"
            )

        z_entropy = baseline.z("dest_entropy", features["dest_entropy"])
        if z_entropy > 3:
            score += 0.1
            reasons.append(f"destination spread {z_entropy:.1f} sigma above baseline")

        # Off-hours is context, not evidence: it sharpens an existing signal and
        # never creates one on its own.
        if features["off_hours"] > 0 and score > 0.2:
            score += 0.1
            reasons.append("and this is happening outside working hours")

        if self._forest is not None and baseline.ready and score > 0.15:
            forest_score = self._forest_score(features)
            if forest_score > 0:
                score += forest_score
                reasons.append(f"isolation forest agrees this flow is an outlier ({forest_score:.2f})")

        if not baseline.ready:
            # An unbaselined identity cannot be judged confidently. Say so
            # rather than inventing certainty.
            score *= 0.5
            if score > 0:
                reasons.append(
                    f"baseline incomplete for this identity "
                    f"({baseline.total_flows}/{MIN_BASELINE_SAMPLES} flows) -- score damped"
                )

        score = max(0.0, min(1.0, score))
        if not reasons:
            reasons.append("within baseline for this identity")

        if self.learning or score < 0.25:
            baseline.observe(features, flow)
            self.global_baseline.observe(features, flow)
        else:
            baseline.note_contact(flow)

        self.scored += 1
        return AnomalyScore(
            mac=mac,
            flow_id=flow.flow_id,
            score=score,
            severity=_severity_for(score),
            features=features,
            reasons=reasons,
            baseline_ready=baseline.ready,
        )

    def _forest_score(self, features: dict[str, float]) -> float:
        try:
            import numpy as np

            row = np.array([[features[f] for f in FEATURES]])
            return 0.15 if float(self._forest.decision_function(row)[0]) < 0 else 0.0
        except Exception:  # a broken model must never block detection
            log.debug("isolation forest scoring failed", exc_info=True)
            return 0.0

    def fit_forest(self) -> bool:
        """Fit the isolation forest on the accumulated benign baseline."""
        rows = []
        for baseline in list(self.baselines.values()):
            series = [baseline.samples[f] for f in FEATURES]
            if not all(series):
                continue
            length = min(len(s) for s in series)
            if length < 10:
                continue
            columns = [list(s) for s in series]
            rows.extend([[col[i] for col in columns] for i in range(length)])
        if len(rows) < MIN_BASELINE_SAMPLES:
            log.info("isolation forest not fitted: only %d baseline rows", len(rows))
            return False
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest

            self._forest = IsolationForest(
                n_estimators=100, contamination=0.01, random_state=1337
            ).fit(np.array(rows))
            self._forest_rows = len(rows)
            log.info("isolation forest fitted on %d baseline rows", len(rows))
            return True
        except Exception:
            log.exception("isolation forest fit failed -- z-score scoring continues")
            return False

    # -------------------------------------------------------------------- run

    async def run(self) -> None:
        self.running = True
        q = self.bus.subscribe(Topics.CORRELATED)
        while self.running:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            flow = FlowEvent(**msg["flow"])
            score = self.score_flow(flow, msg.get("mac"))
            await self.bus.publish(
                Topics.SCORED,
                {
                    "flow": flow.to_dict(),
                    "mac": msg.get("mac"),
                    "identity": msg.get("identity", {}),
                    "unattributed_reason": msg.get("unattributed_reason"),
                    "method": msg.get("method"),
                    "score": {
                        "score": score.score,
                        "severity": score.severity.value,
                        "features": score.features,
                        "reasons": score.reasons,
                        "baseline_ready": score.baseline_ready,
                    },
                },
            )

    def stop(self) -> None:
        self.running = False

    def stats(self) -> dict[str, Any]:
        return {
            "scored": self.scored,
            "baselined_identities": sum(1 for b in self.baselines.values() if b.ready),
            "tracked_identities": len(self.baselines),
            "forest_fitted": self._forest is not None,
            "forest_rows": self._forest_rows,
            "learning": self.learning,
        }


def _severity_for(score: float) -> Severity:
    if score >= 0.85:
        return Severity.CRITICAL
    if score >= 0.65:
        return Severity.HIGH
    if score >= 0.45:
        return Severity.MEDIUM
    if score >= 0.25:
        return Severity.LOW
    return Severity.INFO


def _hour_now() -> int:
    import datetime

    return datetime.datetime.now().hour
