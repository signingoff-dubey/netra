// Wire contract shared by every NETRA sensor build.
//
// This mirrors netra/core/models.py exactly. A change to either side is a
// contract version bump, and tests/test_sensor_conformance.py enforces the
// match. Field names and JSON shape are not negotiable here.

package main

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// ContractVersion must equal WIRE_CONTRACT_VERSION in netra/core/models.py.
const ContractVersion = "1.1.0"

// Implementation identifies this build in every report it sends.
const Implementation = "go"

// ProcessBinding is one process-owned socket: the join between a connection on
// the wire and the program that opened it.
type ProcessBinding struct {
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Protocol   string `json:"protocol"`
}

// key identifies a socket across polls, so a socket that disappears can be
// reported as recently closed rather than silently dropped.
func (b ProcessBinding) key() string {
	return b.Protocol + "|" + b.LocalIP + "|" + itoa(b.LocalPort) + "|" +
		b.RemoteIP + "|" + itoa(b.RemotePort)
}

// EndpointReport is host truth: what this machine says about itself.
type EndpointReport struct {
	ContractVersion string            `json:"contract_version"`
	AgentID         string            `json:"agent_id"`
	Implementation  string            `json:"implementation"`
	Hostname        string            `json:"hostname"`
	MAC             string            `json:"mac"`
	IP              string            `json:"ip"`
	ReportedAt      float64           `json:"reported_at"`
	Bindings        []ProcessBinding  `json:"bindings"`
	RecentBindings  []ProcessBinding  `json:"recent_bindings"`
	ARPTable        map[string]string `json:"arp_table"`
	DHCPLease       map[string]any    `json:"dhcp_lease"`
	User            *string           `json:"user"`
}

// newAgentID matches the reference build's id format: a short random suffix,
// stable for the lifetime of the process.
func newAgentID() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "agent-000000000000"
	}
	return "agent-" + hex.EncodeToString(buf)
}

// nowSeconds is wall-clock seconds with a fraction. The orchestrator stamps
// every stage against this, so it must never be an integer count.
func nowSeconds() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
