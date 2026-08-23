// Platform-independent collection: identity, ARP normalisation, and the
// recently-closed socket window.

package main

import (
	"net"
	"os"
	"os/user"
	"regexp"
	"strings"
	"sync"
	"time"
)

// recentWindow matches RECENT_SOCKET_WINDOW_S in netra/agents/endpoint.py.
// Without it, a connection severed in milliseconds is indistinguishable from
// one the agent is hiding -- which is exactly the tamper signal the
// correlation agent looks for.
const recentWindow = 3 * time.Second

var macPattern = regexp.MustCompile(`([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}`)
var ipPattern = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

// Collector holds the state a single report cannot carry on its own.
type Collector struct {
	agentID string

	mu       sync.Mutex
	previous map[string]ProcessBinding
	closed   map[string]closedSocket
}

type closedSocket struct {
	binding ProcessBinding
	at      time.Time
}

func NewCollector() *Collector {
	return &Collector{agentID: newAgentID(), closed: map[string]closedSocket{}}
}

// Collect builds one report of current host truth.
func (c *Collector) Collect() EndpointReport {
	mac, ip := primaryInterface()
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	bindings := socketBindings()
	recent := c.trackClosed(bindings)

	var owner *string
	if u, err := user.Current(); err == nil {
		name := u.Username
		owner = &name
	}

	return EndpointReport{
		ContractVersion: ContractVersion,
		AgentID:         c.agentID,
		Implementation:  Implementation,
		Hostname:        hostname,
		MAC:             mac,
		IP:              ip,
		ReportedAt:      nowSeconds(),
		Bindings:        bindings,
		RecentBindings:  recent,
		ARPTable:        arpTable(),
		DHCPLease:       nil,
		User:            owner,
	}
}

// trackClosed diffs this poll against the last one and returns the sockets that
// went away inside the retention window.
func (c *Collector) trackClosed(current []ProcessBinding) []ProcessBinding {
	c.mu.Lock()
	defer c.mu.Unlock()

	live := make(map[string]ProcessBinding, len(current))
	for _, b := range current {
		live[b.key()] = b
	}

	now := time.Now()
	for key, entry := range c.closed {
		// A socket that came back is live again, and an old one ages out.
		if _, back := live[key]; back || now.Sub(entry.at) > recentWindow {
			delete(c.closed, key)
		}
	}

	if c.previous != nil {
		for key, b := range c.previous {
			if _, still := live[key]; !still {
				if _, known := c.closed[key]; !known {
					c.closed[key] = closedSocket{binding: b, at: now}
				}
			}
		}
	}
	c.previous = live

	recent := make([]ProcessBinding, 0, len(c.closed))
	for _, entry := range c.closed {
		recent = append(recent, entry.binding)
	}
	return recent
}

// primaryInterface returns the MAC and IPv4 of the first up, non-loopback
// interface that has both. MAC is the primary identity key, so a report
// without one is useless to the correlation agent.
func primaryInterface() (string, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "00:00:00:00:00:00", "127.0.0.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		mac := normalizeMAC(iface.HardwareAddr.String())
		if mac == "" {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil || ipNet.IP.IsLoopback() {
				continue
			}
			return mac, ipNet.IP.String()
		}
	}
	return "00:00:00:00:00:00", "127.0.0.1"
}

func normalizeMAC(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.ReplaceAll(raw, "-", ":")
	if len(strings.Split(raw, ":")) != 6 {
		return ""
	}
	return raw
}

// parseARPOutput pulls ip -> mac pairs out of platform `arp` output. Best
// effort by design: an empty table is a degraded report, never a failed one.
func parseARPOutput(out string) map[string]string {
	table := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		ip := ipPattern.FindString(line)
		mac := macPattern.FindString(line)
		if ip == "" || mac == "" {
			continue
		}
		if normalized := normalizeMAC(mac); normalized != "" {
			table[ip] = normalized
		}
	}
	return table
}
