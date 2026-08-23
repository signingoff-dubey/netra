//go:build !linux && !windows

// Fallback collection for macOS and the BSDs: lsof for process-owned sockets,
// arp for the neighbour table. Both are best effort -- a report with no
// bindings is still a valid report, and the tap agent sees the wire regardless.

package main

import (
	"os/exec"
	"strconv"
	"strings"
)

func socketBindings() []ProcessBinding {
	out, err := exec.Command("lsof", "-i", "-n", "-P", "-F", "pcnPT").Output()
	if err != nil {
		return []ProcessBinding{}
	}

	bindings := []ProcessBinding{}
	var pid int
	var process, protocol string

	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 2 {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(value)
			process = "unknown"
		case 'c':
			process = value
		case 'P':
			protocol = strings.ToLower(value)
		case 'n':
			local, remote, ok := strings.Cut(value, "->")
			if !ok {
				continue // listener, not a conversation
			}
			localIP, localPort, ok := splitHostPort(local)
			if !ok {
				continue
			}
			remoteIP, remotePort, ok := splitHostPort(remote)
			if !ok {
				continue
			}
			if protocol != "tcp" && protocol != "udp" {
				protocol = "tcp"
			}
			bindings = append(bindings, ProcessBinding{
				PID:        pid,
				Process:    process,
				LocalIP:    localIP,
				LocalPort:  localPort,
				RemoteIP:   remoteIP,
				RemotePort: remotePort,
				Protocol:   protocol,
			})
		}
	}
	return bindings
}

func splitHostPort(addr string) (string, int, bool) {
	cut := strings.LastIndex(addr, ":")
	if cut < 0 {
		return "", 0, false
	}
	host := strings.Trim(addr[:cut], "[]")
	port, err := strconv.Atoi(addr[cut+1:])
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

func arpTable() map[string]string {
	out, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return map[string]string{}
	}
	return parseARPOutput(string(out))
}
