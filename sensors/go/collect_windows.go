//go:build windows

// Windows collection shells out to netstat and tasklist. Both ship with the
// OS, which keeps this build dependency-free; an unreadable process name
// degrades to "unknown" rather than dropping the socket.

package main

import (
	"encoding/csv"
	"os/exec"
	"strconv"
	"strings"
)

func socketBindings() []ProcessBinding {
	out, err := exec.Command("netstat", "-ano").Output()
	if err != nil {
		return []ProcessBinding{}
	}
	names := processNames()
	bindings := []ProcessBinding{}

	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		protocol := strings.ToLower(fields[0])
		if protocol != "tcp" && protocol != "udp" {
			continue
		}
		localIP, localPort, ok := splitHostPort(fields[1])
		if !ok {
			continue
		}
		remoteIP, remotePort, ok := splitHostPort(fields[2])
		if !ok || remotePort == 0 {
			continue // listener, not a conversation
		}
		// TCP rows carry a state column before the PID; UDP rows do not.
		pid, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			continue
		}
		name := names[pid]
		if name == "" {
			name = "unknown"
		}
		bindings = append(bindings, ProcessBinding{
			PID:        pid,
			Process:    name,
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			Protocol:   protocol,
		})
	}
	return bindings
}

func processNames() map[int]string {
	out, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		return map[int]string{}
	}
	reader := csv.NewReader(strings.NewReader(string(out)))
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		return map[int]string{}
	}
	names := map[int]string{}
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(row[1])); err == nil {
			names[pid] = row[0]
		}
	}
	return names
}

// splitHostPort handles both 10.0.4.10:443 and [::1]:443.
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
	out, err := exec.Command("arp", "-a").Output()
	if err != nil {
		return map[string]string{}
	}
	return parseARPOutput(string(out))
}
