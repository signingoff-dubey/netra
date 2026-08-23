//go:build linux

// Linux collection reads /proc directly: no privileges are needed for this
// process's own sockets, and running as root simply widens what is visible.

package main

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func socketBindings() []ProcessBinding {
	owners := inodeOwners()
	bindings := []ProcessBinding{}
	for _, spec := range []struct {
		path     string
		protocol string
	}{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp"},
	} {
		bindings = append(bindings, parseProcNet(spec.path, spec.protocol, owners)...)
	}
	return bindings
}

// procOwner is the process behind a socket inode.
type procOwner struct {
	pid  int
	name string
}

// inodeOwners maps socket inodes to the process holding them, by walking every
// readable /proc/<pid>/fd. Processes we cannot read are skipped, and their
// sockets are reported with pid 0 rather than dropped.
func inodeOwners() map[string]procOwner {
	owners := map[string]procOwner{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", entry.Name(), "fd"))
		if err != nil {
			continue
		}
		name := processName(entry.Name())
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", entry.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			owners[inode] = procOwner{pid: pid, name: name}
		}
	}
	return owners
}

func processName(pid string) string {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "comm"))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func parseProcNet(path, protocol string, owners map[string]procOwner) []ProcessBinding {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) < 2 {
		return nil
	}

	bindings := []ProcessBinding{}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		localIP, localPort, ok := parseHexAddr(fields[1])
		if !ok {
			continue
		}
		remoteIP, remotePort, ok := parseHexAddr(fields[2])
		if !ok || remotePort == 0 {
			continue // no peer: a listener, not a conversation
		}
		owner := owners[fields[9]]
		name := owner.name
		if name == "" {
			name = "unknown"
		}
		bindings = append(bindings, ProcessBinding{
			PID:        owner.pid,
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

// parseHexAddr decodes the little-endian hex address:port pairs /proc/net uses,
// for both IPv4 (8 hex chars) and IPv6 (32).
func parseHexAddr(field string) (string, int, bool) {
	parts := strings.Split(field, ":")
	if len(parts) != 2 {
		return "", 0, false
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, false
	}

	switch len(raw) {
	case 4:
		return strconv.Itoa(int(raw[3])) + "." + strconv.Itoa(int(raw[2])) + "." +
			strconv.Itoa(int(raw[1])) + "." + strconv.Itoa(int(raw[0])), int(port), true
	case 16:
		// Each 4-byte group is little-endian; reverse within groups, then format.
		out := make([]byte, 16)
		for group := 0; group < 4; group++ {
			for i := 0; i < 4; i++ {
				out[group*4+i] = raw[group*4+3-i]
			}
		}
		segments := make([]string, 0, 8)
		for i := 0; i < 16; i += 2 {
			segments = append(segments, hex.EncodeToString(out[i:i+2]))
		}
		return strings.Join(segments, ":"), int(port), true
	}
	return "", 0, false
}

func arpTable() map[string]string {
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		table := map[string]string{}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines[min(1, len(lines)):] {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			if mac := normalizeMAC(fields[3]); mac != "" && mac != "00:00:00:00:00:00" {
				table[fields[0]] = mac
			}
		}
		return table
	}
	out, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return map[string]string{}
	}
	return parseARPOutput(string(out))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
