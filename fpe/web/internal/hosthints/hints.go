// SPDX-License-Identifier: Apache-2.0
package hosthints

import (
	"bufio"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var reMAC = regexp.MustCompile(`(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// HostHint matches the LuCI luci-rpc:getHostHints entry structure.
type HostHint struct {
	Name     string   `json:"name,omitempty"`
	IPAddrs  []string `json:"ipaddrs,omitempty"`
	IP6Addrs []string `json:"ip6addrs,omitempty"`
}

// ParseHosts reads an /etc/hosts-formatted file and returns ip -> primary hostname.
func ParseHosts(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		if _, exists := out[ip.String()]; !exists {
			out[ip.String()] = fields[1]
		}
	}
	return out
}

// ParseProcARP parses /proc/net/arp into MAC -> HostHint entries.
func ParseProcARP(path string, hosts map[string]string) map[string]*HostHint {
	out := map[string]*HostHint{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ipStr, mac := fields[0], strings.ToUpper(fields[3])
		if mac == "00:00:00:00:00:00" || !reMAC.MatchString(mac) {
			continue
		}
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		entry := out[mac]
		if entry == nil {
			entry = &HostHint{}
			out[mac] = entry
		}
		canon := ip.String()
		if ip.To4() != nil {
			if !contains(entry.IPAddrs, canon) {
				entry.IPAddrs = append(entry.IPAddrs, canon)
			}
		} else {
			if !contains(entry.IP6Addrs, canon) {
				entry.IP6Addrs = append(entry.IP6Addrs, canon)
			}
		}
		if entry.Name == "" {
			if h, ok := hosts[canon]; ok {
				entry.Name = h
			}
		}
	}
	return out
}

// ReadHostHints returns host hints from /proc/net/arp and /etc/hosts.
func ReadHostHints() map[string]*HostHint {
	hosts := ParseHosts("/etc/hosts")
	return ParseProcARP("/proc/net/arp", hosts)
}

// LANStatus returns an OpenWrt-compatible network.interface.lan:status payload
// derived from the host's network interfaces (or a specific interface if lanIface is set).
func LANStatus(lanIface string) map[string]any {
	v4 := []map[string]any{}
	v6 := []map[string]any{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return map[string]any{"ipv4-address": v4, "ipv6-address": v6}
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if lanIface != "" && iface.Name != lanIface {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				if lanIface != "" || ip4.IsPrivate() {
					v4 = append(v4, map[string]any{"address": ip4.String(), "mask": ones})
				}
			} else if lanIface != "" || ipNet.IP.IsPrivate() {
				v6 = append(v6, map[string]any{"address": ipNet.IP.String(), "mask": ones})
			}
		}
	}
	return map[string]any{
		"ipv4-address": v4,
		"ipv6-address": v6,
	}
}

// LookupVendors resolves MAC OUI prefixes against an ieee-oui.txt database if installed.
func LookupVendors(macs []string, ouiPaths ...string) map[string]any {
	wanted := map[string]bool{}
	limit := len(macs)
	if limit > 256 {
		limit = 256
	}
	for _, mac := range macs[:limit] {
		if !reMAC.MatchString(mac) {
			continue
		}
		addr := strings.ToLower(strings.ReplaceAll(mac, ":", ""))
		firstByte, err := strconv.ParseUint(addr[:2], 16, 8)
		if err != nil || (firstByte&3) != 0 {
			continue
		}
		for _, sz := range []int{6, 7, 9} {
			wanted[addr[:sz]] = true
		}
	}
	matches := map[string]string{}
	if len(wanted) == 0 {
		return map[string]any{"prefixes": matches}
	}
	if len(ouiPaths) == 0 {
		ouiPaths = []string{"/usr/share/arp-scan/ieee-oui.txt", "/usr/share/ieee-data/oui.txt"}
	}
	for _, p := range ouiPaths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			prefix, val, ok := parseOUILine(sc.Text())
			if !ok {
				continue
			}
			if wanted[prefix] {
				if len(val) > 160 {
					val = val[:160]
				}
				matches[prefix] = val
			}
		}
		_ = f.Close()
		break
	}
	return map[string]any{"prefixes": matches}
}

func parseOUILine(line string) (string, string, bool) {
	if tab := strings.IndexByte(line, '\t'); tab == 6 || tab == 7 || tab == 9 {
		prefix := strings.ToLower(line[:tab])
		if isHexString(prefix) {
			return prefix, strings.TrimSpace(line[tab+1:]), true
		}
	}
	trimmed := strings.TrimSpace(line)
	for _, marker := range []string{"(hex)", "(base 16)"} {
		idx := strings.Index(trimmed, marker)
		if idx <= 0 {
			continue
		}
		rawPrefix := strings.TrimSpace(trimmed[:idx])
		rawPrefix = strings.ReplaceAll(rawPrefix, "-", "")
		rawPrefix = strings.ReplaceAll(rawPrefix, ":", "")
		prefix := strings.ToLower(rawPrefix)
		if (len(prefix) == 6 || len(prefix) == 7 || len(prefix) == 9) && isHexString(prefix) {
			return prefix, strings.TrimSpace(trimmed[idx+len(marker):]), true
		}
	}
	return "", "", false
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func contains(list []string, item string) bool {
	for _, x := range list {
		if x == item {
			return true
		}
	}
	return false
}

// ListInterfaces returns sorted non-loopback interface names on the host.
func ListInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		out = append(out, iface.Name)
	}
	sort.Strings(out)
	return out
}
