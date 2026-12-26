// SPDX-License-Identifier: Apache-2.0
package hosthints

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseHostsAndARP(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	arpFile := filepath.Join(dir, "arp")
	if err := os.WriteFile(hostsFile, []byte("192.0.2.10 workstation.local # test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	arpData := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.0.2.10       0x1         0x2         00:11:22:33:44:55     *        eth0\n" +
		"192.0.2.11       0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	if err := os.WriteFile(arpFile, []byte(arpData), 0600); err != nil {
		t.Fatal(err)
	}

	hosts := ParseHosts(hostsFile)
	hints := ParseProcARP(arpFile, hosts)
	if len(hints) != 1 {
		t.Fatalf("expected 1 hint, got %d", len(hints))
	}
	h := hints["00:11:22:33:44:55"]
	if h == nil || h.Name != "workstation.local" || len(h.IPAddrs) != 1 || h.IPAddrs[0] != "192.0.2.10" {
		t.Fatalf("unexpected hint: %+v", h)
	}
}

func TestLookupVendors(t *testing.T) {
	dir := t.TempDir()
	ouiFile := filepath.Join(dir, "oui.txt")
	content := "001122\tExample Corp\n" +
		"AC-DE-48   (hex)\t\tIEEE Hex Corp\n" +
		"D4E5F6     (base 16)\t\tIEEE Base16 Corp\n"
	if err := os.WriteFile(ouiFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	res := LookupVendors([]string{"00:11:22:33:44:55", "ac:de:48:11:22:33", "d4:e5:f6:00:00:01", "02:11:22:33:44:55"}, ouiFile)
	prefixes := res["prefixes"].(map[string]string)
	if prefixes["001122"] != "Example Corp" {
		t.Fatalf("expected Example Corp, got %+v", prefixes)
	}
	if prefixes["acde48"] != "IEEE Hex Corp" {
		t.Fatalf("expected IEEE Hex Corp, got %+v", prefixes)
	}
	if prefixes["d4e5f6"] != "IEEE Base16 Corp" {
		t.Fatalf("expected IEEE Base16 Corp, got %+v", prefixes)
	}
	if _, localFound := prefixes["021122"]; localFound {
		t.Fatal("locally administered MAC should be skipped")
	}
}
