package core

import "testing"

func TestParseDarwinDefaultRoute(t *testing.T) {
	sample := `
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	got, err := parseDarwinDefaultRoute(sample)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Gateway != "192.168.1.1" || got.Dev != "en0" {
		t.Fatalf("got %+v", got)
	}
	if _, err := parseDarwinDefaultRoute("route to: default\n"); err == nil {
		t.Fatal("expected error for incomplete route output")
	}
}

func TestParseDarwinHardwarePort(t *testing.T) {
	sample := `
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: 11:22:33:44:55:66
`
	if got := parseDarwinHardwarePort(sample, "en0"); got != "Wi-Fi" {
		t.Fatalf("en0 -> %q", got)
	}
	if got := parseDarwinHardwarePort(sample, "en5"); got != "USB 10/100/1000 LAN" {
		t.Fatalf("en5 -> %q", got)
	}
	if got := parseDarwinHardwarePort(sample, "en9"); got != "" {
		t.Fatalf("en9 -> %q", got)
	}
}

func TestParseDarwinDNSServers(t *testing.T) {
	empty := "There aren't any DNS Servers set on Wi-Fi.\n"
	if got := parseDarwinDNSServers(empty); len(got) != 0 {
		t.Fatalf("expected empty, got %#v", got)
	}
	list := "192.168.1.1\n1.1.1.1\n"
	got := parseDarwinDNSServers(list)
	if len(got) != 2 || got[0] != "192.168.1.1" || got[1] != "1.1.1.1" {
		t.Fatalf("got %#v", got)
	}
}
