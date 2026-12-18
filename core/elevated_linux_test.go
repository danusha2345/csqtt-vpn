//go:build linux

package core

import "testing"

func TestHasCapNetAdmin(t *testing.T) {
	if !hasCapNetAdmin("Name:\tcsqtt-vpn\nCapEff:\t0000000000001000\n") {
		t.Fatal("expected CAP_NET_ADMIN (bit 12 = 0x1000) to be detected")
	}
	if hasCapNetAdmin("Name:\tcsqtt-vpn\nCapEff:\t0000000000000000\n") {
		t.Fatal("expected zero capabilities to return false")
	}
	if hasCapNetAdmin("Name:\tcsqtt-vpn\nCapEff:\tnot-hex\n") {
		t.Fatal("expected malformed CapEff to return false")
	}
}
