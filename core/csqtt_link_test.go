package core

import (
	"strings"
	"testing"
)

func TestParseCsqttLinkV2(t *testing.T) {
	link, err := ParseCsqttLink("csqtt://connect?v=2&host=203.0.113.7&peer=46010&web=46002&password=p%40ss&hashes=abcdefghijklmnop1+abcdefghijklmnop2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if link.PeerAddress() != "203.0.113.7:46010" {
		t.Fatalf("PeerAddress = %q", link.PeerAddress())
	}
	if link.Password != "p@ss" {
		t.Fatalf("Password = %q", link.Password)
	}
	if link.WebPort != 46002 {
		t.Fatalf("WebPort = %d", link.WebPort)
	}
	if len(link.Hashes) != 2 || link.Hashes[0] != "abcdefghijklmnop1" || link.Hashes[1] != "abcdefghijklmnop2" {
		t.Fatalf("Hashes = %#v", link.Hashes)
	}
}

func TestParseCsqttLinkAddAndServerAliases(t *testing.T) {
	for _, raw := range []string{
		"csqtt://add?v=2&host=vps.example&peer=46010&password=secret",
		"csqtt://server?v=2&host=vps.example&peer=46010&password=secret",
		"csqtt://connect/?v=2&host=vps.example&peer=46010&password=secret",
	} {
		link, err := ParseCsqttLink(raw)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", raw, err)
		}
		if link.PeerAddress() != "vps.example:46010" || link.Password != "secret" {
			t.Fatalf("%s: got %+v", raw, link)
		}
	}
}

func TestParseCsqttLinkPreservesEncodedPlusAndIPv6(t *testing.T) {
	link, err := ParseCsqttLink("csqtt://connect?v=2&host=2001%3Adb8%3A%3A1&peer=46000&password=secret&hashes=abcdefghijklmno%2Bp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if link.PeerAddress() != "[2001:db8::1]:46000" {
		t.Fatalf("PeerAddress = %q", link.PeerAddress())
	}
	if len(link.Hashes) != 1 || link.Hashes[0] != "abcdefghijklmno+p" {
		t.Fatalf("Hashes = %#v", link.Hashes)
	}
}

func TestParseCsqttLinkLegacyV1(t *testing.T) {
	link, err := ParseCsqttLink("csqtt://secret@203.0.113.7:46000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if link.PeerAddress() != "203.0.113.7:46000" || link.Password != "secret" {
		t.Fatalf("got %+v", link)
	}
}

func TestParseCsqttLinkRejectsMalformed(t *testing.T) {
	cases := []string{
		"https://example.com",
		"csqtt://connect?v=3&host=1.2.3.4&peer=46000&password=secret",
		"csqtt://connect?v=2&host=1.2.3.4&peer=0&password=secret",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&web=0&password=secret",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&web=abc&password=secret",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&web=70000&password=secret",
		"csqtt://connect/extra?v=2&host=1.2.3.4&peer=46000&password=secret",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&password=secret&hashes=",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&password=secret&hashes=short",
		"csqtt://connect?v=2&host=1.2.3.4&peer=46000&password=secret&hashes=" +
			strings.Join([]string{"abcdefghijklmnop1", "abcdefghijklmnop2", "abcdefghijklmnop3", "abcdefghijklmnop4", "abcdefghijklmnop5", "abcdefghijklmnop6", "abcdefghijklmnop7"}, "+"),
	}
	for _, tc := range cases {
		if _, err := ParseCsqttLink(tc); err == nil {
			t.Fatalf("expected error for %q", tc)
		}
	}
}
