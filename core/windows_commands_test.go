package core

import (
	"strings"
	"testing"
)

func TestWindowsICMPFirewallRuleInstallAndCleanup(t *testing.T) {
	install := windowsICMPFirewallScript(windowsICMPFirewallRule, "CSQTT")
	if !strings.Contains(install, "New-NetFirewallRule -DisplayName 'CSQTT_ICMP_In'") {
		t.Fatalf("missing New-NetFirewallRule in %s", install)
	}
	if !strings.Contains(install, "-InterfaceAlias 'CSQTT'") {
		t.Fatalf("missing -InterfaceAlias scoping in %s", install)
	}
	if strings.Contains(install, "-Profile Any") {
		t.Fatalf("rule must not use -Profile Any on all interfaces: %s", install)
	}
	if !strings.Contains(install, "-Protocol ICMPv4 -IcmpType 3 -Action Allow") {
		t.Fatalf("missing ICMPv4 type 3 allow in %s", install)
	}

	cleanup := windowsCleanupScript("", "CSQTT", "CSQTT VPN DNS", "csqtt-managed")
	if !strings.Contains(cleanup, "Remove-NetFirewallRule -DisplayName 'CSQTT_ICMP_In'") {
		t.Fatalf("missing Remove-NetFirewallRule in %s", cleanup)
	}
}
