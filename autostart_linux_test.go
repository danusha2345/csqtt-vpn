//go:build linux

package main

import (
	"os"
	"strings"
	"testing"
)

func TestLinuxAutoStartToggle(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := NewApp()
	if app.GetAutoStart() {
		t.Fatal("autostart should be disabled initially")
	}
	if err := app.SetAutoStart(true); err != nil {
		t.Fatalf("SetAutoStart(true): %v", err)
	}
	if !app.GetAutoStart() {
		t.Fatal("autostart should be enabled")
	}
	path, err := linuxAutoStartPath()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "Name=CSQTT VPN") || !strings.Contains(string(content), "Exec=\"") {
		t.Fatalf("unexpected desktop entry:\n%s", string(content))
	}
	if err := app.SetAutoStart(false); err != nil {
		t.Fatalf("SetAutoStart(false): %v", err)
	}
	if app.GetAutoStart() {
		t.Fatal("autostart should be disabled after SetAutoStart(false)")
	}
}
