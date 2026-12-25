package core

import (
	"os"
	"reflect"
	"runtime"
	"testing"
)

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

func TestDarwinDNSBackupPersistenceAndRestoreArgs(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := loadDarwinDNSBackup(dir); err != nil || ok {
		t.Fatalf("expected missing backup, got ok=%v err=%v", ok, err)
	}

	want := darwinDNSBackup{Service: "Wi-Fi", Servers: []string{"192.168.1.1", "1.1.1.1"}}
	if err := saveDarwinDNSBackup(dir, want); err != nil {
		t.Fatalf("saveDarwinDNSBackup: %v", err)
	}
	info, err := os.Stat(darwinDNSBackupPath(dir))
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %#o, want 0600", info.Mode().Perm())
	}

	got, ok, err := loadDarwinDNSBackup(dir)
	if err != nil || !ok {
		t.Fatalf("loadDarwinDNSBackup: ok=%v err=%v", ok, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	wantArgs := []string{"-setdnsservers", "Wi-Fi", "192.168.1.1", "1.1.1.1"}
	if args := darwinDNSRestoreArgs(got); !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("restore args = %#v, want %#v", args, wantArgs)
	}
	emptyArgs := darwinDNSRestoreArgs(darwinDNSBackup{Service: "Wi-Fi"})
	if !reflect.DeepEqual(emptyArgs, []string{"-setdnsservers", "Wi-Fi", "Empty"}) {
		t.Fatalf("empty restore args = %#v", emptyArgs)
	}
}

func TestDarwinDNSBackupRejectsInvalidData(t *testing.T) {
	dir := t.TempDir()
	if err := saveDarwinDNSBackup(dir, darwinDNSBackup{}); err == nil {
		t.Fatal("expected error for empty service")
	}
	if err := os.WriteFile(darwinDNSBackupPath(dir), []byte(`{"service":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadDarwinDNSBackup(dir); err == nil {
		t.Fatal("expected error for empty service in backup file")
	}
}
