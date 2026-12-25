package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSanitizeProfileName(t *testing.T) {
	if got := sanitizeProfileName(" ../server:main "); got != "__server_main" {
		t.Fatalf("sanitizeProfileName = %q", got)
	}
}

func TestLoadOrCreateDeviceIDIsStableAndPrivate(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	first, err := loadOrCreateDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || first != second {
		t.Fatalf("device IDs: first=%q second=%q", first, second)
	}
	info, err := os.Stat(configPath())
	if !os.IsNotExist(err) {
		t.Fatalf("device ID must not create settings file: info=%v err=%v", info, err)
	}
	info, err = os.Stat(filepath.Join(filepath.Dir(configPath()), "device-id"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows reports POSIX mode bits as 0666; its access policy is an ACL.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%#o", info.Mode().Perm())
	}
}

func TestBeforeCloseDefersOnlyWhileStopping(t *testing.T) {
	idle := &App{}
	if idle.beforeClose(nil) {
		t.Fatal("без VPN окно должно закрываться сразу")
	}
	stopping := &App{closing: true}
	if !stopping.beforeClose(nil) {
		t.Fatal("повторное закрытие во время остановки должно ждать её")
	}
	stopped := &App{closing: true, closeReady: true}
	if stopped.beforeClose(nil) {
		t.Fatal("после остановки окно должно закрываться")
	}
}

func TestImportCsqttLinkUpdatesAndPersistsSettings(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	app := NewApp()
	got, err := app.ImportCsqttLink("csqtt://add?v=2&host=203.0.113.10&peer=46010&password=my%40pass&hashes=abcdefghijklmnop1+abcdefghijklmnop2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Server != "203.0.113.10:46010" || got.Password != "my@pass" {
		t.Fatalf("unexpected server/password: %+v", got)
	}
	if got.VKLinks != "abcdefghijklmnop1\nabcdefghijklmnop2" || got.VKHashMode != "manual" {
		t.Fatalf("unexpected vk settings: %+v", got)
	}
	loaded := app.LoadSettings()
	if loaded.Server != got.Server || loaded.Password != got.Password || loaded.VKLinks != got.VKLinks {
		t.Fatalf("settings were not persisted: %+v", loaded)
	}
}

func TestImportCsqttLinkRejectedWhileBusy(t *testing.T) {
	const link = "csqtt://add?v=2&host=203.0.113.10&peer=46010&password=secret"
	for _, state := range []string{"connected", "updating", "closing", "pending"} {
		t.Run(state, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("APPDATA", t.TempDir())
			app := NewApp()
			app.connected = state == "connected"
			app.updating = state == "updating"
			app.closing = state == "closing"
			if state == "pending" {
				app.done = make(chan struct{})
			}
			if _, err := app.ImportCsqttLink(link); err == nil {
				t.Fatalf("expected ImportCsqttLink to fail during %s", state)
			}
		})
	}
}

func TestImportCsqttLinkPropagatesSaveError(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", blocker)
	t.Setenv("APPDATA", blocker)
	app := NewApp()
	if _, err := app.ImportCsqttLink("csqtt://add?v=2&host=203.0.113.10&peer=46010&password=secret"); err == nil {
		t.Fatal("expected SaveSettings write error to be propagated")
	}
}
