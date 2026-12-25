//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const linuxAutoStartFile = "csqtt-vpn.desktop"

func linuxAutoStartPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "autostart", linuxAutoStartFile), nil
}

func formatDesktopEntry(execPath string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`", `%`, `%%`).Replace(execPath)
	return fmt.Sprintf(`[Desktop Entry]
Type=Application
Version=1.0
Name=CSQTT VPN
Comment=CSQTT VPN Desktop Client
Exec="%s"
Terminal=false
Categories=Network;
X-GNOME-Autostart-enabled=true
`, escaped)
}

func setLinuxAutoStart(v bool, euid int) error {
	if v && euid == 0 {
		return fmt.Errorf("автозапуск нельзя настраивать от root/sudo: запустите CSQTT VPN без sudo")
	}
	path, err := linuxAutoStartPath()
	if err != nil {
		return err
	}
	if !v {
		err := os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(formatDesktopEntry(exe)), 0o644)
}

// SetAutoStart включает/выключает XDG-автозапуск в ~/.config/autostart/csqtt-vpn.desktop.
func (a *App) SetAutoStart(v bool) error {
	return setLinuxAutoStart(v, os.Geteuid())
}

// GetAutoStart сообщает, включён ли XDG-автозапуск на Linux.
func (a *App) GetAutoStart() bool {
	path, err := linuxAutoStartPath()
	if err != nil {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
