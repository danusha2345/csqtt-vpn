package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type darwinDefaultRoute struct {
	Gateway string
	Dev     string
}

type darwinDNSBackup struct {
	Service string   `json:"service"`
	Servers []string `json:"servers"`
}

func darwinDNSBackupPath(runDir string) string {
	return filepath.Join(runDir, "darwin-dns.json")
}

func saveDarwinDNSBackup(runDir string, backup darwinDNSBackup) error {
	if backup.Service == "" {
		return fmt.Errorf("пустая сетевая служба macOS для резервной копии DNS")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(backup)
	if err != nil {
		return err
	}
	return os.WriteFile(darwinDNSBackupPath(runDir), data, 0o600)
}

func loadDarwinDNSBackup(runDir string) (darwinDNSBackup, bool, error) {
	data, err := os.ReadFile(darwinDNSBackupPath(runDir))
	if err != nil {
		if os.IsNotExist(err) {
			return darwinDNSBackup{}, false, nil
		}
		return darwinDNSBackup{}, false, err
	}
	var backup darwinDNSBackup
	if err := json.Unmarshal(data, &backup); err != nil {
		return darwinDNSBackup{}, false, err
	}
	if backup.Service == "" {
		return darwinDNSBackup{}, false, fmt.Errorf("некорректная резервная копия DNS macOS: пустое имя службы")
	}
	return backup, true, nil
}

func darwinDNSRestoreArgs(backup darwinDNSBackup) []string {
	args := []string{"-setdnsservers", backup.Service}
	if len(backup.Servers) == 0 {
		return append(args, "Empty")
	}
	return append(args, backup.Servers...)
}

// parseDarwinDefaultRoute разбирает вывод `route -n get default` на macOS.
func parseDarwinDefaultRoute(output string) (darwinDefaultRoute, error) {
	var res darwinDefaultRoute
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "gateway:"); ok {
			res.Gateway = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "interface:"); ok {
			res.Dev = strings.TrimSpace(v)
		}
	}
	if res.Gateway == "" || res.Dev == "" {
		return darwinDefaultRoute{}, fmt.Errorf("не разобран физический default route macOS: %q", strings.TrimSpace(output))
	}
	return res, nil
}

// parseDarwinHardwarePort сопоставляет BSD-интерфейс (например en0) с именем
// сетевой службы macOS (например Wi-Fi) из `networksetup -listallhardwareports`.
func parseDarwinHardwarePort(output, device string) string {
	var currentPort string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			currentPort = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Device:"); ok {
			if strings.TrimSpace(v) == device && currentPort != "" {
				return currentPort
			}
		}
	}
	return ""
}

// parseDarwinDNSServers разбирает вывод `networksetup -getdnsservers <service>`.
func parseDarwinDNSServers(output string) []string {
	var servers []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(strings.ToLower(line), "there aren't any") {
			continue
		}
		servers = append(servers, line)
	}
	return servers
}
