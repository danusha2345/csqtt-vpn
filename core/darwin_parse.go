package core

import (
	"fmt"
	"strings"
)

type darwinDefaultRoute struct {
	Gateway string
	Dev     string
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
