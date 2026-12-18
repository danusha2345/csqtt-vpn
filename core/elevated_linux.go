//go:build linux

package core

import (
	"os"
	"strconv"
	"strings"
)

const capNetAdminBit = 12

// isElevated возвращает true, если процесс запущен от root или обладает
// эффективной привилегией CAP_NET_ADMIN (например, через setcap cap_net_admin+ep).
func isElevated() bool {
	if os.Geteuid() == 0 {
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return hasCapNetAdmin(string(data))
}

func hasCapNetAdmin(procStatus string) bool {
	for _, line := range strings.Split(procStatus, "\n") {
		raw, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(raw), 16, 64)
		if err != nil {
			return false
		}
		return (mask & (1 << capNetAdminBit)) != 0
	}
	return false
}
