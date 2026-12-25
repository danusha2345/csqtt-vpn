//go:build linux

package core

import "os"

// isElevated возвращает true только при запуске от root (euid == 0).
// Файловая capability CAP_NET_ADMIN не наследуется дочерним `exec.Command("ip")`
// и не даёт прав на привязку к порту :53 и изменение настроек resolvectl.
func isElevated() bool {
	return os.Geteuid() == 0
}
