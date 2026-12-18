//go:build darwin

package core

import "os"

func isElevated() bool { return os.Geteuid() == 0 }
