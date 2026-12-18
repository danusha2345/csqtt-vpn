//go:build !windows && !linux && !darwin

package core

func Diagnostics() string {
	return "диагностика недоступна на этой платформе"
}
