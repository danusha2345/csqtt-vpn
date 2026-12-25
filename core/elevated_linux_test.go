//go:build linux

package core

import (
	"os"
	"testing"
)

func TestIsElevatedMatchesRootEUID(t *testing.T) {
	want := os.Geteuid() == 0
	if got := isElevated(); got != want {
		t.Fatalf("isElevated() = %v, want %v (euid=%d)", got, want, os.Geteuid())
	}
}
