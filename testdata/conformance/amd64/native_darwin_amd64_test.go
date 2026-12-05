package amd64conformance

import (
	"syscall"
	"testing"
)

func requireNativeAMD64(t *testing.T) {
	t.Helper()
	// GOARCH is amd64 even in a translated test process.
	translated, err := syscall.SysctlUint32("sysctl.proc_translated")
	if err != nil && err != syscall.ENOENT {
		t.Fatalf("read sysctl.proc_translated: %v", err)
	}
	if translated != 0 {
		t.Skip("x87/MMX register aliasing requires native amd64")
	}
}
