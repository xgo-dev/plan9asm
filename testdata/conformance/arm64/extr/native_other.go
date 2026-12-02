//go:build !arm64

package extr

// Reference evaluates the six EXTR cases with the native assembler on ARM64.
func Reference(rm, rn uint64) (r35, r0, r1, r63 uint64, w17, w0 uint32, hasNative bool) {
	return 0, 0, 0, 0, 0, 0, false
}
