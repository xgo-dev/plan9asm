//go:build go1.24

package plan9asm

import (
	"os"
	"strings"
	"testing"
)

func TestGoAssemblyHeaderGenericAliases(t *testing.T) {
	// Older SDKs inherit the module's Go 1.20 compatibility default.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",gotypesalias=1")
	pkg := mustGoPackage(t, "example.com/aliases", `package aliases
const Value = 17
type Box[T any] = struct {
	Prefix byte
	Value T
}
type Alias[T any] = Box[T]
type Concrete = Alias[uint64]
`)
	header, err := GoAssemblyHeader(pkg, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	text := string(header)
	for _, want := range []string{"#define const_Value 17\n", "#define Concrete__size 16\n", "#define Concrete_Prefix 0\n", "#define Concrete_Value 8\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("go_asm.h missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "#define Box_") || strings.Contains(text, "#define Alias_") {
		t.Fatalf("go_asm.h contains definitions for an uninstantiated alias:\n%s", text)
	}
}
