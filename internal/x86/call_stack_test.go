package x86

import (
	"reflect"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func TestOutgoingStackAlign(t *testing.T) {
	stack := outgoingStack{}.write(0, 32).write(64, 8)
	aligned := stack.align(^uint64(15))
	want := outgoingStack{
		written:  []stackByteRange{{15, 32}},
		possible: []stackByteRange{{0, 47}, {64, 87}},
	}
	if !aligned.equal(want) {
		t.Fatalf("aligned stack = %+v, want %+v", aligned, want)
	}
	if words, known := aligned.argumentWords(stackCallLayout{wordSize: 4}); known {
		t.Fatalf("aligned stack reports %d definite arguments", words)
	}
	if words, known := aligned.move(-16).write(0, 32).argumentWords(stackCallLayout{wordSize: 4}); !known || words != 8 {
		t.Fatalf("stack after freeing 16 bytes and rewriting arguments = (%d, %v), want (8, true)", words, known)
	}
	if !stack.align(0).unknown || !stack.move(max386LocalStackMovement).unknown {
		t.Fatal("unbounded stack movement kept a known layout")
	}
	lastWord := outgoingStack{}.write(max386LocalStackMovement-4, 4)
	if !lastWord.align(^uint64(15)).unknown {
		t.Fatal("alignment beyond the stack analysis limit kept a known layout")
	}
}

func TestX86StackArgumentControlFlow(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int64
	}{
		{"branch-equivalent-bytes", `
	CMPQ AX, $0
	JE split
	MOVQ $1, 32(SP)
	JMP invoke
split:
	MOVB $1, 32(SP)
	MOVB $0, 33(SP)
	MOVW $0, 34(SP)
	MOVL $0, 36(SP)
invoke:
	CALL BX
`, 1},
		{"rewritten-join", `
	CMPQ AX, $0
	JE start_high
	MOVQ $1, 32(SP)
	JMP invoke
start_high:
	MOVQ $2, 40(SP)
invoke:
	MOVQ $3, 32(SP)
	MOVQ $4, 40(SP)
	CALL BX
`, 2},
		{"growing-loop", `
	PUSHQ AX
again:
	PUSHQ AX
	DECQ CX
	JNE again
	CALL BX
`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkStackCallWords(t, "amd64", "x86_64-pc-windows-msvc", "invokeCallback", tc.body, tc.want)
		})
	}
}

func TestX86RuntimeBridgeStackArguments(t *testing.T) {
	const win64 = "x86_64-pc-windows-msvc"
	for _, tc := range []struct {
		desc, arch, triple, name, body string
		want                           []int64
	}{
		{"i386 cgo constructor", "386", "i386-unknown-linux-gnu", "_rt0_386_lib", `
	PUSHL BX
	SUBL $8, SP
	ANDL $-16, SP
	MOVL _cgo_sys_thread_create(SB), AX
	MOVL $1, 0(SP)
	MOVL $0, 4(SP)
	CALL AX
`, []int64{2}},
		{"Windows cgo constructor", "amd64", win64, "_rt0_amd64_windows_lib", `
	MOVQ BX, 32(SP)
	ANDQ $-16, SP
	MOVQ _cgo_sys_thread_create(SB), AX
	MOVQ $1, CX
	MOVQ $0, DX
	CALL AX
`, []int64{0}},
		{"different constructor target", "amd64", win64, "_rt0_amd64_windows_lib", `
	MOVQ BX, 32(SP)
	ANDQ $-16, SP
	MOVQ otherFunction(SB), AX
	CALL AX
`, []int64{-1}},
		{"older asmcgocall", "amd64", win64, "runtime.asmcgocall", `
	MOVQ BX, 40(SP)
	MOVQ BX, CX
	CALL AX
`, []int64{0}},
		{"timer and wait", "amd64", win64, "runtime.usleep2HighRes", `
	MOVQ $0, 32(SP)
	MOVQ $0, 40(SP)
	MOVQ BX, 48(SP)
	MOVQ runtime·_SetWaitableTimer(SB), AX
	CALL AX
	MOVQ runtime·_NtWaitForSingleObject(SB), AX
	CALL AX
`, []int64{2, 0}},
		{"timer with an incomplete tail", "amd64", win64, "runtime.usleep2HighRes", `
	MOVQ $0, 32(SP)
	MOVL $0, 40(SP)
	MOVQ runtime·_SetWaitableTimer(SB), AX
	CALL AX
`, []int64{-1}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			checkStackCallWords(t, tc.arch, tc.triple, tc.name, tc.body, tc.want...)
		})
	}
}

func checkStackCallWords(t *testing.T, arch, triple, name, body string, want ...int64) {
	t.Helper()
	src := "TEXT " + strings.ReplaceAll(name, ".", "·") + "(SB),NOSPLIT,$64-0\n" + body + "\nRET\n"
	f, err := asm.Parse(asm.ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	sig := asm.FuncSig{Name: name, Ret: asm.Void}
	ctx := newX86Ctx(&strings.Builder{}, f.Funcs[0], sig, nil, nil, arch, triple, false)
	ctx.findStackCallWords(ctx.stackCallLayout())
	var got []int64
	for bi, block := range ctx.blocks {
		for ii, ins := range block.instrs {
			if ctx.isIndirectControlTransfer(string(ins.Op), ins) {
				words, ok := ctx.stackCallWords[ctx.blockBase[bi]+ii]
				if !ok {
					t.Fatalf("stack argument analysis skipped %s", ins.Raw)
				}
				got = append(got, words)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stack argument counts = %v, want %v", got, want)
	}
}
