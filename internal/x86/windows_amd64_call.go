package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// Go's stdcall adapter takes its argument count from a runtime record. It
// needs a native stack to pass the same arguments in both register classes
// and to copy any remaining arguments beyond the Win64 home area.
func translateWindowsAMD64StdCall(b *strings.Builder, fn asm.Func, sig asm.FuncSig, opt asm.Options) (bool, error) {
	if opt.Goarch != "amd64" || !matchesX86Target("amd64", opt.TargetTriple) || !isWindowsTriple(opt.TargetTriple) {
		return false, nil
	}
	legacy := sig.Name == "runtime.asmstdcall" && fn.Sym == "runtime·asmstdcall"
	if !legacy && (sig.Name != "internal/runtime/syscall/windows.asmstdcall" || fn.Sym != "·asmstdcall") {
		return false, nil
	}
	valid, storesLastError, limit := windowsAMD64StdCallRecord(fn)
	if len(sig.Args) != 1 || sig.Args[0] != asm.Ptr || sig.Ret != asm.Void || !valid || legacy && !storesLastError {
		return true, fmt.Errorf("%w: unsupported Windows/amd64 stdcall adapter signature or body", asm.ErrProbeNeedsContext)
	}

	code := "pushq %rbp; movq %rsp, %rbp; pushq %rbx; pushq %rsi; pushq %rdi; " +
		"movq %rcx, %rbx; movq 0(%rbx), %r11; movq 8(%rbx), %rcx; movq 16(%rbx), %rsi; " +
		"movq %gs:0x30, %r10; movl $$0, 0x68(%r10); "
	if limit != 0 {
		code += fmt.Sprintf("cmpl $$%d, %%ecx; jle 1f; int3; 1:; ", limit)
	}
	code += "leaq (,%rcx,8), %rax; cmpq $$32, %rax; jae 2f; movl $$32, %eax; 2:; " +
		"subq %rax, %rsp; andq $$-16, %rsp; " +
		"movq $$0, 0(%rsp); movq $$0, 8(%rsp); movq $$0, 16(%rsp); movq $$0, 24(%rsp); " +
		"movq %rsp, %rdi; cld; rep movsq; " +
		"movq 0(%rsp), %rcx; movq 8(%rsp), %rdx; movq 16(%rsp), %r8; movq 24(%rsp), %r9; " +
		"movq %rcx, %xmm0; movq %rdx, %xmm1; movq %r8, %xmm2; movq %r9, %xmm3; callq *%r11; " +
		"movq %rax, 24(%rbx); movq %xmm0, 32(%rbx); movq %gs:0x30, %r10; movl 0x68(%r10), %eax; "
	if storesLastError {
		code += "movq %rax, 40(%rbx); "
	}
	code += "leaq -24(%rbp), %rsp; popq %rdi; popq %rsi; popq %rbx; popq %rbp; retq"
	fmt.Fprintf(b, "define void %s(ptr %%arg0) %s naked noinline {\n  call void asm sideeffect %q, \"~{memory}\"()\n  unreachable\n}\n", asm.LLVMGlobal(sig.Name), sig.Attrs, code)
	return true, nil
}

func windowsAMD64StdCallRecord(fn asm.Func) (valid, storesLastError bool, limit int64) {
	isReg := func(op asm.Operand, reg asm.Reg) bool {
		return op.Kind == asm.OpReg && op.Reg == reg
	}
	isSlot := func(op asm.Operand, reg asm.Reg, offset int64) bool {
		return op.Kind == asm.OpMem && op.Mem.Base == reg && op.Mem.Off == offset &&
			op.Mem.Index == "" && op.Mem.OffRaw == "" && op.Mem.Segment == ""
	}
	var calls int
	var fnPtr, count, args, low, high, copies, clearError, readError bool
	for _, ins := range fn.Instrs {
		if ins.Op == "CALL" {
			if len(ins.Args) != 1 || !isReg(ins.Args[0], asm.AX) {
				return false, false, 0
			}
			calls++
		}
		if ins.Op == "MOVSQ" && len(ins.Args) == 0 {
			copies = true
		}
		if len(ins.Args) != 2 {
			continue
		}
		src, dst := ins.Args[0], ins.Args[1]
		switch ins.Op {
		case "MOVQ":
			fnPtr = fnPtr || isSlot(src, asm.CX, 0) && isReg(dst, asm.AX)
			count = count || isSlot(src, asm.CX, 8) && isReg(dst, asm.CX)
			args = args || isSlot(src, asm.CX, 16) && isReg(dst, asm.SI)
			low = low || isReg(src, asm.AX) && isSlot(dst, asm.CX, 24)
			high = high || isReg(src, "X0") && isSlot(dst, asm.CX, 32)
			storesLastError = storesLastError || isReg(src, asm.AX) && isSlot(dst, asm.CX, 40)
		case "MOVL":
			clearError = clearError || src.Kind == asm.OpImm && src.Imm == 0 && src.ImmRaw == "" && isSlot(dst, asm.DI, 0x68)
			readError = readError || isSlot(src, asm.DI, 0x68) && isReg(dst, asm.AX)
		case "CMPL":
			if isReg(src, asm.CX) && dst.Kind == asm.OpImm && dst.ImmRaw == "" && dst.Imm > 4 {
				limit = dst.Imm
			}
		}
	}
	return calls == 1 && fnPtr && count && args && low && high && copies && clearError && readError, storesLastError, limit
}
