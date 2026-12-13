package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// translateWindows386StdCall uses the real stack for Go's dynamic stdcall
// adapter. The record carries the argument count, and restores ESP for either
// callee-cleanup or caller-cleanup. Some source versions also store the
// last error in the call record before returning it in EAX.
func translateWindows386StdCall(b *strings.Builder, fn asm.Func, sig asm.FuncSig, opt asm.Options) (bool, error) {
	if opt.Goarch != "386" || !matchesX86Target("386", opt.TargetTriple) || !isWindowsTriple(opt.TargetTriple) {
		return false, nil
	}
	legacy := sig.Name == "runtime.asmstdcall" && fn.Sym == "runtime·asmstdcall"
	if !legacy && (sig.Name != "internal/runtime/syscall/windows.asmstdcall" || fn.Sym != "·asmstdcall") {
		return false, nil
	}
	valid, storesLastError := windows386StdCallRecord(fn)
	if len(sig.Args) != 1 || sig.Args[0] != asm.Ptr || sig.Ret != asm.Void || !valid || legacy && !storesLastError {
		return true, fmt.Errorf("%w: unsupported Windows/386 stdcall adapter signature or body", asm.ErrProbeNeedsContext)
	}

	// This function has no compiler-generated frame. Keep the result-pair
	// stores before getting the last error, and preserve all callee-save GPRs.
	code := "pushl %ebp; movl %esp, %ebp; pushl %ebx; pushl %esi; pushl %edi; " +
		"movl 8(%ebp), %ebx; movl $$0, %fs:0x34; " +
		"movl 4(%ebx), %ecx; leal (,%ecx,4), %eax; subl %eax, %esp; andl $$-16, %esp; " +
		"movl %esp, %edi; movl 8(%ebx), %esi; cld; rep movsl; calll *0(%ebx); " +
		"movl %eax, 12(%ebx); movl %edx, 16(%ebx); movl %fs:0x34, %eax; "
	if storesLastError {
		code += "movl %eax, 20(%ebx); "
	}
	code += "leal -12(%ebp), %esp; popl %edi; popl %esi; popl %ebx; popl %ebp; retl"
	fmt.Fprintf(b, "define void %s(ptr %%arg0) %s naked noinline {\n  call void asm sideeffect %q, \"~{memory}\"()\n  unreachable\n}\n", asm.LLVMGlobal(sig.Name), sig.Attrs, code)
	return true, nil
}

func windows386StdCallRecord(fn asm.Func) (valid, storesLastError bool) {
	var fnPtr, count, args, low, high, lastError, reserve, restore, copyArgs, clearError, readError bool
	for _, ins := range fn.Instrs {
		switch ins.Op {
		case "CALL":
			if len(ins.Args) != 1 || !isStdCallRecordSlot(ins.Args[0], 0) {
				return false, false
			}
			fnPtr = true
		case "SUBL":
			reserve = reserve || len(ins.Args) == 2 && ins.Args[0].Reg == asm.AX && ins.Args[1].Reg == asm.SP
		case "MOVSL":
			copyArgs = copyArgs || len(ins.Args) == 0
		case "MOVL":
			if len(ins.Args) != 2 {
				continue
			}
			src, dst := ins.Args[0], ins.Args[1]
			count = count || dst.Kind == asm.OpReg && dst.Reg == asm.CX && isStdCallRecordSlot(src, 4)
			args = args || dst.Kind == asm.OpReg && dst.Reg == asm.SI && isStdCallRecordSlot(src, 8)
			low = low || src.Kind == asm.OpReg && src.Reg == asm.AX && isStdCallRecordSlot(dst, 12)
			high = high || src.Kind == asm.OpReg && src.Reg == asm.DX && isStdCallRecordSlot(dst, 16)
			lastError = lastError || src.Kind == asm.OpReg && src.Reg == asm.AX && isStdCallRecordSlot(dst, 20)
			restore = restore || src.Kind == asm.OpReg && dst.Kind == asm.OpReg && src.Reg == asm.BP && dst.Reg == asm.SP
			clearError = clearError || src.Kind == asm.OpImm && src.Imm == 0 && src.ImmRaw == "" && isWindows386LastError(dst)
			readError = readError || dst.Kind == asm.OpReg && dst.Reg == asm.AX && isWindows386LastError(src)
		}
	}
	return fnPtr && count && args && low && high && reserve && restore && copyArgs && clearError && readError, lastError
}

func isStdCallRecordSlot(op asm.Operand, off int64) bool {
	return op.Kind == asm.OpMem && op.Mem.Base == asm.BX && op.Mem.Off == off && op.Mem.OffRaw == "" &&
		op.Mem.Index == "" && op.Mem.Segment == ""
}

func isWindows386LastError(op asm.Operand) bool {
	return op.Kind == asm.OpMem && strings.EqualFold(string(op.Mem.Segment), "FS") && op.Mem.Off == 0x34 &&
		op.Mem.OffRaw == "" && op.Mem.Base == "" && op.Mem.Index == ""
}
