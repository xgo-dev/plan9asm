package asm

import (
	"fmt"
	"strings"
)

// FormatKey returns the canonical "(opcode, operand-shape)" coverage key for
// ins, e.g. "MOVD(Mem,Reg)" or "RET()". It builds directly on
// DescribeInstruction so opcode-form reporting has a single source of truth.
func FormatKey(arch Arch, goarch string, ins Instr) string {
	return FormatKeyFromDesc(DescribeInstruction(arch, goarch, ins))
}

// FormatKeyFromDesc formats an InstructionDescriptor as "OPCODE(op0,op1,...)".
func FormatKeyFromDesc(d InstructionDescriptor) string {
	if len(d.Operands) == 0 {
		return d.Opcode + "()"
	}
	return fmt.Sprintf("%s(%s)", d.Opcode, strings.Join(d.Operands, ","))
}
