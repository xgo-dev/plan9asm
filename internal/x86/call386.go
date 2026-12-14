package x86

import (
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// find386StackCallWords tracks stack words staged for an indirect call.
// A fixed frame reservation alone does not supply arguments. Differing
// incoming sizes leave the extent unknown at a control-flow join.
func (c *amd64Ctx) find386StackCallWords() {
	c.stackCallWords = make(map[int]int64)
	const unknown = int64(-1)
	sizes := make([]int64, len(c.blocks))
	reached := make([]bool, len(c.blocks))
	reached[0] = true
	queue := []int{0}
	enqueue := func(block int, size int64) {
		if block >= len(sizes) {
			return
		}
		switch {
		case !reached[block]:
			sizes[block], reached[block] = size, true
		case sizes[block] == unknown || sizes[block] == size:
			return
		default:
			sizes[block] = unknown
		}
		queue = append(queue, block)
	}
	for len(queue) != 0 {
		bi := queue[0]
		queue = queue[1:]
		size := sizes[bi]
		block := c.blocks[bi]
		fallsThrough := true
		for ii, ins := range block.instrs {
			op := strings.ToUpper(string(ins.Op))
			if c.isIndirectControlTransfer(op, ins) {
				pc := c.blockBase[bi] + ii
				if size >= 0 && size%4 == 0 {
					c.stackCallWords[pc] = size / 4
				} else {
					delete(c.stackCallWords, pc)
				}
			}
			size = prepared386StackAfter(ins, op, size)
			if (op == "JMP" || isX86CondJumpOp(asm.Op(op))) && len(ins.Args) == 1 {
				if next, local := c.localBranchBlock(bi, ii, ins.Args[0]); local {
					enqueue(next, size)
				}
			}
			if op == "JMP" || op == "RET" || op == "UD2" || op == "HLT" || op == "UNDEF" {
				fallsThrough = false
				break
			}
		}
		if fallsThrough {
			enqueue(bi+1, size)
		}
	}
}

func prepared386StackAfter(ins asm.Instr, op string, size int64) int64 {
	// A slot store supplies arguments even when a fixed frame already owns the
	// outgoing area. Count through the last written slot in either store order.
	if op == "MOVL" && len(ins.Args) == 2 && size >= 0 {
		dst := ins.Args[1]
		if dst.Kind == asm.OpMem && dst.Mem.Base == asm.SP && dst.Mem.Index == "" && dst.Mem.Segment == "" &&
			dst.Mem.OffRaw == "" && dst.Mem.Off >= 0 && dst.Mem.Off%4 == 0 {
			end := dst.Mem.Off + 4
			if end > max386LocalStackMovement {
				return -1
			}
			if end > size {
				return end
			}
		}
	}
	var delta int64
	switch op {
	case "PUSHL", "PUSHFL":
		delta = 4
	case "PUSHW", "PUSHFW":
		delta = 2
	case "PUSHAL":
		delta = 32
	case "PUSHAW":
		delta = 16
	case "POPL", "POPFL":
		if is386SPDestination(ins) {
			return -1
		}
		delta = -4
	case "POPW", "POPFW":
		delta = -2
	case "POPAL":
		delta = -32
	case "POPAW":
		delta = -16
	case "LEAVEL", "LEAVEW":
		return 0
	case "ADJSP":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpImm || ins.Args[0].ImmRaw != "" {
			return -1
		}
		if ins.Args[0].Imm > 0 {
			return 0
		}
		delta = ins.Args[0].Imm
	default:
		if !models386SPWrite(ins) {
			return size
		}
		switch {
		case op == "MOVL" && len(ins.Args) == 2:
			if ins.Args[0].Kind == asm.OpReg && ins.Args[0].Reg == asm.SP {
				return size
			}
			return 0
		case op == "LEAL" && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpMem:
			mem := ins.Args[0].Mem
			if mem.Base != asm.SP && mem.Index != asm.SP {
				return 0
			}
			if mem.Base != asm.SP || mem.Index != "" || mem.OffRaw != "" {
				return -1
			}
			delta = -mem.Off
		case op == "ANDL" && size == 0:
			return 0
		case (op == "SUBL" || op == "ADDL") && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "":
			delta = ins.Args[0].Imm
			if op == "ADDL" {
				delta = -delta
			}
		default:
			return -1
		}
		if delta > 0 {
			return 0
		}
	}
	if size < 0 || delta > max386LocalStackMovement-size {
		return -1
	}
	if delta < -size {
		return 0
	}
	return size + delta
}

func (c *amd64Ctx) call386Stack(fptr string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	words := c.indirect386Words
	args := make([]string, 0, words)
	if words != 0 {
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		sp := c.ptrFromAddrI64(spVal)
		for i := int64(0); i < words; i++ {
			value := em.LoadAlign("i32", c.spOffsetPtr(em, sp, i*4), 1)
			args = append(args, "i32 "+value)
		}
	}
	argList := strings.Join(args, ", ")
	// Capture EDX:EAX when the 64-bit result or the high register can be
	// observed. Keep the complete value in the AX slot for scalar returns.
	_, usesDX := c.regSlot[asm.DX]
	if c.sig.Ret == asm.I64 || usesDX {
		result := em.Call("i64", fptr, argList)
		if usesDX {
			if err := c.storeReg(asm.DX, em.Bin("lshr", "i64", result, "32")); err != nil {
				return err
			}
		}
		return c.storeReg(asm.AX, result)
	}
	return c.storeReg(asm.AX, em.ZExt("i32", em.Call("i32", fptr, argList), "i64"))
}
