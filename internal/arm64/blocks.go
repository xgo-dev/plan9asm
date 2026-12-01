package arm64

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
	"strings"
)

type arm64Block struct {
	startPC int64
	name    string   // source label (or "entry")
	aliases []string // additional consecutive source labels at startPC
	instrs  []asm.Instr
}

func arm64SplitBlocks(fn asm.Func) []arm64Block {
	usedNames := map[string]bool{}
	usedLLVMNames := map[string]bool{}
	for _, ins := range fn.Instrs {
		if ins.Op == asm.OpLABEL && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpLabel {
			lbl := ins.Args[0].Sym
			usedNames[lbl] = true
			usedLLVMNames[asm.LLVMBlockName(lbl)] = true
		}
	}
	entryName := asm.UniqueEntryBlockName(usedNames)
	usedLLVMNames[asm.LLVMBlockName(entryName)] = true

	blocks := []arm64Block{{name: entryName}}
	cur := 0
	curIsAnon := false
	anon := 0
	var pc int64

	startAnon := func() {
		var name string
		for {
			anon++
			cand := fmt.Sprintf("anon_%d", anon)
			if !usedNames[cand] && !usedLLVMNames[asm.LLVMBlockName(cand)] {
				name = cand
				usedNames[cand] = true
				usedLLVMNames[asm.LLVMBlockName(cand)] = true
				break
			}
		}
		blocks = append(blocks, arm64Block{name: name, startPC: pc})
		cur = len(blocks) - 1
		curIsAnon = true
	}

	isTerminator := func(ins asm.Instr) bool {
		if ins.Op == asm.OpRET || ins.Op == exclusive.ExitOpcode {
			return true
		}
		op := strings.ToUpper(string(ins.Op))
		if dot := strings.IndexByte(op, '.'); dot >= 0 {
			op = op[:dot]
		}
		switch asm.Op(op) {
		case "B", "JMP", "BEQ", "BNE", "BLO", "BHI", "BLT", "BGE", "BLE", "BGT", "BHS", "BLS", "BMI", "BPL", "BVS", "BVC",
			"BCC", "BCS", "CBZW", "CBNZW", "CBZ", "CBNZ", "TBZ", "TBNZ":
			return true
		default:
			return false
		}
	}

	// Go asm counts programs (including TEXT, PCDATA and FUNCDATA), not
	// machine words. Labels never advance the assembler's PC.
	var splitAt map[int64]bool
	for _, ins := range fn.Instrs {
		if ins.Op == asm.OpLABEL {
			continue
		}
		if len(ins.Args) > 0 && isTerminator(ins) {
			last := ins.Args[len(ins.Args)-1]
			if last.Kind == asm.OpMem && last.Mem.Base == asm.PC {
				if splitAt == nil {
					splitAt = make(map[int64]bool)
				}
				splitAt[pc+last.Mem.Off] = true
			}
		}
		pc++
	}
	pc = 0
	for _, ins := range fn.Instrs {
		if ins.Op == asm.OpLABEL && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpLabel {
			lbl := ins.Args[0].Sym
			// Labels start a new basic block. If we previously created an empty
			// synthetic fallthrough block, reuse it by renaming; if another
			// label already starts the current empty non-entry block at the
			// same source PC, attach this label as an alias on that block.
			if len(blocks[cur].instrs) == 0 {
				if curIsAnon {
					blocks[cur].name = lbl
					curIsAnon = false
					continue
				}
				if cur > 0 {
					if lbl != blocks[cur].name {
						blocks[cur].aliases = append(blocks[cur].aliases, lbl)
					}
					continue
				}
			}
			blocks = append(blocks, arm64Block{name: lbl, startPC: pc})
			cur = len(blocks) - 1
			curIsAnon = false
			continue
		}

		if splitAt[pc] && len(blocks[cur].instrs) != 0 {
			startAnon()
		}
		blocks[cur].instrs = append(blocks[cur].instrs, ins)
		pc++
		if isTerminator(ins) {
			// Create a fresh fallthrough block for subsequent instructions.
			startAnon()
		}
	}

	// Drop trailing empty synthetic block if present.
	if len(blocks) > 1 && len(blocks[len(blocks)-1].instrs) == 0 && curIsAnon {
		previous := blocks[len(blocks)-2].instrs
		if len(previous) > 0 && previous[len(previous)-1].Op == exclusive.ExitOpcode {
			return blocks
		}
		blocks = blocks[:len(blocks)-1]
	}
	return blocks
}

// Avoid collisions with "entry:" / "ret:" that some tools special-case.

func arm64BranchTarget(op asm.Operand) (string, bool) {
	switch op.Kind {
	case asm.OpIdent:
		return op.Ident, true
	case asm.OpSym:
		// Local labels sometimes appear with "<>" suffix.
		s := strings.TrimSuffix(strings.TrimSuffix(op.Sym, "(SB)"), "<>")
		if s == "" {
			return "", false
		}
		return s, true
	default:
		return "", false
	}
}
