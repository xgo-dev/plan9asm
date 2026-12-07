package plan9asm

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wasmModuleTestBindings() *WASMModuleBindings {
	host := func(name string) WASMImportBinding { return WASMImportBinding{Module: "segments", Name: name} }
	return &WASMModuleBindings{
		Tables: map[uint32]WASMTableBinding{
			2: {Symbol: "source_refs", Ref: WASMExternRef},
			3: {Symbol: "funcs", Ref: WASMFuncRef},
			7: {Symbol: "externs", Ref: WASMExternRef},
		},
		DataSegments: map[uint32]WASMDataSegmentBinding{
			9: {Init: host("memory_init"), Drop: host("data_drop")},
		},
		ElemSegments: map[uint32]WASMElemSegmentBinding{
			11: {InitByTable: map[uint32]WASMImportBinding{3: host("func_init")}, Drop: host("func_drop")},
			12: {InitByTable: map[uint32]WASMImportBinding{7: host("extern_init")}, Drop: host("extern_drop")},
		},
	}
}

func TestWasmModuleTableAndSegmentExecution(t *testing.T) {
	llc, linker, node := wasmExecutionTools(t)
	mc := findLLVM22Tool("llvm-mc")
	if mc == "" {
		if os.Getenv("PLAN9ASM_REQUIRE_WASM_EXEC") == "1" {
			t.Fatal("Wasm module execution requires LLVM 22 llvm-mc to define linker tables")
		}
		t.Skip("LLVM 22 llvm-mc unavailable")
	}
	const triple = "wasm32-unknown-unknown"
	var source strings.Builder
	sigs := map[string]FuncSig{}
	add := func(name, body string, n int, ret LLVMType) {
		fmt.Fprintf(&source, "TEXT %s(SB),NOSPLIT,$0\n%s\nRET\n", name, body)
		sig := FuncSig{Name: name, Ret: ret}
		for i := 0; i < n; i++ {
			sig.Args = append(sig.Args, I32)
			sig.ArgRegs = append(sig.ArgRegs, Reg(fmt.Sprintf("R%d", i)))
		}
		sigs[name] = sig
	}
	const copyArgs = "Get R0\nGet R1\nGet R2\n"
	add("size", "TableSize $7", 0, I32)
	add("grow", "Get R0\nTableGet $2\nGet R1\nTableGrow $7", 2, I32)
	add("fill", "Get R0\nGet R1\nTableGet $2\nGet R2\nTableFill $7", 3, Void)
	add("copyCross", copyArgs+"TableCopy $7,$2", 3, Void)
	add("copyOverlap", copyArgs+"TableCopy $7,$7", 3, Void)
	add("getUnused", "Get R0\nTableGet $7\nDrop", 1, Void)
	add("growFuncs", "RefNull $0x70\nGet R0\nTableGrow $3", 1, I32)
	add("clearFuncs", "Get R0\nRefNull $0x70\nGet R1\nTableFill $3", 2, Void)
	add("growNullExtern", "RefNull $0x6f\nGet R0\nTableGrow $7", 1, I32)
	add("memoryInit", copyArgs+"MemoryInit $9", 3, Void)
	add("dataDrop", "DataDrop $9", 0, Void)
	add("initFuncs", copyArgs+"TableInit $11,$3", 3, Void)
	add("dropFuncs", "ElemDrop $11", 0, Void)
	add("initExterns", copyArgs+"TableInit $12,$7", 3, Void)
	add("dropExterns", "ElemDrop $12", 0, Void)

	file, err := Parse(ArchWASM, source.String())
	if err != nil {
		t.Fatal(err)
	}
	bindings := wasmModuleTestBindings()
	opt := Options{TargetTriple: triple, Goarch: "wasm", Sigs: sigs, WASMModule: bindings}
	ir, err := Translate(file, opt)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(cmd *exec.Cmd) {
		t.Helper()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd.Path, err, out)
		}
	}
	obj := filepath.Join(dir, "consumer.o")
	cmd := exec.Command(llc, "-filetype=obj", "-o", obj, "-")
	cmd.Stdin = strings.NewReader(runOptO2(t, ir))
	run(cmd)

	tables := filepath.Join(dir, "tables.o")
	cmd = exec.Command(mc, "-triple=wasm32", "-mattr=+reference-types,+bulk-memory", "-filetype=obj", "-o", tables, "-")
	cmd.Stdin = strings.NewReader(`
.tabletype externs, externref, 2, 6
.globl externs
externs:
.tabletype source_refs, externref, 3, 8
.globl source_refs
source_refs:
.tabletype funcs, funcref, 2, 6
.globl funcs
funcs:
`)
	run(cmd)

	consumer := filepath.Join(dir, "consumer.wasm")
	run(exec.Command(linker, "--no-entry", "--export-all", "--export=externs", "--export=source_refs",
		"--export=funcs", "--import-undefined", "-o", consumer, obj, tables))
	run(exec.Command(node, "-e", `
const fs = require("fs");
const load = (path, imports) => new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(path)), imports).exports;
let provider;
const segments = {};
for (const name of ["memory_init", "data_drop", "func_init", "func_drop", "extern_init", "extern_drop"])
  segments[name] = (...args) => provider[name](...args);
const f = load(process.argv[1], {segments});
provider = load(process.argv[2], {shared: {memory: f.memory, funcs: f.funcs, externs: f.externs}});
function check(ok, name) { if (!ok) throw Error(name); }
function trap(call, name) {
  try { call(); } catch (e) { if (e instanceof WebAssembly.RuntimeError) return; throw e; }
  throw Error(name+" did not trap");
}
function entries(tab) { return Array.from({length: tab.length}, (_, i) => tab.get(i)); }
function equal(a,b) { return a.length===b.length && a.every((v,i)=>v===b[i]); }

const a={}, b={}, c={};
f.source_refs.set(0,a); f.source_refs.set(1,b); f.source_refs.set(2,c);
f.externs.set(0,b); f.externs.set(1,c);
check(f.size()===2, "size");
check(f.grow(0,2)===2 && equal(entries(f.externs),[b,c,a,a]), "grow and initialize");
check(f.grow(2,3)===-1 && f.size()===4, "growth maximum");
check(f.grow(2,-1)===-1 && f.size()===4, "growth unsigned delta");
f.fill(1,2,2);
check(equal(entries(f.externs),[b,c,c,a]), "fill");
f.copyCross(1,0,3);
check(equal(entries(f.externs),[b,a,b,c]), "copy destination/source order");
f.copyOverlap(0,1,3);
check(equal(entries(f.externs),[a,b,c,c]), "copy overlapping left");
f.copyOverlap(1,0,3);
check(equal(entries(f.externs),[a,a,b,c]), "copy overlapping right");
const saved = entries(f.externs);
trap(()=>f.fill(3,0,2), "fill past end");
trap(()=>f.copyCross(2,0,3), "copy destination past end");
trap(()=>f.copyCross(0,2,2), "copy source past end");
f.copyCross(4,3,0);
f.fill(4,0,0);
trap(()=>f.copyCross(5,3,0), "zero-length past end");
trap(()=>f.getUnused(-1), "unused table.get");
check(equal(entries(f.externs),saved), "table traps must not partially write");

f.initFuncs(0,1,1);
check(f.funcs.get(0)()===73 && f.funcs.get(1)===null, "funcref table.init");
trap(()=>f.initFuncs(1,0,2), "table.init destination past end");
trap(()=>f.initFuncs(1,2,1), "table.init source past end");
check(f.funcs.get(1)===null, "table.init traps must not partially write");
check(f.growFuncs(2)===2 && f.funcs.get(3)===null, "funcref grow");
f.clearFuncs(0,1);
check(f.funcs.get(0)===null, "funcref fill");
f.dropFuncs(); f.dropFuncs();
f.initFuncs(4,0,0);
trap(()=>f.initFuncs(0,1,0), "dropped element zero-length offset");
trap(()=>f.initFuncs(0,0,1), "dropped element nonempty read");

f.initExterns(1,0,2);
check(equal(entries(f.externs),[a,null,null,c]), "externref table.init");
f.dropExterns(); f.dropExterns();
trap(()=>f.initExterns(0,0,1), "dropped externref segment");
check(f.growNullExtern(1)===4 && f.externs.get(4)===null, "externref null grow");

const bytes = new Uint8Array(f.memory.buffer);
f.memoryInit(32,1,3);
check(equal(bytes.slice(32,35),[98,99,255]), "memory.init");
bytes[bytes.length-1]=17;
trap(()=>f.memoryInit(bytes.length-1,0,2), "memory.init destination past end");
trap(()=>f.memoryInit(32,3,2), "memory.init source past end");
check(bytes[bytes.length-1]===17 && bytes[32]===98, "memory.init traps must not partially write");
f.memoryInit(bytes.length,4,0);
trap(()=>f.memoryInit(bytes.length+1,4,0), "memory.init zero-length bounds");
f.dataDrop(); f.dataDrop();
f.memoryInit(bytes.length,0,0);
trap(()=>f.memoryInit(32,1,0), "dropped data zero-length offset");
trap(()=>f.memoryInit(32,0,1), "dropped data nonempty read");
`, consumer, filepath.Join("testdata", "conformance", "wasm", "passive-segments.wasm")))
}

func TestWasmModuleBindingValidation(t *testing.T) {
	for _, tc := range []struct {
		body    string
		want    string
		context bool
	}{
		{"TableSize $71\nDrop", "has no module binding", true},
		{"MemoryInit $8", "has no module binding", true},
		{"MemoryInit $9,$1", "memory 0", true},
		{"TableInit $11,$7", "has no module binding", true},
		{"DataDrop $4294967296", "unsigned 32-bit", false},
		{"TableCopy $7", "index immediates", false},
		{"TableCopy $7,$3", "same reference type", false},
		{"I32Const $0\nRefNull $0x70\nI32Const $1\nTableFill $7", "expects ptr addrspace(10)", false},
		{"I64Const $0\nTableGet $7\nDrop", "expects i32", false},
		{"RefNull $0x7f\nDrop", "type code", false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			file, err := Parse(ArchWASM, "TEXT f(SB),NOSPLIT,$0\n"+tc.body+"\nRET")
			if err != nil {
				t.Fatal(err)
			}
			_, err = Translate(file, Options{
				TargetTriple: "wasm32-unknown-unknown", Goarch: "wasm",
				Sigs: map[string]FuncSig{"f": {Name: "f", Ret: Void}}, WASMModule: wasmModuleTestBindings(),
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrProbeNeedsContext) != tc.context {
				t.Fatalf("got %v, want %q (context=%v)", err, tc.want, tc.context)
			}
		})
	}
}

func TestWasmModuleBindingsViaGoModule(t *testing.T) {
	const triple = "wasm32-unknown-unknown"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "bulk.go", "package bulk; func probe()", 0)
	if err != nil {
		t.Fatal(err)
	}
	config := types.Config{Sizes: types.SizesFor("gc", "wasm")}
	pkg, err := config.Check("bulk", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := []byte("TEXT ·probe(SB),4,$0-0\nTableSize $7\nDrop\nDataDrop $9\nRET")
	translated, err := TranslateGoModule(GoPackage{Path: "bulk", Types: pkg, Syntax: []*ast.File{file}}, source, GoModuleOptions{
		GOOS: "js", GOARCH: "wasm", TargetTriple: triple, WASMABI: WASMABIGo, WASMModule: wasmModuleTestBindings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer translated.Module.Dispose()
	ir := translated.Module.String()
	for _, want := range []string{"@externs = external addrspace(1) global", "@llvm.wasm.table.size(ptr addrspace(1) @externs)", `"wasm-import-name"="data_drop"`} {
		if !strings.Contains(ir, want) {
			t.Errorf("Go module lowering omitted %s", want)
		}
	}
	verifyLLVMWithTargetLLC(t, ir, triple)
}
