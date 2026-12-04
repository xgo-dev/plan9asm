# Plan 9 assembly instruction coverage

This document defines the path to complete support for the Go assembler's Plan
9 syntax. Coverage is measured by architecture, instruction family, opcode,
and operand form. An opcode name by itself is not a support claim.

The library targets 386, amd64, arm, arm64, and wasm, which is the complete set
of independent Go architectures consumed by LLGo's Plan 9 assembly path. Named
embedded targets may use other physical LLVM backends, but they borrow an arm
or wasm GOARCH for source selection and are not additional Go Plan 9 assembly
instruction sets. The cross-version official inventory and semantic gates
cover all five architectures. The 386 and amd64 lowerers share x86
implementation code, but their registers, address widths, valid opcodes, and
runtime ABI differ. ARM and ARM64 are separate instruction sets. ARM64 also
distinguishes scalar, NEON, and SVE families.

## Sources of truth

There is no version-independent "Plan 9 instruction set" that can be imported
as a complete oracle. Go's assembler uses Plan 9 syntax for a distinct,
semi-abstract instruction set, and its accepted language evolves with the Go
toolchain. Coverage therefore uses the union of Go 1.20 through the latest
supported release, through these increasingly strong layers:

1. Official opcode namespace
   - `cmd/internal/obj/x86/anames*.go`
   - `cmd/internal/obj/arm/anames*.go`
   - `cmd/internal/obj/arm64/anames*.go`
   - `cmd/internal/obj/wasm/anames*.go`
2. Official architecture encoder tables
   - x86 `optab`, `ytab`, `ymovtab`, and generated AVX/EVEX tables
   - ARM and ARM64 `optab` rows and their alias mappings
   - generated ARM64 instruction encoders, including SVE
   - these tables are the authority for legal abstract operand classes
   - wasm is emitted directly by `wasmobj.go` and has no equivalent operand-
     class table, so its inventory rows are explicitly opcode-only
   - reference tree: <https://github.com/golang/go/tree/go1.27.1/src/cmd/internal/obj>
3. Official positive assembler testdata
   - `cmd/asm/internal/asm/testdata`
   - this supplies concrete, architecture-valid operand forms
   - Go has no wasm file in this directory, so the wasm positive corpus is the
     official `.s` set selected from GOROOT for `js/wasm`
   - reference tree: <https://github.com/golang/go/tree/go1.27.1/src/cmd/asm/internal/asm/testdata>
4. Go architecture decoder corpora
   - `golang.org/x/arch/<arch>/<arch>asm/testdata`
   - these contain a substantially larger encoding-to-Plan-9-printing corpus
     than the compiler's positive assembler tests
   - decoder output is supplemental rather than syntax authority, so every
     candidate form must first pass the matching native `go tool asm`
   - pinned reference: <https://github.com/golang/arch/tree/v0.31.0/arm64/arm64asm/testdata>
5. Selected standard-library assembly
   - lower-case `.s` files selected by `go list -json std` for each
     GOOS/GOARCH
6. Reduced real-world issue and pull-request regressions
   - each case links back to its report in the conformance manifest
   - the reduced instruction must first be accepted by the native Go assembler
7. Public Go module ecosystem assembly
   - `index.golang.org` supplies the chronological public module-version feed
   - `proxy.golang.org/cached-only` supplies ZIP metadata without executing code
   - discovered modules are resolved to `@latest`, then their complete package
     and target matrix is checked before a version is pinned
8. Executable semantic conformance cases
   - `testdata/conformance`
   - the same assembly is run once with the native Go assembler and once after
     plan9asm-to-LLVM translation

The x86 opcode and encoder tables are shared by 386 and amd64 and are therefore
a common inventory, not proof that every listed form is legal in both modes.
Native assembly of generated concrete cases supplies that mode check. Positive
testdata is useful but not complete: for example, the Go 1.27 386 corpus
observes only 21 opcodes from the shared 1,600-name x86 namespace.

`x/arch` is deliberately not treated as a second assembler specification. Its
Plan 9 case files originate from instruction decoding and formatting, and can
therefore contain reserved encodings or printed operands that the Go assembler
correctly rejects. The ARM64 supplemental gate scans the complete pinned
decoder corpus, then separately filters the completed scalar families through
Go's native assembler before requiring plan9asm lowering support.

## Coverage states

- name claimed: a lowerer contains the opcode name; this is informational only
- supported form: an instruction with this operand shape passes the real
  lowering pipeline
- context required: the instruction depends on a frame slot, a preceding flag
  write, a REP successor, or a function-local PC target and must be judged by
  full-file compilation
- unsupported form: parsing succeeded but the real lowerer rejected it
- runtime verified: a manifest case is compiled and run through both the Go
  assembler and plan9asm/LLVM with identical expected results
- compile-only policy: privileged, trapping, or environment-dependent
  instructions; these require parser, lowering, and object compilation checks
  but are never executed merely for coverage

Reserved or invalid encodings can be tested for rejection. A valid form whose
ISA leaves some results undefined has no portable expected value for those
results. Privileged execution needs an appropriate system context. Functional
differential tests can check the data effects of non-temporal accesses, and
object disassembly can check the hint's opcode. Cache behavior needs hardware
measurements separate from these conformance gates.

The scanner reports name, encoder-table, form-lowering, context-required,
unsupported, and runtime-verified coverage separately. Compile-only is an
execution policy recorded by conformance metadata rather than a lowering
status. In particular, `XORB reg,reg` does not imply `XORB reg,mem`.

## Definition of complete

A runnable user-mode operand form is complete only when:

1. the Go assembler accepts its conformance source;
2. plan9asm parses and lowers it;
3. LLVM compiles the emitted IR;
4. both native Go assembly and the LLVM object execute and produce the same
   checked result; and
5. the form is listed in `testdata/conformance/manifest.json`.

A context-dependent form must additionally pass the full standard-library or
package corpus compiler. A compile-only form must have an explicit reason and
must pass object compilation where the target supports it.

Complete architecture support means every encoder-table operand class in the
Go 1.20-to-latest union has at least one native-Go-accepted concrete case, zero
unexpected parser failures, and zero unsupported runnable forms. Every safe
user-mode form must compile, link, and execute against the native Go oracle;
compile-only forms must carry an explicit reason and still compile and link.
The complete opcode and encoder-form catalogs remain visible even where
implementation or concrete-case generation is still pending.

## Private x86 floating-point state spills

On an explicit native x86 target, `FXSAVE`/`FXRSTOR` and their 64-bit
encodings support a matched spill and reload in one basic block. The sequence
uses `FINIT` to establish masked x87 exceptions, then aligns a private frame
address with `LEA off(SP), reg`, `ADD $15, reg`, and `AND $-16, reg`. Use
the native register width for those three instructions and reserve 512 bytes
plus the alignment padding in the `TEXT` frame. The address and image are
private to the spill sequence, with direct inspection and calls rejected.
The reload restores x87/MMX, the architectural XMM lanes, and MXCSR.

The standard-layout `XSAVE`/`XRSTOR` variants support the x87, SSE and AVX
components in the same private form. Use 64-byte alignment and reserve 576 bytes
plus alignment padding, or 832 bytes plus padding when saving AVX. Zero the
64-byte header at offset 512 with contiguous 4-byte stores on 386 or 8-byte
stores on amd64. Set `MOVL $mask, AX` and `MOVL $0, DX` immediately before each
instruction, with a literal mask from 0 through 7. The restore can request a
subset of the saved components. The translated code honors XCR0, including
leaving the destination and MXCSR alone when their requested components are
disabled. Saving x87 still requires masked exceptions established with
`FINIT`. Execution requires CPU and OS support for XSAVE. Additional
components, compacted formats and externally visible images are unsupported.

## Commands

Generate a complete JSON opcode, encoder-table form, and observed concrete-form
report:

    go run ./cmd/plan9asmscan \
      -corpus go-asm \
      -goroot "$(go env GOROOT)" \
      -goos linux \
      -goarch amd64 \
      -repo-root . \
      -format json \
      -out /tmp/go-asm-amd64.json

Generate the human-readable family summary by changing `-format` to
`md`. Repeat with `386`, `arm`, `arm64`, and `wasm`; use `-goos js` for wasm.

Run the cross-version regression gate:

    scripts/check-go-asm-coverage.sh

Run the generated operand-format gate with Go 1.27 and LLVM 22:

    scripts/check-go-format-objects.sh

This gate uses `-corpus go-formats -verify-obj`. It checks each generated
candidate with the selected SDK's `go tool asm` before grouping instructions
by operand shape. ARM64 uses `GOEXPERIMENT=simd` on SDKs with the SVE encoder.
The gate then compiles all distinct inputs for each form classified
as supported. An object failure on any input fails object verification for
that form. The broader `-corpus formats` mode also probes synthetic
combinations outside the Go assembler's accepted syntax and encodings.
Context-dependent and explicitly unsupported forms remain in the report.

Run the selected standard-library corpus through parser, form-level lowering,
whole-file translation, and LLVM object compilation:

    scripts/check-stdlib-corpus.sh

Run the pinned, complete `x/arch` ARM64 Plan 9 decoder corpus and the
native-Go-accepted family subset:

    scripts/check-arm64-plan9-corpus.sh

The decoder includes two store-exclusive encodings that Go rejects as
architecturally constrained unpredictable. In `STLXR R9, (R7), R9` the status
register overlaps the stored value. In `STXRW R29, (R27), R27` it overlaps
the address. The scanner groups instances by operand kinds, so a rejected
instance marks its whole form unsupported in the decoder report. The
native-Go-accepted subset is checked separately.

Discover public modules containing Go assembly from the official index:

    go run ./cmd/plan9asmdiscover \
      -since 2025-01-01T00:00:00Z \
      -limit 2000 \
      -out /tmp/plan9asm-discovery.json

Continue at the exact cursor returned by the previous batch:

    go run ./cmd/plan9asmdiscover \
      -since "$(jq -r .next_since /tmp/plan9asm-discovery.json)" \
      -limit 2000 \
      -out /tmp/plan9asm-discovery-next.json

To resume or deliberately rescan an overlapping range without repeating
completed work, load every earlier report as scan state:

    go run ./cmd/plan9asmdiscover \
      -since 2025-01-01T00:00:00Z \
      -limit 2000 \
      -seen-report /tmp/plan9asm-discovery.json \
      -seen-report /tmp/plan9asm-discovery-next.json \
      -out /tmp/plan9asm-discovery-resumed.json

Each report's `scanned` array records every successfully inspected exact
`module@version`, including modules with no assembly. `-seen-report` skips only
those exact versions, so a newly published version is still inspected. Failed
versions are listed with their version in `failures`, are not added to
`scanned`, and are retried on a later run. Reports are incremental rather than
cumulative, hence every earlier report must be passed when ranges overlap.

Use `-limit 0` to continue until the current end of the feed. The discovery
step reads ZIP directory metadata with ranged requests, retries transient
index/proxy failures, ignores `testdata`, zero-byte, and comment-only assembly
placeholders, and requires a `.go` file beside a `.s` file so vendored non-Go
assembler trees are not reported as packages.
Its architecture field is a filename-based triage hint; the corpus runner's
`go list` result is the authoritative source-selection check.

After discovery, run every pinned third-party library suite:

    scripts/check-reported-library-corpus.sh

The machine-readable manifest is
`testdata/corpus/reported-libraries.json`. Each entry records whether it came
from an llgo issue or the ecosystem scan, the module version, and the exact
assembly package/file inventory for every target in the complete 386, amd64,
ARM, ARM64, and WebAssembly matrix.
The runner verifies that the pinned version is still the module's `@latest`.
If the latest release cannot build on the matrix, a `blocked_latest` entry
records that exact version and the reason. The runner continues testing the
last buildable pin and requests a pin review when a new release appears. It
uses `<module>/...` to examine every package and LLVM-compiles every selected
`.s` file. Missing target
reports, newly added or removed assembly packages/files, package-load errors,
translation errors, and object-compilation errors all fail the suite.
Package ownership is matched by exact module path, so a v1 suite cannot
silently include a nested `/v2` module that happens to share its import prefix.

The currently tracked reports are:

- `xgo-dev/llgo#2464`: `github.com/coder/websocket v1.8.15`
- `xgo-dev/llgo#2552`: `github.com/klauspost/compress v1.20.0`
- `xgo-dev/llgo#2576`: `github.com/tmthrgd/go-hex` at its latest pseudo-version

The ecosystem scan also pins these modules:

- `github.com/RoaringBitmap/roaring v1.9.4`
- `github.com/anacrolix/mmsg v1.1.1`
- `github.com/btcsuite/fastsha256 v0.0.0-20160815193821-637e65642941`
- `github.com/cespare/xxhash v1.1.0`
- `github.com/cespare/xxhash/v2 v2.3.0`
- `github.com/dchest/siphash v1.2.3`
- `github.com/dgryski/go-bits v0.0.0-20180113010104-bd8a69a71dc2`
- `github.com/dgryski/go-marvin32 v0.0.0-20240117220238-0d39e8c5a8a9`
- `github.com/golang/snappy v1.0.0`
- `github.com/klauspost/cpuid v1.3.1`
- `github.com/klauspost/cpuid/v2 v2.4.0`
- `github.com/klauspost/reedsolomon v1.14.2`
- `github.com/minio/highwayhash v1.0.4`
- `github.com/modern-go/gls v0.0.0-20250215024828-78308f6bb19d`
- `github.com/pierrec/lz4/v4 v4.1.30`
- `github.com/stevvooe/resumable v0.0.0-20180830230917-22b14a53ba50`
- `github.com/tmthrgd/go-bitwise v0.0.0-20190904053232-1430ee983fca`
- `github.com/tmthrgd/go-popcount v0.0.0-20190904054823-afb1ace8b04f`
- `github.com/zeebo/this v1.0.0`
- `golang.org/x/net v0.59.0`
- `golang.org/x/sys v0.48.0`

Run one library independently by its manifest id:

    scripts/check-reported-library-corpus.sh coder-websocket

The compatibility wrappers remain available:

    scripts/check-coder-websocket.sh
    scripts/check-klauspost-compress.sh
    scripts/check-go-hex.sh

For an offline run against the reproducibly pinned versions, disable only the
online `@latest` comparison; the complete package and target scan still runs:

    PLAN9ASM_CORPUS_CHECK_LATEST=false \
      scripts/check-reported-library-corpus.sh

CI derives an independent, non-fail-fast matrix job for every manifest entry,
so adding an issue-reported or ecosystem-discovered library automatically
creates its own test suite.

Select an explicit cross-target subset with `PLAN9ASM_CORPUS_TARGETS`, for
example:

    PLAN9ASM_CORPUS_TARGETS=linux/386,linux/amd64,linux/arm,linux/arm64 \
      scripts/check-stdlib-corpus.sh

An unversioned Linux architecture expands to every Go architecture setting
supported by the selected toolchain. The authoritative level matrix covers
`GO386={sse2,softfloat}`, `GOAMD64=v1..v4`, `GOARM=5/6/7` plus each available
hardfloat/softfloat counterpart, `GOARM64=v8.0..v8.9` and `v9.0..v9.5` plus
the `lse` and `crypto` extension boundaries, and all four combinations of
`GOWASM={satconv,signext}` for both `js/wasm` and `wasip1/wasm`. Go 1.20 and
Go 1.21 use their implicit ARM64 v8.0 baseline; GOARM64 became configurable in
Go 1.23, while GOARM float suffixes became configurable in Go 1.22.

Run the executable semantic cases:

    go test . -run 'Test.*Conformance' -count=1

On Linux/amd64, the opt-in cross-execution smoke translates for all four native
conformance architectures, emits target objects with LLVM, links them with the
matching Linux cross compiler, and executes 386/ARM/ARM64 through QEMU:

    PLAN9ASM_CROSS_EXEC=1 \
      go test . -run '^TestCrossLinuxRuntimeMatrix$' -count=1 -v

CI treats Linux as the authoritative coverage host. Go 1.20 through Go 1.27
each scan, translate, and object-compile the complete Linux architecture-level,
Darwin, Windows, `js/wasm`, and `wasip1/wasm` target matrix from Linux. Every
supported Go version runs the root compile/link/run conformance suite and its
official architecture inventory. The latest Go additionally runs the four-
architecture Linux link/execution smoke. macOS and Windows jobs on the latest
Go release are auxiliary host-integration checks, not the only source of
target coverage.
The SVE cross-runtime test compares interleaved structure loads and stores,
index generation, and B/H/S/D ZIP, UZP and TRN operations against Go assembler
output at 128-, 256- and 512-bit vector lengths under QEMU. A second test checks
first-fault and non-faulting loads across a protected page and compares both
the accessible data and FFR. It also checks fixed-block replication at 128,
256, 384 and 512 bits. The octaword variants run at lengths of at least 256 bits. The
SVE2.1 gate uses QEMU 10.1 or later to execute Go assembler and LLVM outputs
for predicate counter operations and two- and four-register contiguous
loads and stores. It compares masked memory, NZCV, and the shared P/PN
register bits. Non-temporal forms also have an instruction-selection check.
The same gate covers quadword structure loads and stores and permutations at
128, 256, 384, 512 and 1024 bits. The F64MM `.Q` permutations execute from
256 bits onward. A vector-length guard is also exercised at 128 bits to
check that optimization keeps the potentially trapping instruction in its
original control flow.
The gather/scatter checks cover unscaled scalar offsets, low-doubleword vector
bases and guard-page masking. The predicate checks compare both masks of a
`PWHILE` pair, including lengths that cross the register boundary. They also
exercise the address-conflict forms `PWHILERW` and `PWHILEWR` and compare NZCV
against the Go assembler output.
The address and predicate-move checks cover `ZADR` scaling and 32-bit index
extension, plus both directions of `ZPMOV` for each legal lane. They compare
the full destination register to check zeroing and lane preservation.
The SVE data-processing gate also compares widening, narrowing, shifts,
multiply and accumulate, permutation, and integer and floating-point reduction
and conversion. Each predicate input is exercised with a mixed mask and an
empty mask. For newer zeroing encodings the oracle uses the corresponding
merging machine instruction with a cleared destination. The added floating-
point operations require ordered floating-point effects when the function
explicitly accesses FPCR or FPSR. Such combinations currently require context.
The extended checks cover predicate selection and iteration with NZCV,
byte and halfword MATCH, widening polynomial multiply, AES and SM4,
packed table lookup, complex arithmetic, bfloat16, and integer and floating
matrix operations. FMMLA with doubleword elements executes only at vector
lengths of at least 256 bits. A guarded dead-result case checks that optimization
preserves the potentially trapping instruction and its control flow.
The Go spelling `PSEL Pm.B, Pn.B, Pg, Pd.B` uses the encoding of predicate
SEL. The MOVPRFX tests pair it with a compatible merging ZADD in the same block.

Set `PLAN9ASM_SVE2P2_QEMU` to a QEMU build with SVE2.2 and LUT support to run
`TestARM64SVE2p2RoundExpandAndLookup`. It compares native Go encodings at
128, 256, 384, 512, and 1024 bits. It covers bounded-integer rounding with
FPCR and FPSR, predicate first/last indices, expand, absolute min/max, zeroing
narrowing conversions, and single- and double-register lookup tables. The
single-register halfword `ZLUTI4` also has a vector-length guard test at 128 bits.

The same QEMU setting enables `TestARM64SVEFP8AndCryptoTuples` on builds with
the FP8 and SVE AES2 extensions. It compares FP8 conversion, dot products,
multiply-accumulate and matrix multiply over four FPMR settings, as well as
two- and four-register AES rounds and quadword polynomial multiply and
accumulate. The test includes overlapping source and destination registers
and compares the whole output tuple, plus FPSR for FP8.

The official corpus still rejects the checked-pointer arithmetic forms,
half-to-single `ZFMMLA`, and exception-level operations. SVE2.3 forms in the
generated corpus also require a newer execution backend. The current QEMU
reference traps on those instructions. Go assembler acceptance of conflicting
lane spellings is kept separate from valid architectural operand coverage.

The x86 execution tests cover 386 word register saves and the x87 examine,
extract, scale, and partial-remainder operations. The portable x87 path uses
full binary80 precision for `FSCALE` and a bounded partial quotient in
`FPREM` and `FPREM1`. The tests drive partial remainders through convergence
and compare the completed remainder and quotient flags on x86 hardware.
For a QEMU run, directed checks cover the status bits where that emulator
differs from the hardware specification.
The eight x87 transcendental instructions use native x87 execution.
`FPTAN` and `FSINCOS` track the conditional push by comparing hardware TOP
before and after the instruction. The software mode reports that these
operations require hardware lowering. The ABI0 checker recognizes in-range x87 constants and requires every
consumed stack slot to be defined on all reaching paths.

Cross object compilation and cross execution are reported separately:
successful `.o` generation alone is not an executable conformance claim.

## Go 1.20 through Go 1.27 differences

The checked baseline stores a fingerprint for every Go minor version and
architecture. `scripts/check-go-asm-coverage.sh` requires an exact coverage
fingerprint match on Go 1.27, and enforces monotonic non-regression on older
Go releases (`supported_forms` must not decrease and `unsupported_forms` must
not increase, with zero parse failures).

This version range describes the union of official namespaces, encoder tables,
and assembler source corpora. The executable conformance cases are shared when
Go versions accept the same form; they are not duplicated once per Go release.
Linux/amd64 CI compiles, links, and runs the root conformance suite with every
Go version from 1.20 through 1.27. `cmd/plan9asm` and `cmd/plan9asmll` retain
their own Go 1.24 module requirement, so older validation lanes build the
package-oriented tool once with the latest Go and then run it against the
selected older GOROOT.

The encoder-table union across Go 1.20 through Go 1.27 is:

| GOARCH | encoder opcodes | encoder operand forms |
|---|---:|---:|
| 386 | 1603 shared x86 opcodes | 4998 shared x86 forms |
| amd64 | 1603 shared x86 opcodes | 4998 shared x86 forms |
| arm | 144 | 528 |
| arm64 | 1255 | 4396 |
| wasm | 464 opcode names | 464 opcode-only inventory rows |

These are abstract encoder forms, not runtime support claims. The larger ARM64
union is intentional: operand-class names and generated SVE encoders evolve
between releases, so using only the newest tree would lose forms that existed
in earlier supported releases.

The Go 1.27 `go-asm` snapshot reports three separated verification metrics per architecture:

1. **`ir_generated_forms`**: concrete forms that lower to LLVM IR without error.
2. **`object_compiled_forms`** (`-verify-obj`): forms whose emitted IR is compiled by **LLVM 22 `llc -filetype=obj -o <tmp.o>`** into a real non-empty object file (`0` object-emission failures).
3. **`diff_verified_forms`, `diff_expected_only_forms`, & `hw_pending_forms`** (`-diff-report <file>`): populated **strictly from an actual per-input differential execution report** (never copied from the static manifest). Each executed case records its `verification_mode` (`"native_diff"` when every input was compared bit-for-bit against Go's native assembler oracle vs `"expected_value_only"` when only expected-value checks ran); only `"native_diff"` cases with `compared_inputs > 0` and `failed_inputs == 0` contribute to `diff_verified_forms` and `diff_report_compared_inputs`. Without `-diff-report`, `diff_report_loaded` is `false` and `diff_verified_forms` is `0`, while the static manifest counts remain visible separately under `manifest_execute_forms` and `manifest_hw_gated_forms`.

See `testdata/coverage/go-asm-baseline.json` for the observed form counts by
Go version and architecture. The Go encoder inventory counts operand classes.
The official test corpus exercises concrete operands. A single encoder row
can contribute several observed forms, and some rows have no corpus example.

The differential report associates a completed fixture with the instruction
forms listed for that fixture. Its counts describe coverage at fixture
granularity. Individual branch paths, lane values, operand combinations and
hardware features may require additional cases. Use the case IDs and input
counts when comparing semantic coverage. The scanner checks the report's
target and toolchain provenance, and validates its case totals before using it.

Run the mandatory amd64 machine-code differential gate and produce an
execution-traceable coverage report (fails loudly on amd64 if LLVM 22 is
missing or zero cases execute):

    rm -f /tmp/amd64-diff.json
    PLAN9ASM_REQUIRE_AMD64_DIFF=1 PLAN9ASM_DIFF_REPORT_OUT=/tmp/amd64-diff.json \
      go test -v -count=1 -run '^(TestAMD64ConformanceNativeGo|TestAMD64ConformanceLLVMRuntime|TestAMD64MachineCodeDifferentialGate|TestTranslateGoModuleAMD64X87StackAndConstants|TestAMD64PackedStringNativeDifferential|TestAMD64AVX512SpecialFPMachineCode|TestAMD64AVX512ERMachineCode)$' .

    go run ./cmd/plan9asmscan \
      -corpus go-asm -goroot "$(go env GOROOT)" -goos linux -goarch amd64 \
      -repo-root . -verify-obj -diff-report /tmp/amd64-diff.json -format json \
      | jq '{llvm: .object_compile_llvm_version, ir: .ir_generated_forms, obj: .object_compiled_forms, diff_loaded: .diff_report_loaded, diff: .diff_verified_forms, hw_pending: .hw_pending_forms, manifest_execute: .manifest_execute_forms, unsupported: .unsupported_catalog}'

The machine-readable cross-version snapshots are in
`testdata/coverage/go-asm-baseline.json`. On Go 1.27, a CI fingerprint mismatch
is blocking and must be investigated at form level before the snapshot is
intentionally updated; on Go 1.20–1.26, any regression in `supported_forms`,
increase in `unsupported_forms`, or parse failure is blocking.

The amd64 differential job also runs the packed-string control matrix and the
EVEX special floating-point matrix. The packed-string cases compare
all eight SSE4.2 and VEX opcodes across all 256 control bytes, including
RFLAGS and the implicit vector result. The EVEX cases compare the complete
destination register and MXCSR using native Go encodings. EVEX execution
requires AVX-512F/DQ/VL or an emulator. Object verification runs even when
the execution host lacks those features. These matrix counts are logged
separately from manifest-indexed differential coverage.

The AVX-512ER matrix covers `VEXP2`, `VRCP28`, and `VRSQRT28` on explicit
x86 targets. The lowerer emits the original instruction, including writemask,
memory broadcasting and SAE. CI compares 76 native Go and LLVM EVEX forms.
The same matrix checks the full ZMM result and MXCSR for 12 inputs per form
on an AVX-512ER host. To execute on an emulator, set
`PLAN9ASM_AVX512ER_RUNNER` to a wrapper that links the three supplied x86-64
objects and prints the unsigned result of calling `round_check`. A return
value of zero means all rows agree. The execution path was checked with Intel
SDE 8.69.1 in Knights Landing mode.

The WebAssembly runtime gate compares explicit Go ABI resume dispatch
against machine code from `go tool asm` in Node, including PC ranges,
unwinding, and stack-frame state. A second gate links tables using LLVM
22 and executes the complete table and passive-segment lifecycle in Node.

### WebAssembly module bindings

Use `Options.WASMModule` or `GoModuleOptions.WASMModule` to bind table and
passive-segment indices to a module's resources. Use a WebAssembly target
triple. With no binding, a module-dependent instruction reports
`ErrProbeNeedsContext`.

- Bind each table index to its linked symbol and reference kind
  (`WASMFuncRef` or `WASMExternRef`). For example, LLVM 22's `llvm-mc` can
  define the table with `.tabletype t, externref, 2, 6`, `.globl t`, and
  `t:`. `TableSize`, `TableGrow`, `TableFill`, `TableGet`, and
  `TableCopy` use native Wasm instructions. Single-table instructions
  default to table 0. `TableCopy $dst,$src` selects two tables, and bare
  `TableCopy` uses table 0 for both.
- Use `RefNull $0x70` for a null funcref or `RefNull $0x6f` for a null
  externref. `TableGet` produces a reference of the bound table's type.
  Reference arguments on the operand stack retain their Wasm type.
- Bind `MemoryInit $data[, $memory]`, `DataDrop $data`,
  `TableInit $elem[, $table]`, and `ElemDrop $elem` to companion Wasm
  function imports. The companion instance owns the actual passive
  segments and shares the translated instance's memory 0 and selected
  tables. The init imports accept `(dest, source, length)` as i32 values
  from the operand stack. Drop imports have no arguments. All return
  void. Link the consumer with those imports and expose the resources
  needed by the companion instance. `MemoryInit` supports wasm32 memory
  0. The import provider can use actual `memory.init`, `data.drop`, `table.init` and `elem.drop`
  operations, as in `testdata/conformance/wasm/passive-segments.wat`.

The Go 1.27 assembler lists the bulk opcodes and omits their required
index immediates. The binding API accepts the indices in source.
Relocatable Wasm objects currently lack relocations for passive segment
indices. The companion instance preserves the native segment lifetime
across init and drop calls. `TestWasmModuleTableAndSegmentExecution`
demonstrates instantiation with shared resources and verifies overlap,
growth limits, drop idempotence, and bounds traps before any writes.

## Adding or changing an instruction

1. Locate the opcode and operand classes in the official encoder inventory.
2. Locate or generate native-Go-accepted concrete cases for every relevant
   operand class and classify the opcode family.
3. Add parser and lowering unit tests.
4. Add or extend a runnable conformance routine and manifest entry.
5. Run the native Go and plan9asm/LLVM semantic checks.
6. Run the standard-library corpus gate.
7. Generate all five architecture reports and inspect changes.
8. Update the cross-version fingerprint only after the change is understood.

For third-party failures, first reduce the source to its official operand form,
record the issue URL in the conformance manifest, and verify that the native Go
assembler accepts it. The Go encoder tables and official tests define the
family and permitted forms; the third-party project is only a final regression
consumer. Fix the instruction family once and add a semantic conformance case
rather than adding a project-specific workaround. The `xgo-dev/llgo#2464`
regression for `XORB reg,mem` and `PUNPCKLQDQ` is the first case tracked this
way.
