package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var goFormatDiagnostics = regexp.MustCompile(`(?:^|[ (])formats\.s:([0-9]+)(?::|\))`)
var goFormatSymbols = regexp.MustCompile(`(?:^|\n)asm: <unlinkable>\.probe([0-9]+):`)

// filterGoFormats validates each concrete candidate before grouping it into a
// form. An encoder operand class can span both valid and invalid arrangements.
func filterGoFormats(goroot, goos, goarch string, candidates []formatCandidate) ([]formatCandidate, error) {
	goCommand := filepath.Join(goroot, "bin", "go")
	if runtime.GOOS == "windows" {
		goCommand += ".exe"
	}
	dir, err := os.MkdirTemp("", "plan9asm-go-formats-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	var wasmNames map[string]string
	if goarch == "wasm" {
		path := filepath.Join(goroot, "src", "cmd", "internal", "obj", "wasm", "anames.go")
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		wasmNames = map[string]string{}
		for _, match := range reOpcodeName.FindAllSubmatch(src, -1) {
			name := string(match[1])
			wasmNames[normalizeOp(name)] = name
		}
	}

	env := append(os.Environ(), "GOROOT="+goroot, "GOTOOLCHAIN=local", "GOOS="+goos, "GOARCH="+goarch)
	if goarch == "arm64" {
		// Go's SVE encoder is gated by GOEXPERIMENT=simd. Older SDKs
		// without this experiment cannot accept the setting.
		path := filepath.Join(goroot, "src", "internal", "goexperiment", "exp_simd_on.go")
		if _, err := os.Stat(path); err == nil {
			experiments := strings.Trim(os.Getenv("GOEXPERIMENT")+",simd", ",")
			env = append(env, "GOEXPERIMENT="+experiments)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := func(source []byte) ([]byte, error) {
		if err := os.WriteFile(filepath.Join(dir, "formats.s"), source, 0600); err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, goCommand, "tool", "asm", "-e", "-o", "formats.o", "formats.s")
		cmd.Dir = dir
		cmd.Env = env
		return cmd.CombinedOutput()
	}
	if out, err := run([]byte("TEXT ·probe(SB),4,$0-0\nRET\n")); err != nil {
		return nil, fmt.Errorf("could not start Go asm for %s/%s: %w\n%s", goos, goarch, err, out)
	}

	var accepted []formatCandidate
	var check func([]formatCandidate) error
	check = func(batch []formatCandidate) error {
		for len(batch) != 0 {
			var src bytes.Buffer
			for i, candidate := range batch {
				line := candidate.line
				if strings.ContainsAny(line, "\r\n") {
					return fmt.Errorf("format candidate spans multiple lines: %q", line)
				}
				op, args, _ := strings.Cut(line, " ")
				if name := wasmNames[op]; name != "" {
					line = name + " " + args
				}
				// The label gives local branches an in-function target. Omit
				// the return so the x86 encoder can validate a standalone PUSH.
				fmt.Fprintf(&src, "TEXT ·probe%d(SB),0,$0-0\n%s\ntarget: NOP\n", i, line)
			}
			output, err := run(src.Bytes())
			if err == nil {
				accepted = append(accepted, batch...)
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rejected := goFormatRejected(output, len(batch))
			if len(rejected) == 0 {
				// Some encoder diagnostics lack source positions, and some
				// invalid combinations panic inside the encoder. Isolate them.
				if !bytes.Contains(output, []byte("asm: ")) && !bytes.Contains(output, []byte("cmd/internal/obj/")) {
					return fmt.Errorf("Go asm failed: %w\n%s", err, output)
				}
				if len(batch) == 1 {
					return nil
				}
				mid := len(batch) / 2
				if err := check(batch[:mid]); err != nil {
					return err
				}
				batch = batch[mid:]
				continue
			}
			survivors := make([]formatCandidate, 0, len(batch)-len(rejected))
			for i, candidate := range batch {
				if !rejected[i] {
					survivors = append(survivors, candidate)
				}
			}
			batch = survivors
		}
		return nil
	}
	if err := check(candidates); err != nil {
		return nil, fmt.Errorf("validate Go formats for %s/%s: %w", goos, goarch, err)
	}
	return accepted, nil
}

func goFormatRejected(output []byte, count int) map[int]bool {
	rejected := make(map[int]bool)
	for _, line := range bytes.Split(output, []byte("\n")) {
		for _, match := range goFormatDiagnostics.FindAllSubmatch(line, -1) {
			n, err := strconv.Atoi(string(match[1]))
			if err == nil && n > 0 && n <= count*3 {
				rejected[(n-1)/3] = true
			}
		}
	}
	for _, match := range goFormatSymbols.FindAllSubmatch(output, -1) {
		i, err := strconv.Atoi(string(match[1]))
		if err == nil && i < count {
			rejected[i] = true
		}
	}
	return rejected
}
