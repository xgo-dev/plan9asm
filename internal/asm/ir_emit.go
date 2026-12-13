package asm

import (
	"fmt"
	"strings"
)

// IREmitter provides compact, zero-overhead LLVM IR instruction emission
// helpers shared across architecture backends.
//
// NextTmp returns a fresh SSA name WITHOUT a leading '%' (matching each
// backend context's existing newTmp() convention); every value-producing
// method returns the SSA reference WITH a leading '%' (e.g. "%t42").
type IREmitter struct {
	B       *strings.Builder
	NextTmp func() string
}

// NewIREmitter constructs an IREmitter bound to builder b and name allocator nextTmp.
func NewIREmitter(b *strings.Builder, nextTmp func() string) IREmitter {
	return IREmitter{B: b, NextTmp: nextTmp}
}

func (e IREmitter) raw(format string, args ...interface{}) string {
	t := e.NextTmp()
	fmt.Fprintf(e.B, "  %%%s = "+format+"\n", append([]interface{}{t}, args...)...)
	return "%" + t
}

// Bin emits: %t = <op> <ty> <a>, <b>
func (e IREmitter) Bin(op, ty, a, b string) string {
	return e.raw("%s %s %s, %s", op, ty, a, b)
}

// Unary emits: %t = <op> <ty> <val> (e.g. fneg)
func (e IREmitter) Unary(op, ty, val string) string {
	return e.raw("%s %s %s", op, ty, val)
}

// Cast emits: %t = <op> <srcTy> <val> to <dstTy>
func (e IREmitter) Cast(op, srcTy, val, dstTy string) string {
	return e.raw("%s %s %s to %s", op, srcTy, val, dstTy)
}

func (e IREmitter) ZExt(srcTy, val, dstTy string) string { return e.Cast("zext", srcTy, val, dstTy) }
func (e IREmitter) SExt(srcTy, val, dstTy string) string { return e.Cast("sext", srcTy, val, dstTy) }
func (e IREmitter) Trunc(srcTy, val, dstTy string) string {
	return e.Cast("trunc", srcTy, val, dstTy)
}
func (e IREmitter) Bitcast(srcTy, val, dstTy string) string {
	return e.Cast("bitcast", srcTy, val, dstTy)
}
func (e IREmitter) IntToPtr(srcTy, val string) string { return e.Cast("inttoptr", srcTy, val, "ptr") }
func (e IREmitter) PtrToInt(val, dstTy string) string { return e.Cast("ptrtoint", "ptr", val, dstTy) }

// ICmp emits: %t = icmp <pred> <ty> <a>, <b>
func (e IREmitter) ICmp(pred, ty, a, b string) string {
	return e.raw("icmp %s %s %s, %s", pred, ty, a, b)
}

// FCmp emits: %t = fcmp <pred> <ty> <a>, <b>
func (e IREmitter) FCmp(pred, ty, a, b string) string {
	return e.raw("fcmp %s %s %s, %s", pred, ty, a, b)
}

// Select emits: %t = select i1 <cond>, <ty> <tv>, <ty> <fv>
func (e IREmitter) Select(cond, ty, tv, fv string) string {
	return e.raw("select i1 %s, %s %s, %s %s", cond, ty, tv, ty, fv)
}

// SelectVec emits: %t = select <maskTy> <cond>, <ty> <tv>, <ty> <fv>
func (e IREmitter) SelectVec(maskTy, cond, ty, tv, fv string) string {
	return e.raw("select %s %s, %s %s, %s %s", maskTy, cond, ty, tv, ty, fv)
}

// Load emits: %t = load <ty>, ptr <ptr>
func (e IREmitter) Load(ty, ptr string) string {
	return e.raw("load %s, ptr %s", ty, ptr)
}

// LoadAlign emits: %t = load <ty>, ptr <ptr>, align <align>
func (e IREmitter) LoadAlign(ty, ptr string, align int) string {
	return e.raw("load %s, ptr %s, align %d", ty, ptr, align)
}

// LoadAddrAlign emits: %t = load <ty>, <ptrTy> <ptr>, align <align>
func (e IREmitter) LoadAddrAlign(ty, ptrTy, ptr string, align int) string {
	return e.raw("load %s, %s %s, align %d", ty, ptrTy, ptr, align)
}

// Store emits: store <ty> <val>, ptr <ptr>
func (e IREmitter) Store(ty, val, ptr string) {
	fmt.Fprintf(e.B, "  store %s %s, ptr %s\n", ty, val, ptr)
}

// StoreAlign emits: store <ty> <val>, ptr <ptr>, align <align>
func (e IREmitter) StoreAlign(ty, val, ptr string, align int) {
	fmt.Fprintf(e.B, "  store %s %s, ptr %s, align %d\n", ty, val, ptr, align)
}

// GEP emits: %t = getelementptr <elemTy>, ptr <ptr>, <idxTy> <idx>
func (e IREmitter) GEP(elemTy, ptr, idxTy, idx string) string {
	return e.raw("getelementptr %s, ptr %s, %s %s", elemTy, ptr, idxTy, idx)
}

// ExtractElem emits: %t = extractelement <vecTy> <vec>, <idxTy> <idx>
func (e IREmitter) ExtractElem(vecTy, vec, idxTy, idx string) string {
	return e.raw("extractelement %s %s, %s %s", vecTy, vec, idxTy, idx)
}

// InsertElem emits: %t = insertelement <vecTy> <vec>, <elemTy> <elem>, <idxTy> <idx>
func (e IREmitter) InsertElem(vecTy, vec, elemTy, elem, idxTy, idx string) string {
	return e.raw("insertelement %s %s, %s %s, %s %s", vecTy, vec, elemTy, elem, idxTy, idx)
}

// Shuffle emits: %t = shufflevector <vecTy> <v1>, <vecTy> <v2>, <maskTy> <mask>
func (e IREmitter) Shuffle(vecTy, v1, v2, maskTy, mask string) string {
	return e.raw("shufflevector %s %s, %s %s, %s %s", vecTy, v1, vecTy, v2, maskTy, mask)
}

// ExtractValue emits: %t = extractvalue <aggTy> <agg>, <idx>
func (e IREmitter) ExtractValue(aggTy, agg string, idx int) string {
	return e.raw("extractvalue %s %s, %d", aggTy, agg, idx)
}

// InsertValue emits: %t = insertvalue <aggTy> <agg>, <elemTy> <elem>, <idx>
func (e IREmitter) InsertValue(aggTy, agg, elemTy, elem string, idx int) string {
	return e.raw("insertvalue %s %s, %s %s, %d", aggTy, agg, elemTy, elem, idx)
}

// Call emits: %t = call <retTy> <fn>(<args>)
func (e IREmitter) Call(retTy, fn, args string) string {
	return e.raw("call %s %s(%s)", retTy, fn, args)
}

// CallVoid emits: call void <fn>(<args>)
func (e IREmitter) CallVoid(fn, args string) {
	fmt.Fprintf(e.B, "  call void %s(%s)\n", fn, args)
}

// Splat broadcasts scalar val of elemTy to a vector of type vecTy with lanes elements.
func (e IREmitter) Splat(vecTy, elemTy, val string, lanes int) string {
	ins := e.InsertElem(vecTy, "undef", elemTy, val, "i32", "0")
	return e.Shuffle(vecTy, ins, "undef", fmt.Sprintf("<%d x i32>", lanes), "zeroinitializer")
}
