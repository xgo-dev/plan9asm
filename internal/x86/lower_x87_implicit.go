package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerX87ImplicitMath(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) != 0 {
		return fmt.Errorf("%s %s takes no operands: %q", c.goarch, op, ins.Raw)
	}
	extract := op == "FXTRACT"
	hardware := c.useHardwareX87()
	tos := c.loadX87Value(0)
	var first, second x87Value
	var status string
	switch op {
	case "FXTRACT":
		if hardware {
			first, second, status = c.evaluateX87Native("fxtract", []x87Value{tos}, 2, 2)
		} else {
			first, second, status = c.x87PortableExtract(tos)
		}
	case "FSCALE":
		if err := c.requireX87SoftwareControlInit(op); err != nil {
			return err
		}
		st1 := c.loadX87Value(1)
		if hardware {
			first, _, status = c.evaluateX87Native("fscale", []x87Value{tos, st1}, 1, 2)
		} else {
			first, status = c.x87PortableScale(tos, st1)
		}
	default: // FPREM, FPREM1
		st1 := c.loadX87Value(1)
		if hardware {
			first, _, status = c.evaluateX87Native(strings.ToLower(string(op)), []x87Value{tos, st1}, 1, 2)
			// Complete reductions have defined quotient bits. Partial
			// reductions and exceptional operands must not expose stale
			// condition bits from the hardware scratch stack.
			partialOrInvalid := c.x87IR("and i16 %s, 1025", status)
			complete := c.x87IR("icmp eq i16 %s, 0", partialOrInvalid)
			nan := c.x87IR("or i1 %s, %s", c.classifyX87Value(tos).nan, c.classifyX87Value(st1).nan)
			keepQuotient := c.x87IR("and i1 %s, %s", complete, c.x87IR("xor i1 %s, true", nan))
			noQuotient := c.x87IR("and i16 %s, %d", status, ^uint16(0x4300))
			status = c.x87IR("select i1 %s, i16 %s, i16 %s", keepQuotient, status, noQuotient)
			status = c.x87IR("select i1 %s, i16 %s, i16 %s", nan, c.x87IR("and i16 %s, %d", status, ^uint16(0x0400)), status)
		} else {
			first, status = c.x87PortableRemainder(tos, st1, op == "FPREM1")
		}
		c.projectX87Status(status, 0x4500)
	}
	c.mergeX87ArithStatus(status)
	if extract {
		c.storeX87Value(0, second)
		return c.pushX87Value(first)
	}
	c.storeX87Value(0, first)
	return nil
}

type x87Parts struct {
	sig, se, exp, sign, neg  string
	zero, denormal, infinity string
	nan, signaling, invalid  string
}

func (c *amd64Ctx) classifyX87Value(value x87Value) x87Parts {
	sig, se := c.partsX87(value)
	exp := c.x87IR("and i16 %s, 32767", se)
	sign := c.x87IR("and i16 %s, -32768", se)
	expZero := c.x87IR("icmp eq i16 %s, 0", exp)
	expMax := c.x87IR("icmp eq i16 %s, 32767", exp)
	sigZero := c.x87IR("icmp eq i64 %s, 0", sig)
	intBit := c.x87IR("icmp slt i64 %s, 0", sig)
	one := c.x87IR("icmp eq i64 %s, -9223372036854775808", sig)
	nan := c.x87IR("and i1 %s, %s", expMax, c.x87IR("and i1 %s, %s", intBit, c.x87IR("xor i1 %s, true", one)))
	quietBit := c.x87IR("and i64 %s, 4611686018427387904", sig)
	return x87Parts{
		sig: sig, se: se, exp: exp, sign: sign,
		neg:       c.x87IR("icmp slt i16 %s, 0", se),
		zero:      c.x87IR("and i1 %s, %s", expZero, sigZero),
		denormal:  c.x87IR("and i1 %s, %s", expZero, c.x87IR("xor i1 %s, true", sigZero)),
		infinity:  c.x87IR("and i1 %s, %s", expMax, one),
		nan:       nan,
		signaling: c.x87IR("and i1 %s, %s", nan, c.x87IR("icmp eq i64 %s, 0", quietBit)),
		invalid:   c.x87IR("xor i1 %s, true", c.x87IR("or i1 %s, %s", expZero, intBit)),
	}
}

func (c *amd64Ctx) normalizeX87Parts(v x87Parts) (sig, exp string) {
	clz := c.x87IR("call i64 @llvm.ctlz.i64(i64 %s, i1 false)", v.sig)
	sig = c.x87IR("shl i64 %s, %s", v.sig, c.x87IR("and i64 %s, 63", clz))
	biasExp := c.x87IR("zext i16 %s to i32", v.exp)
	biasExp = c.x87IR("select i1 %s, i32 1, i32 %s", v.denormal, biasExp)
	exp = c.x87IR("sub i32 %s, %s", biasExp, c.x87IR("trunc i64 %s to i32", clz))
	return
}

func (c *amd64Ctx) selectX87(cond string, yes, no x87Value) x87Value {
	return x87Value(c.x87IR("select i1 %s, %s %s, %s %s", cond, x87ValueType, yes, x87ValueType, no))
}

func (c *amd64Ctx) x87PortableExtract(value x87Value) (fraction, exponent x87Value, status string) {
	v := c.classifyX87Value(value)
	sig, exp := c.normalizeX87Parts(v)
	exponent = c.x87PortableFromI64(c.x87IR("sext i32 %s to i64", c.x87IR("sub i32 %s, 16383", exp)))
	fraction = c.packX87(sig, c.x87IR("or i16 %s, 16383", v.sign))
	fraction = c.selectX87(c.x87IR("or i1 %s, %s", v.infinity, v.zero), value, fraction)
	exponent = c.selectX87(v.infinity, c.packX87("-9223372036854775808", "32767"), exponent)
	exponent = c.selectX87(v.zero, c.packX87("-9223372036854775808", "-1"), exponent)
	nan := c.packX87(c.x87IR("or i64 %s, 4611686018427387904", v.sig), v.se)
	fraction = c.selectX87(v.nan, nan, fraction)
	exponent = c.selectX87(v.nan, nan, exponent)
	indefinite := c.packX87("-4611686018427387904", "-1")
	fraction = c.selectX87(v.invalid, indefinite, fraction)
	exponent = c.selectX87(v.invalid, indefinite, exponent)
	status = c.x87IR("select i1 %s, i16 4, i16 0", v.zero)
	status = c.x87IR("select i1 %s, i16 2, i16 %s", v.denormal, status)
	status = c.x87IR("select i1 %s, i16 1, i16 %s", c.x87IR("or i1 %s, %s", v.invalid, v.signaling), status)
	return
}

func (c *amd64Ctx) x87PortableScale(a, b x87Value) (x87Value, string) {
	lhs, rhs := c.classifyX87Value(a), c.classifyX87Value(b)
	sig, exp := c.normalizeX87Parts(lhs)
	// |ST(1)| >= 2^16 necessarily over/underflows a nonzero finite
	// binary80. Clamp inputs to that range before converting to an integer.
	inRange := c.x87IR("icmp ult i16 %s, 16399", rhs.exp)
	atLeastOne := c.x87IR("icmp uge i16 %s, 16383", rhs.exp)
	shift := c.x87IR("sub i16 16446, %s", rhs.exp)
	shift = c.x87IR("and i16 %s, 63", shift)
	scale64 := c.x87IR("lshr i64 %s, %s", rhs.sig, c.x87IR("zext i16 %s to i64", shift))
	scale32 := c.x87IR("trunc i64 %s to i32", scale64)
	scale32 = c.x87IR("select i1 %s, i32 %s, i32 65536", inRange, scale32)
	scale32 = c.x87IR("select i1 %s, i32 %s, i32 0", atLeastOne, scale32)
	scale32 = c.x87IR("select i1 %s, i32 %s, i32 %s", rhs.neg, c.x87IR("sub i32 0, %s", scale32), scale32)
	scaledExp := c.x87IR("add i32 %s, %s", exp, scale32)

	de := c.x87IR("select i1 %s, i16 2, i16 0", c.x87IR("or i1 %s, %s", lhs.denormal, rhs.denormal))
	// FSCALE honors RC but always uses full binary80 precision.
	cw := c.x87IR("or i16 %s, 768", c.loadX87ControlWord())
	packed := c.x87IR("call { i64, i16, i16 } @__plan9asm_x87_round_pack(i1 %s, i32 %s, i64 %s, i64 0, i16 %s, i16 %s)",
		lhs.neg, scaledExp, sig, cw, de)
	value, status := c.unpackX87ArithResult(packed)

	lhsSpecial := c.x87IR("or i1 %s, %s", lhs.zero, lhs.infinity)
	value = c.selectX87(lhsSpecial, a, value)
	status = c.x87IR("select i1 %s, i16 %s, i16 %s", lhsSpecial, de, status)
	zero := c.packX87("0", lhs.sign)
	inf := c.packX87("-9223372036854775808", c.x87IR("or i16 %s, 32767", lhs.sign))
	value = c.selectX87(rhs.infinity, c.selectX87(rhs.neg, zero, inf), value)
	status = c.x87IR("select i1 %s, i16 %s, i16 %s", rhs.infinity, de, status)
	invalidInf := c.x87IR("select i1 %s, i1 %s, i1 %s", rhs.neg, lhs.infinity, lhs.zero)
	invalidInf = c.x87IR("and i1 %s, %s", invalidInf, rhs.infinity)

	nan, nanStatus, anyNaN := c.x87BinaryNaN(lhs, rhs)
	value = c.selectX87(anyNaN, nan, value)
	status = c.x87IR("select i1 %s, i16 %s, i16 %s", anyNaN, nanStatus, status)
	invalid := c.x87IR("or i1 %s, %s", c.x87IR("or i1 %s, %s", lhs.invalid, rhs.invalid), invalidInf)
	value = c.selectX87(invalid, c.packX87("-4611686018427387904", "-1"), value)
	status = c.x87IR("select i1 %s, i16 1, i16 %s", invalid, status)
	return value, status
}

func (c *amd64Ctx) x87BinaryNaN(a, b x87Parts) (value x87Value, status, any string) {
	any = c.x87IR("or i1 %s, %s", a.nan, b.nan)
	signaling := c.x87IR("or i1 %s, %s", a.signaling, b.signaling)
	status = c.x87IR("select i1 %s, i16 1, i16 0", signaling)
	// Quiet NaNs win over signaling NaNs. For the same class, the
	// larger payload wins, with a positive sign preferred on ties.
	pickB := c.x87IR("icmp ugt i64 %s, %s", b.sig, a.sig)
	signTie := c.x87IR("and i1 %s, %s", c.x87IR("icmp eq i64 %s, %s", b.sig, a.sig), c.x87IR("icmp ult i16 %s, %s", b.se, a.se))
	pickB = c.x87IR("or i1 %s, %s", pickB, signTie)
	mixed := c.x87IR("xor i1 %s, %s", a.signaling, b.signaling)
	pickB = c.x87IR("select i1 %s, i1 %s, i1 %s", mixed, a.signaling, pickB)
	pickB = c.x87IR("select i1 %s, i1 %s, i1 %s", a.nan, c.x87IR("and i1 %s, %s", b.nan, pickB), b.nan)
	sig := c.x87IR("select i1 %s, i64 %s, i64 %s", pickB, b.sig, a.sig)
	se := c.x87IR("select i1 %s, i16 %s, i16 %s", pickB, b.se, a.se)
	value = c.packX87(c.x87IR("or i64 %s, 4611686018427387904", sig), se)
	return
}

func (c *amd64Ctx) x87PortableRemainder(a, b x87Value, nearest bool) (x87Value, string) {
	lhs, rhs := c.classifyX87Value(a), c.classifyX87Value(b)
	aSig, aExp := c.normalizeX87Parts(lhs)
	bSig, bExp := c.normalizeX87Parts(rhs)
	diff := c.x87IR("sub i32 %s, %s", aExp, bExp)
	pair := c.x87IR("call { i64, i32, i1, i16 } @__plan9asm_x87_reduce(i64 %s, i64 %s, i32 %s, i32 %s, i1 %t)",
		aSig, bSig, aExp, diff, nearest)
	rem := c.x87IR("extractvalue { i64, i32, i1, i16 } %s, 0", pair)
	exp := c.x87IR("extractvalue { i64, i32, i1, i16 } %s, 1", pair)
	flip := c.x87IR("extractvalue { i64, i32, i1, i16 } %s, 2", pair)
	cc := c.x87IR("extractvalue { i64, i32, i1, i16 } %s, 3", pair)

	count := c.x87IR("call i64 @llvm.ctlz.i64(i64 %s, i1 false)", rem)
	exp = c.x87IR("sub i32 %s, %s", exp, c.x87IR("trunc i64 %s to i32", count))
	remSig := c.x87IR("shl i64 %s, %s", rem, c.x87IR("and i64 %s, 63", count))
	neg := c.x87IR("xor i1 %s, %s", lhs.neg, flip)
	de := c.x87IR("select i1 %s, i16 2, i16 0", c.x87IR("or i1 %s, %s", lhs.denormal, rhs.denormal))
	// A remainder of two binary80 values is exact, including in the
	// subnormal range. Convert the normalized result without rounding.
	subnormal := c.x87IR("icmp sle i32 %s, 0", exp)
	shift := c.x87IR("and i32 %s, 63", c.x87IR("sub i32 1, %s", exp))
	subSig := c.x87IR("lshr i64 %s, %s", remSig, c.x87IR("zext i32 %s to i64", shift))
	outSig := c.x87IR("select i1 %s, i64 %s, i64 %s", subnormal, subSig, remSig)
	outExp := c.x87IR("trunc i32 %s to i16", c.x87IR("select i1 %s, i32 0, i32 %s", subnormal, exp))
	outSE := c.x87IR("or i16 %s, %s", outExp, c.x87IR("select i1 %s, i16 -32768, i16 0", neg))
	value := c.selectX87(c.x87IR("icmp eq i64 %s, 0", rem), c.packX87("0", lhs.sign), c.packX87(outSig, outSE))
	status := c.x87IR("or i16 %s, %s", de, cc)

	// With an infinite divisor the remainder is the dividend, after
	// canonicalizing a pseudo-denormal. A zero dividend also has q=0.
	copyA := c.x87IR("or i1 %s, %s", rhs.infinity, lhs.zero)
	aSE := c.x87IR("select i1 %s, i16 %s, i16 %s",
		c.x87IR("and i1 %s, %s", lhs.denormal, c.x87IR("icmp slt i64 %s, 0", lhs.sig)),
		c.x87IR("or i16 %s, 1", lhs.sign), lhs.se)
	value = c.selectX87(copyA, c.packX87(lhs.sig, aSE), value)
	status = c.x87IR("select i1 %s, i16 %s, i16 %s", copyA, de, status)

	// A NaN takes precedence over zero-divisor and infinite-dividend
	// exceptions. An unsupported encoding always yields the indefinite.
	badOperands := c.x87IR("or i1 %s, %s", lhs.infinity, rhs.zero)
	indefinite := c.packX87("-4611686018427387904", "-1")
	value = c.selectX87(badOperands, indefinite, value)
	status = c.x87IR("select i1 %s, i16 1, i16 %s", badOperands, status)
	nan, nanStatus, anyNaN := c.x87BinaryNaN(lhs, rhs)
	value = c.selectX87(anyNaN, nan, value)
	status = c.x87IR("select i1 %s, i16 %s, i16 %s", anyNaN, nanStatus, status)
	badEncoding := c.x87IR("or i1 %s, %s", lhs.invalid, rhs.invalid)
	value = c.selectX87(badEncoding, indefinite, value)
	status = c.x87IR("select i1 %s, i16 1, i16 %s", badEncoding, status)
	return value, status
}

// In the partial case, x87 reduces by the truncated quotient with
// N = 32 + (exponent difference mod 32) and reports C2=1. The discarded
// quotient chunk is a multiple of eight, leaving the final quotient bits
// available on the invocation which clears C2.
const x87SoftFPReduceIR = `define internal { i64, i32, i1, i16 } @__plan9asm_x87_reduce(i64 %a, i64 %b, i32 %exp, i32 %diff, i1 %nearest) {
entry:
  %negative = icmp slt i32 %diff, 0
  br i1 %negative, label %small, label %large

small:
  %minusone = icmp eq i32 %diff, -1
  %overhalf = icmp ugt i64 %a, %b
  %should_round = and i1 %minusone, %overhalf
  %flip_small = and i1 %nearest, %should_round
  %twiceb = shl i64 %b, 1
  %overshoot = sub i64 %twiceb, %a
  %rsmall = select i1 %flip_small, i64 %overshoot, i64 %a
  %qsmall = select i1 %flip_small, i16 1, i16 0
  br label %pack

large:
  %partial = icmp sge i32 %diff, 64
  %low5 = and i32 %diff, 31
  %part_count = add i32 %low5, 32
  %count = select i1 %partial, i32 %part_count, i32 %diff
  %rexp = sub i32 %exp, %count
  %qfirst = icmp uge i64 %a, %b
  %minus_b = sub i64 %a, %b
  %rfirst = select i1 %qfirst, i64 %minus_b, i64 %a
  %qinit = zext i1 %qfirst to i16
  %zero_count = icmp eq i32 %count, 0
  br i1 %zero_count, label %round, label %loop

loop:
  %r = phi i64 [ %rfirst, %large ], [ %rnext, %loop ]
  %q = phi i16 [ %qinit, %large ], [ %qnext, %loop ]
  %left = phi i32 [ %count, %large ], [ %left_next, %loop ]
  %carry = icmp slt i64 %r, 0
  %shifted = shl i64 %r, 1
  %ge = icmp uge i64 %shifted, %b
  %qbit = or i1 %carry, %ge
  %rminus = sub i64 %shifted, %b
  %rnext = select i1 %qbit, i64 %rminus, i64 %shifted
  %qshift = shl i16 %q, 1
  %qbit16 = zext i1 %qbit to i16
  %qnext = or i16 %qshift, %qbit16
  %left_next = sub i32 %left, 1
  %done = icmp eq i32 %left_next, 0
  br i1 %done, label %round, label %loop

round:
  %rout = phi i64 [ %rfirst, %large ], [ %rnext, %loop ]
  %qout = phi i16 [ %qinit, %large ], [ %qnext, %loop ]
  %complement = sub i64 %b, %rout
  %gt = icmp ugt i64 %rout, %complement
  %tie = icmp eq i64 %rout, %complement
  %qlow = and i16 %qout, 1
  %odd = icmp ne i16 %qlow, 0
  %ties_up = and i1 %tie, %odd
  %increment = or i1 %ties_up, %gt
  %complete = xor i1 %partial, true
  %can_round = and i1 %nearest, %complete
  %flip_large = and i1 %can_round, %increment
  %rlarge = select i1 %flip_large, i64 %complement, i64 %rout
  %inc = zext i1 %flip_large to i16
  %qlarge = add i16 %qout, %inc
  %c2 = select i1 %partial, i16 1024, i16 0
  %qreduced = select i1 %partial, i16 0, i16 %qlarge
  br label %pack

pack:
  %magnitude = phi i64 [ %rsmall, %small ], [ %rlarge, %round ]
  %exponent = phi i32 [ %exp, %small ], [ %rexp, %round ]
  %negated = phi i1 [ %flip_small, %small ], [ %flip_large, %round ]
  %quotient = phi i16 [ %qsmall, %small ], [ %qreduced, %round ]
  %partial_bit = phi i16 [ 0, %small ], [ %c2, %round ]
  %bit1 = and i16 %quotient, 1
  %bit2 = and i16 %quotient, 2
  %bit4 = and i16 %quotient, 4
  %c1 = shl i16 %bit1, 9
  %c3 = shl i16 %bit2, 13
  %c0 = shl i16 %bit4, 6
  %lo = or i16 %c0, %c1
  %hi = or i16 %partial_bit, %c3
  %cc = or i16 %lo, %hi
  %ret0 = insertvalue { i64, i32, i1, i16 } zeroinitializer, i64 %magnitude, 0
  %ret1 = insertvalue { i64, i32, i1, i16 } %ret0, i32 %exponent, 1
  %ret2 = insertvalue { i64, i32, i1, i16 } %ret1, i1 %negated, 2
  %ret3 = insertvalue { i64, i32, i1, i16 } %ret2, i16 %cc, 3
  ret { i64, i32, i1, i16 } %ret3
}

`
