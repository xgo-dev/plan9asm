typedef unsigned short u16;
typedef unsigned long long u64;
struct raw80 { u64 sig; u16 se; } __attribute__((packed));
struct input { struct raw80 a, b; u16 cw; } __attribute__((packed));
struct result { struct raw80 value[2]; u16 status; } __attribute__((packed));

#define X87_REF(name, load, opcode, store)                                 \
    extern void name(const struct input *, struct result *);              \
    static void native_##name(const struct input *in, struct result *r) { \
        __asm__ volatile ("fninit; fldcw %5; " load "; " opcode             \
                          "; fnstsw %0; " store                            \
                          : "=m"(r->status), "=m"(r->value[0]),             \
                            "=m"(r->value[1])                             \
                          : "m"(in->a), "m"(in->b), "m"(in->cw)             \
                          : "st", "st(1)", "cc", "ax", "memory");          \
    }

#define X87_UNARY(name, opcode) X87_REF(name, "fldt %3", opcode, "fstpt %1")
#define X87_BINARY(name, opcode) X87_REF(name, "fldt %4; fldt %3", opcode, "fstpt %1")
#define X87_PUSH(name, opcode)                                              \
    X87_REF(name, "fldt %3", opcode,                                        \
            "movw %0, %%ax; andw $14336, %%ax; cmpw $12288, %%ax; "          \
            "jne 1f; fstpt %1; fstpt %2; jmp 2f; 1: fstpt %1; 2:")

X87_UNARY(Exp2Minus1, "f2xm1")
X87_UNARY(Sine, "fsin")
X87_UNARY(Cosine, "fcos")
X87_PUSH(Tangent, "fptan")
X87_PUSH(SineCosine, "fsincos")
X87_BINARY(Arctangent, "fpatan")
X87_BINARY(YLog2X, "fyl2x")
X87_BINARY(YLog2XPlus1, "fyl2xp1")

typedef void x87_fn(const struct input *, struct result *);
static int same(const struct result *a, const struct result *b, u16 mask) {
    if ((a->status ^ b->status) & mask)
        return 0;
    for (unsigned i = 0; i < 2; ++i)
        if (a->value[i].sig != b->value[i].sig || a->value[i].se != b->value[i].se)
            return 0;
    return 1;
}

int main(void) {
    static const struct raw80 values[] = {
        {0, 0}, {0, 0x8000}, {0x8000000000000000ULL, 0x3fff},
        {0x8000000000000000ULL, 0xbfff}, {0x8000000000000000ULL, 0x3ffe},
        {0xa000000000001223ULL, 0xbffd}, {0x923456789abcdef0ULL, 0x403d},
        {0xffffffffffffffffULL, 0x403d}, {0x8000000000000000ULL, 0x403e},
        {0x8000000000000000ULL, 0xc03e}, {0x8000000000000000ULL, 0x403f},
        {0x8000000000000000ULL, 0x7fff}, {0x8000000000000000ULL, 0xffff},
        {0xc000000000000123ULL, 0x7fff}, {0x8000000000000400ULL, 0x7fff},
        {1, 0}, {0x2000000000000000ULL, 0x3fff},
    };
    const struct {
        x87_fn *got, *want;
        int binary, range;
    } ops[] = {
        {Exp2Minus1, native_Exp2Minus1, 0, 0},
        {Sine, native_Sine, 0, 1},
        {Cosine, native_Cosine, 0, 1},
        {Tangent, native_Tangent, 0, 1},
        {SineCosine, native_SineCosine, 0, 1},
        {Arctangent, native_Arctangent, 1, 0},
        {YLog2X, native_YLog2X, 1, 0},
        {YLog2XPlus1, native_YLog2XPlus1, 1, 0},
    };
    for (unsigned op = 0; op < sizeof(ops)/sizeof(ops[0]); ++op) {
        for (unsigned a = 0; a < sizeof(values)/sizeof(values[0]); ++a) {
            // F2XM1 specifies results only for [-1, 1].
            if (op == 0 && a > 5)
                continue;
            unsigned bmax = ops[op].binary ? sizeof(values)/sizeof(values[0]) : 1;
            for (unsigned b = 0; b < bmax; ++b) {
                for (unsigned rc = 0; rc < 4; ++rc) {
                    struct input in = {values[a], values[b], 0x037f | (rc << 10)};
                    struct result got = {0}, want = {0};
                    ops[op].got(&in, &got);
                    ops[op].want(&in, &want);
                    u16 mask = 0x3a3f;
                    if (ops[op].range && (values[a].se & 0x7fff) != 0x7fff && !(want.status & 1))
                        mask |= 0x400;
                    if (!same(&got, &want, mask))
                        return 1 + (op << 4) + (a & 15);
                }
            }
        }
    }
    return 0;
}
