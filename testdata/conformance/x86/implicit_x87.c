typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned long long u64;

struct raw80 { u64 sig; u16 se; } __attribute__((packed));
struct result { struct raw80 value[2]; u16 status; } __attribute__((packed));

#define BINOP(name, opcode)                                                \
    extern void name(const struct input *, struct result *);               \
    static void native_##name(const struct input *in, struct result *out) { \
        __asm__ volatile ("fninit; fldcw %4; fldt %3; fldt %2; " opcode      \
                          "; fnstsw %0; fstpt %1; fstp %%st(0)"             \
                          : "=m"(out->status), "=m"(out->value[0])           \
                          : "m"(in->a), "m"(in->b), "m"(in->cw)              \
                          : "st", "st(1)", "memory");                       \
    }

struct input { struct raw80 a, b; u16 cw; } __attribute__((packed));
BINOP(Scale, "fscale")
BINOP(Remainder, "fprem")
BINOP(RemainderNearest, "fprem1")

#define REMAINDER_LOOP(name, opcode)                                      \
    extern void name(const struct input *, struct result *);              \
    static void native_##name(const struct input *in, struct result *out) {\
        __asm__ volatile ("fninit; fldt %3; fldt %2; mov $1024, %%ecx"     \
                          "; 1: " opcode "; fnstsw %%ax; test $1024, %%ax"\
                          "; loopne 1b; mov %%ax, %0; fstpt %1; fstp %%st(0)" \
                          : "=m"(out->status), "=m"(out->value[0])          \
                          : "m"(in->a), "m"(in->b)                         \
                          : "st", "st(1)", "ax", "cx", "cc", "memory");    \
    }

REMAINDER_LOOP(RemainderLoop, "fprem")
REMAINDER_LOOP(NearestLoop, "fprem1")

extern void Extract(const struct input *, struct result *);
static void native_Extract(const struct input *in, struct result *out) {
    __asm__ volatile ("fninit; fldt %3; fxtract; fnstsw %0; fstpt %1; fstpt %2"
                      : "=m"(out->status), "=m"(out->value[0]), "=m"(out->value[1])
                      : "m"(in->a) : "st", "st(1)", "memory");
}

extern void Examine(const struct input *, struct result *);
static void native_Examine(const struct input *in, struct result *out) {
    __asm__ volatile ("fninit; fldt %1; fxam; fnstsw %0; fstp %%st(0)"
                      : "=m"(out->status) : "m"(in->a) : "st", "memory");
}

extern void Empty(const struct input *, struct result *);
static void native_Empty(const struct input *in, struct result *out) {
    __asm__ volatile ("fninit; fldt %1; ffree %%st(0); fxam; fnstsw %0; fincstp"
                      : "=m"(out->status) : "m"(in->a) : "st", "memory");
}

static unsigned output(const char *label, unsigned a, unsigned b, unsigned rc,
                       const struct result *got, const struct result *want,
                       unsigned count, u16 mask) {
    unsigned mismatch = ((got->status ^ want->status) & mask) != 0;

#if defined(PLAN9ASM_X87_SOFTWARE) && !defined(PLAN9ASM_QEMU_X87_SOFTWARE)
    // x87 permits different partial reduction sizes on different CPUs.
    // The completed remainder is checked by the bounded loop below.
    if ((want->status & 0x400) && (label[0] == 'r' || label[0] == 'n'))
        count = 0;
#endif
    for (unsigned i = 0; i < count; ++i) {
        struct raw80 a = got->value[i], b = want->value[i];
#ifdef PLAN9ASM_QEMU_X87_SOFTWARE
        // QEMU chooses ST(1)'s payload for FSCALE when both inputs are NaNs.
        // Intel's NaN selection is checked separately below.
        if (label[0] == 's' && (a.se & 0x7fff) == 0x7fff && (b.se & 0x7fff) == 0x7fff &&
            a.sig >> 62 == 3 && b.sig >> 62 == 3)
            continue;
#endif
        mismatch |= a.sig != b.sig || a.se != b.se;
    }
    if (!mismatch)
        return 0;
    char buf[160], *p = buf;
    while (*label)
        *p++ = *label++;
    const u64 fields[] = {a, b, rc, got->status, want->status,
                          got->value[0].sig, got->value[0].se, want->value[0].sig, want->value[0].se,
                          got->value[1].sig, got->value[1].se, want->value[1].sig, want->value[1].se};
    for (unsigned f = 0; f < sizeof(fields)/sizeof(fields[0]); ++f) {
        *p++ = ' ';
        unsigned n = f == 5 || f == 7 || f == 9 || f == 11 ? 16 : 4;
        for (unsigned j = n; j; --j)
            *p++ = "0123456789abcdef"[(fields[f] >> ((j-1)*4)) & 15];
    }
    *p++ = '\n';
    long res;
    __asm__ volatile ("syscall" : "=a"(res) : "0"(1L), "D"(2L), "S"(buf), "d"(p-buf)
                      : "rcx", "r11", "memory");
    return 1;
}

int main(void) {
    static const struct raw80 values[] = {
        {0, 0}, {0, 0x8000}, {0x8000000000000000ULL, 0x3fff},
        {0xc000000000000000ULL, 0xbffe}, {0xf000000000000000ULL, 0x4002},
        {0x9000000000000000ULL, 0xc003}, {0xa000000000000000ULL, 0x4002},
        {0xd000000000000000ULL, 0x4002}, {0x8000000000000000ULL, 0x0001},
        {0x0000000000000001ULL, 0}, {0x8000000000000001ULL, 0},
        {0xffffffffffffffffULL, 0x7ffe}, {0x8000000000000000ULL, 0x7fff},
        {0x8000000000000000ULL, 0xffff}, {0xc000000000000123ULL, 0x7fff},
        {0x8000000000000400ULL, 0xffff}, {1, 0x7fff}, {0x2000000000000000ULL, 0x3fff},
        {0x923456789abcdef0ULL, 0x403f}, {0xdeadbeefcafe1234ULL, 0x40b1},
        {0x8000000000000000ULL, 0xbfff}, {0x8000000000000400ULL, 0x0001},
        {0xc000000000000000ULL, 0x3ffe}
    };
    unsigned failures = 0;
    u16 scale_mask = 0x3a3f, extract_mask = 0x3a3f, nearest_mask = 0x7f3f;
#ifdef PLAN9ASM_QEMU_X87_SOFTWARE
    // The emulator omits some DE and C1 updates, and can omit FPREM1's
    // quotient flags. Keep comparing binary80, TOP, and all other exceptions.
    scale_mask &= ~0x0202;
    extract_mask &= ~0x0002;
    nearest_mask &= ~0x4300;

    struct input directed = {values[2], values[9], 0x037f};
    struct result observed = {0};
    Scale(&directed, &observed);
    if (observed.status != 0x3002)
        return 2;
    directed.b = values[11];
    Scale(&directed, &observed);
    if (observed.status != 0x3228)
        return 3;
    directed.a = values[14];
    directed.b = values[15];
    Scale(&directed, &observed);
    if (observed.status != 0x3001 || observed.value[0].sig != values[14].sig || observed.value[0].se != values[14].se)
        return 4;
    directed.a = values[9];
    Extract(&directed, &observed);
    if (observed.status != 0x3002)
        return 5;
    directed.a = directed.b = values[2];
    RemainderNearest(&directed, &observed);
    if (observed.status != 0x3200)
        return 6;
#endif
    for (unsigned a = 0; a < sizeof(values)/sizeof(values[0]); ++a) {
        struct input in;
        in.a = values[a];
        in.b = values[0];
        in.cw = 0x037f;
        struct result got = {0}, want = {0};
        Examine(&in, &got);
        native_Examine(&in, &want);
        failures += output("examine", a, 0, 0, &got, &want, 0, 0x7f3f);
        Empty(&in, &got);
        native_Empty(&in, &want);
        failures += output("empty", a, 0, 0, &got, &want, 0, 0x7f3f);
        Extract(&in, &got);
        native_Extract(&in, &want);
        failures += output("extract", a, 0, 0, &got, &want, 2, extract_mask);
        for (unsigned b = 0; b < sizeof(values)/sizeof(values[0]); ++b) {
            in.b = values[b];
            for (unsigned rc = 0; rc < 4; ++rc) {
                in.cw = 0x007f | (rc << 10);
                Scale(&in, &got);
                native_Scale(&in, &want);
                failures += output("scale", a, b, rc, &got, &want, 1, scale_mask);
            }
            in.cw = 0x037f;
            Remainder(&in, &got);
            native_Remainder(&in, &want);
            // Quotient bits are undefined after an exception or while C2=1.
            // NaNs and unnormal encodings also leave the quotient undefined.
            unsigned nan = want.value[0].sig >> 62 == 3 && (want.value[0].se & 0x7fff) == 0x7fff;
            u16 mask = nan ? 0x383f : want.status & 0x401 ? 0x3c3f : 0x7f3f;
            failures += output("remainder", a, b, 0, &got, &want, 1, mask);
            RemainderNearest(&in, &got);
            native_RemainderNearest(&in, &want);
            nan = want.value[0].sig >> 62 == 3 && (want.value[0].se & 0x7fff) == 0x7fff;
            mask = nan ? 0x383f : want.status & 0x401 ? 0x3c3f : 0x7f3f;
            failures += output("nearest", a, b, 0, &got, &want, 1, mask & nearest_mask);
            if (failures > 12)
                return 1;
        }
    }
    // Large exponent gaps require many successive reductions.
    for (unsigned a = 18; a <= 19; ++a) {
        for (unsigned b = 8; b <= 10; ++b) {
            struct input in = {values[a], values[b], 0x037f};
            struct result got = {0}, want = {0};
            RemainderLoop(&in, &got);
            native_RemainderLoop(&in, &want);
            failures += output("completed fprem", a, b, 0, &got, &want, 1, 0x7f3f);
            NearestLoop(&in, &got);
            native_NearestLoop(&in, &want);
            failures += output("completed fprem1", a, b, 0, &got, &want, 1, nearest_mask);
        }
    }
    return failures != 0;
}
