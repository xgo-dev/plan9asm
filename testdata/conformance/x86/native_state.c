typedef __UINTPTR_TYPE__ word;

void *memset(void *dst, int value, __SIZE_TYPE__ count) {
    unsigned char *p = dst;
    while (count--)
        *p++ = value;
    return dst;
}

struct result {
    word reg;
    unsigned char mem[12];
    unsigned char cf;
};

#define ORACLE(fn, instruction)                                         \
    extern void fn(struct result *);                                    \
    static void native##fn(struct result *out) {                        \
        asm volatile ("stc; " instruction "; setc %[cf]"                \
            : [reg] "+r"(out->reg), [cf] "=m"(out->cf)                   \
            : [mem] "r"(out->mem + 1) : "cc", "memory");                 \
    }

static long syscall3(long number, long a, long b, long c) {
#ifdef __x86_64__
    register long r10 asm("r10") = 0; /* wait4's optional rusage pointer */
    asm volatile ("syscall" : "+a"(number)
        : "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "cc", "memory");
#else
    asm volatile ("int $0x80" : "+a"(number) : "b"(a), "c"(b), "d"(c) : "cc", "memory");
#endif
    return number;
}

static void seed(struct result *out) {
    out->reg = (word)0x123456789abcdef0ULL;
    for (unsigned i = 0; i < sizeof(out->mem); ++i)
        out->mem[i] = 0xa5;
    out->cf = 3;
}

static int status(void (*fn)(struct result *)) {
#ifdef __x86_64__
    const int fork_number = 57, exit_number = 60, wait_number = 61;
#else
    const int fork_number = 2, exit_number = 1, wait_number = 7;
#endif
    struct result out;
    seed(&out);
    long pid = syscall3(fork_number, 0, 0, 0);
    if (pid == 0) {
        fn(&out);
        syscall3(exit_number, 0, 0, 0);
        __builtin_unreachable();
    }
    int wait_status = -1;
    if (pid < 0 || syscall3(wait_number, pid, (long)&wait_status, 0) != pid)
        return -1;
    return wait_status & 127;
}

static int check(void (*lowered)(struct result *), void (*native)(struct result *), word reg_mask) {
    int expect = status(native);
    if ((expect != 0 && expect != 11) || status(lowered) != expect)
        return 1;
    if (expect == 0) {
        struct result actual, reference;
        seed(&actual);
        seed(&reference);
        native(&reference);
        lowered(&actual);
        if ((actual.reg & reg_mask) != (reference.reg & reg_mask) || actual.cf != reference.cf || actual.cf != 1)
            return 1;
        for (unsigned i = 0; i < sizeof(actual.mem); ++i)
            if (actual.mem[i] != reference.mem[i])
                return 1;
    }
    return 0;
}
