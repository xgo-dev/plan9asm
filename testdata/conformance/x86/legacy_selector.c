struct result {
    unsigned reg, mem;
    unsigned char zf_reg, zf_mem, cf;
};

extern void Adjust(struct result *, unsigned);
extern void BoundWord(void *, int), BoundLong(void *, int), Overflow(void *, int);

static void native_adjust(struct result *out, unsigned src) {
    asm volatile ("stc; arpl %w[src], %w[reg]; setz %[zr]; "
                  "arpl %w[src], %[mem]; setz %[zm]; setc %[cf]"
        : [reg] "+&r"(out->reg), [mem] "+m"(out->mem),
          [zr] "=m"(out->zf_reg), [zm] "=m"(out->zf_mem), [cf] "=m"(out->cf)
        : [src] "r"(src) : "cc");
}

static void native_word(void *bounds, int index) {
    asm volatile (".byte 0x66, 0x62, 0x01" :: "a"(index), "c"(bounds) : "memory");
}
static void native_long(void *bounds, int index) {
    asm volatile (".byte 0x62, 0x01" :: "a"(index), "c"(bounds) : "memory");
}
static void native_overflow(void *unused, int index) {
    asm volatile ("addb $1, %%al; into" : "+a"(index) :: "cc", "memory");
}

static int syscall3(int n, int a, int b, int c) {
    asm volatile ("int $0x80" : "+a"(n) : "b"(a), "c"(b), "d"(c) : "memory", "cc");
    return n;
}

static int child_status(void (*fn)(void *, int), void *bounds, int index) {
    int pid = syscall3(2, 0, 0, 0); /* fork */
    if (pid == 0) {
        fn(bounds, index);
        syscall3(1, 0, 0, 0); /* exit */
    }
    int status = -1;
    if (pid < 0 || syscall3(7, pid, (int)&status, 0) != pid) /* waitpid */
        return -1;
    return status & 127;
}

int main(void) {
    for (unsigned a = 0; a < 4; ++a) {
        for (unsigned b = 0; b < 4; ++b) {
            struct result native = {0x1234fca0 | a, 0x45670000 | b, 2, 2, 2};
            struct result lowered = native;
            native_adjust(&native, b);
            Adjust(&lowered, b);
            if (lowered.reg != native.reg || lowered.mem != native.mem ||
                lowered.zf_reg != native.zf_reg || lowered.zf_mem != native.zf_mem ||
                lowered.cf != native.cf)
                return 1;
        }
    }

    short bounds16[] = {-200, 733};
    int bounds32[] = {-70001, 69999};
    const struct {
        void (*native)(void *, int), (*lowered)(void *, int);
        void *bounds;
        int index, signal;
    } cases[] = {
        {native_word, BoundWord, bounds16, -200, 0},
        {native_word, BoundWord, bounds16, 733, 0},
        {native_word, BoundWord, bounds16, -201, 11},
        {native_word, BoundWord, bounds16, 734, 11},
        {native_long, BoundLong, bounds32, -70001, 0},
        {native_long, BoundLong, bounds32, 69999, 0},
        {native_long, BoundLong, bounds32, -70002, 11},
        {native_long, BoundLong, bounds32, 70000, 11},
        {native_overflow, Overflow, 0, 126, 0},
        {native_overflow, Overflow, 0, 127, 11},
        {native_overflow, Overflow, 0, 255, 0},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        if (child_status(cases[i].native, cases[i].bounds, cases[i].index) != cases[i].signal ||
            child_status(cases[i].lowered, cases[i].bounds, cases[i].index) != cases[i].signal)
            return 2 + i;
    }
    return 0;
}
