struct result {
    unsigned char x87[20];
    unsigned short status;
    unsigned vector;
    unsigned mxcsr;
    unsigned clobber_mxcsr;
    unsigned seed_mxcsr;
    unsigned char vector_full[32];
    unsigned char vector_seed[32];
    unsigned char vector_change[32];
};

extern void fxspill(struct result *);

void *memset(void *dst, int value, __SIZE_TYPE__ count) {
    unsigned char *p = dst;
    while (count--)
        *p++ = value;
    return dst;
}

#define STR_(x) #x
#define STR(x) STR_(x)
#ifdef SAVE_COMPONENTS
#define COMPONENT_MASK(n) "movl $" STR(n) ", %%eax; movl $0, %%edx; "
#else
#define COMPONENT_MASK(n) ""
#endif

#ifdef INITIAL_X87
#define FP_SEED ""
#define FP_READ ""
#else
#define FP_SEED "fld1; fldpi; "
#define FP_READ "fstpt %[top]; fstpt %[next]; "
#endif

#ifdef CHECK_AVX
#define VEC_SEED "vmovdqu %[seed], %%ymm0; "
#define VEC_CHANGE "vmovdqu %[change], %%ymm0; "
#define VEC_READ "vmovdqu %%ymm0, %[full]; "
#elif defined(INITIAL_SSE)
#define VEC_SEED "pxor %%xmm0, %%xmm0; ldmxcsr %[seed_mxcsr]; "
#define VEC_CHANGE "movl $0x7f1b4a32, %%edx; movd %%edx, %%xmm0; "
#define VEC_READ "movd %%xmm0, %[vector]; "
#else
#define VEC_SEED "movl $0x12ab34cd, %%edx; movd %%edx, %%xmm0; "
#define VEC_CHANGE "pxor %%xmm0, %%xmm0; "
#define VEC_READ "movd %%xmm0, %[vector]; "
#endif

int main(void) {
#ifdef EXPECT_AVX_DISABLED
    unsigned xcr0;
    asm volatile ("xgetbv" : "=a"(xcr0) : "c"(0) : "edx");
    if (xcr0 & 4)
        return 3;
#endif
    unsigned char saved[832] __attribute__((aligned(64))) = {0};
    struct result reference = {0}, actual = {0};
    reference.seed_mxcsr = actual.seed_mxcsr = 0x5f80;
    reference.clobber_mxcsr = actual.clobber_mxcsr = 0x3f80;
    for (unsigned i = 0; i < 32; ++i) {
        reference.vector_seed[i] = actual.vector_seed[i] = (unsigned char)(7*i + 3);
        reference.vector_change[i] = actual.vector_change[i] = (unsigned char)(5*i + 9);
    }
    asm volatile (
        "fninit; " FP_SEED VEC_SEED
        COMPONENT_MASK(SAVE_COMPONENTS) SAVE_OP " (%[image]); "
        "fninit; fldz; fld1; " VEC_CHANGE "ldmxcsr %[clobber]; "
        COMPONENT_MASK(RESTORE_COMPONENTS) RESTORE_OP " (%[image]); "
        "fnstsw %%ax; andw $0x383f, %%ax; movw %%ax, %[status]; "
        FP_READ VEC_READ "stmxcsr %[mxcsr]"
        : [status] "=m"(reference.status), [top] "=m"(reference.x87[0]),
          [next] "=m"(reference.x87[10]), [vector] "=m"(reference.vector),
          [full] "=m"(reference.vector_full), [mxcsr] "=m"(reference.mxcsr)
        : [image] "r"(saved), [seed] "m"(reference.vector_seed), [change] "m"(reference.vector_change),
          [seed_mxcsr] "m"(reference.seed_mxcsr), [clobber] "m"(reference.clobber_mxcsr)
        : "ax", "dx", "xmm0", "st", "st(1)", "memory", "cc");
    fxspill(&actual);
    for (unsigned i = 0; i < sizeof(reference.x87); ++i)
        if (reference.x87[i] != actual.x87[i])
            return 1;
    for (unsigned i = 0; i < sizeof(reference.vector_full); ++i)
        if (reference.vector_full[i] != actual.vector_full[i])
            return 2;
    return reference.status != actual.status || reference.vector != actual.vector ||
        reference.mxcsr != actual.mxcsr;
}
