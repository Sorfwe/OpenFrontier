"""Verified boot helper specialization and EE packed operations for its reference."""
FILL_HASH = "c6de919ca7de024c2388c44000550f6dcb7e1ab430809189e16a2bf007fef5c1"

def fill_body():
    # Three-line prologue follows the linked-source emitter format.
    return """void fill(void) {
    Word value;
    float answer;
    if (c > 65536u) __builtin_trap();
    second = a;
    d = a;
    if (c >= 8 && !(a & 15)) {
        arg5 = b & 255;
        arg6 = c < 32;
        arg4 = arg5 * 257u;
        Word repeated = arg5 * 0x01010101u;
        if (c >= 32) arg4 = repeated;
        while (c >= 8) {
            write32(d, repeated);
            write32(d+4, repeated);
            c -= 8;
            d += 8;
        }
        second = d;
    }
    while (c) {
        write8(second, b);
        second++;
        c--;
    }
    c = 0xffffffffu;
    value = a;
}
"""
