"""Bounded C implementations of three disc helpers, selected by complete body hashes."""
LENGTH='8045dd158eedd20e765bc97399f5bae1ebbc65dda77af677cd23d006addec467'
COPY='88855dbcea2c2cc350526d81ee05648e1f0de1c2da2a9dc7411f7de878a397a6'
MEMORY='7c116ebc771ee9e0804922e129661cda7500dd0dbeeff6caa9f46dbb8237d402'
HELPERS={LENGTH,COPY,MEMORY}
COMPARE='45b1c59c13313a3f0ae7e2b1dfabba4ccac476d7c0995f8b4164c5b2c55ca899'


def compare_body():
    return """void compare(void) {
    Word value;
    float answer;
    value=0;
    if (!c) return;
    Word stride=((a|b)&7)?0:(((a|b)&15)||c<16?8:16);
    Word left[4];
    while (stride && c>=stride) {
        if (!--fuel) __builtin_trap();
        Word different=0;
        for (Word i=0;i<stride;i+=4) left[i/4]=read32(a+i);
        for (Word i=0;i<stride;i+=4) different |= left[i/4]^read32(b+i);
        if (different) break;
        c-=stride;
        if (!c) return;
        Word found=0;
        for (Word i=0;i<stride;i+=4) {
            Word part=read32(a+i);
            found|=(part-0x01010101u)&~part&0x80808080u;
        }
        if (found) return;
        a+=stride; b+=stride;
        if (stride==16 && c<16) {
            for (Word i=0;i<16;i+=4) read32(a+i);
        }
    }
    while (c) {
        if (!--fuel) __builtin_trap();
        Word first=read8(a);
        Word other=read8(b);
        d=read8(a);
        --c;
        if (first!=other) {
            Word rhs=read8(b);
            second=read8(a);
            value=second-rhs;
            return;
        }
        if (!c || !d) return;
        ++a; ++b;
    }
}"""

def helper(key):
    code="""void helper(void) {
    Word value;
    float answer;
    Word chunk[4];
    arg4 = a;
    Word step = 0;
"""
    if key==MEMORY:
        code+="""
    if (c>65536u) __builtin_trap();
    second = a;
    if (c>=32 && !((a|b)&15)) {
        d = a;
        while (c>=32) {
            for (Word part=0; part<2; ++part) {
                for (Word i=0; i<4; ++i) chunk[i]=read32(b+4*i);
                for (Word i=0; i<4; ++i) write32(d+4*i,chunk[i]);
                b+=16; d+=16; c-=16;
            }
        }
        while (c>=8) {
            Word lo=read32(b);
            Word hi=read32(b+4);
            write32(d,lo); write32(d+4,hi);
            b+=8; d+=8; c-=8;
        }
        second=d;
    }
    if (c) a=~0u;
    while (c) { write8(second++,read8(b++)); --c; }
    c=~0u;
    value=arg4;"""
    else:
        if key==LENGTH:
            code+="""
    d=a;
    step=(a&7)?0:((a&15)?8:16);
    Word cursor=a;"""
        else:
            code+="""
    if (c>65536u) __builtin_trap();
    step=((a|b)&7)?0:(((a|b)&15)?8:16);
    Word cursor=b;"""
        code+="""
    while (step && """+("c>=step" if key==COPY else "1")+""") {
        if (!--fuel) __builtin_trap();
        Word found=0;
        for (Word i=0;i<step;i+=4) {
            Word part=read32(cursor+i);
            """+("""if (step==16 && cursor==b) {
                // The first vector probe subtracts from the inverted bytes.
                for (Word j=0;j<32;j+=8) found |= ((part>>j)&255)<127;
            } else """ if key==COPY else "")+"""found |= (part-0x01010101u)&~part&0x80808080u;
        }
        if (found) break;"""
        if key==COPY:
            code+="""
        for (Word i=0;i<step;i+=4) chunk[i/4]=read32(cursor+i);
        if (step==16 && cursor!=b) step=8;
        for (Word i=0;i<step;i+=4) write32(a+i,chunk[i/4]);
        a+=step; c-=step;
        if (step==16 && c<16) {cursor+=step; break;}"""
        code+="""
        cursor+=step;
    }"""
        if key==COPY:
            code+="""
    b=cursor;
    while (c) {
        Word byte=read8(b++);
        write8(a++,byte); --c;
        if (!byte) { while (c) { write8(a++,0); --c; } c=~0u; break; }
    }
    value=arg4;"""
        else:
            code+="""
    a=cursor;
    while (read8(a)) { if (!--fuel) __builtin_trap(); ++a; }
    value=a-d;"""
    return code+'\n}'


def operate(op,x,y):
    if op==0x4c9:return x^y
    if op==0x389:return (x&((1<<64)-1))<<64 | (y&((1<<64)-1))
    if op==0x3a9:return (y>>64)<<64 | (x>>64)
    if op==0x4e9:return ~(x|y)&((1<<128)-1)
    if op==0x489:return x&y
    if op==0x4a9:return x|y
    if op==0x248:
        return sum((((x>>i)-(y>>i))&255)<<i for i in range(0,128,8))
    if op==0x48:
        return sum((((x>>i)-(y>>i))&0xffffffff)<<i for i in range(0,128,32))
    raise ValueError('unsupported packed operation')
