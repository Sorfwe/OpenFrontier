/* Partial recovery for the 1001.REL object transition. Unknown callbacks
 * stop the replay before their first instruction. */
typedef unsigned int Word;
extern Word read32(Word);
extern void write32(Word,Word);
extern void write8(Word,Word);
extern int identify(Word,Word,Word);

static int enter(Word slot,Word address,Word object) {
    Word data;
    switch (identify(slot,address,object)) {
    case 1: return 1; /* verified empty callback */
    case 2:
        data=read32(read32(object+12)+36);
        if (data & 0x7fffffffu) write32(object+20,data);
        return 1;
    case 3:
        data=read32(read32(object+4)+20);
        if (!read32(read32(data+84)+60)) write8(read32(data+88)+867,1);
        return 1;
    case 4:
        data=read32(read32(object+4)+20);
        write32(data+968,0);
        data=read32(read32(object+4)+20);
        write32(data+976,0);
        return 1;
    case 5:
        data=read32(read32(object+4)+20);
        Word first=read32(data+32),second=read32(data+40);
        write32(data+2976,first);
        write32(data+2980,second);
        return 1;
    case 6:write8(object+12,0);return 1;
    default:return 0;
    }
}

static int dispatch(Word object, Word slot) {
    Word table=read32(object+8);
    Word adjustment=(Word)(short)read32(table+slot-4);
    return enter(slot,read32(table+slot),object+adjustment);
}

__attribute__((export_name("transition")))
int transition(Word owner, Word next) {
    Word old=read32(owner+4);
    if (old && !dispatch(old,0x4c)) return 1;
    Word previous=read32(owner+4);
    write32(owner+4,next);
    write32(owner+8,previous);
    if (next && !dispatch(next,0x24)) return 2;
    return 0;
}
