"""Synthetic switch, delayed transfer and field-generation regressions."""
import struct,unittest
from importlib.util import find_spec
from block_switch import decode,relocate

research=unittest.skipUnless(all(find_spec(x) for x in ('unicorn','capstone','rabbitizer','elftools')),
                             'optional local research dependencies')


def sample():
    words=[0x2c820002,0x1040000b,0x3c020000,0x00041880,0x24422000,0x00621821,
           0x8c640000,0x00800008,0,0x03e00008,0x24020001,0x03e00008,0x24020002,0x03e00008,0x24020003]
    body=struct.pack('<15I',*words)
    image=bytes(8192)+struct.pack('<II',0x1024,0x102c)
    tags={0x1008:1,0x1010:0,0x2000:3,0x2004:3}
    return body,image,tags


class SwitchTests(unittest.TestCase):
    def test_fixups(self):
        body,image,tags=sample()
        values=decode(body,4096,image,tags)
        self.assertEqual(values,{7:(8192,(0x1024,0x102c))})
        ram=bytes(12288)+struct.pack('<II',0x2024,0x202c)
        self.assertEqual(relocate(values,ram,4096),{7:(12288,(0x2024,0x202c))})
        with self.assertRaises(ValueError):relocate(values,bytes(len(ram)),4096)
        with self.assertRaises(ValueError):decode(body,4096,image,{**tags,8192:2})
        with self.assertRaises(ValueError):decode(body,4096,image[:-4]+bytes(4),tags)

    @research
    def test_dispatch(self):
        from wide_c import recover
        from block_run import prepare
        body,image,tags=sample()
        table=decode(body,4096,image,tags)
        code,slots,_=recover(0,body,4096,ee_product=True,allow_loops=True,extended=True,tables=table)
        self.assertIn('goto block9;',code)
        key=('synthetic',4096)
        cases,_,_=prepare(key,{key:(0,body,code,slots)},{key:{}},seeds=[0,1,2],mode=0x100001)
        self.assertEqual([case[1][-2] for case in cases],[1,2,3])

    @research
    def test_store_with_delay(self):
        from wide_c import pair_end
        self.assertEqual(pair_end([0xb0880007,0x0c000abc,0xb4880000],0,set()),2)
        self.assertIsNone(pair_end([0xb0880007,0x24840008,0xb4880000],0,set()))
        self.assertIsNone(pair_end([0xb0880007,0x0c000abc,0xb4880000],0,{2}))
        self.assertIsNone(pair_end([0xb0880007,0x50800001,0xb4880000],0,set()))

    @research
    def test_fields(self):
        from block_run import field_word
        for v in range(100):
            self.assertEqual(field_word(0x200001,v,5,0x100005,1,5),
                             field_word(0x200001,v,5,0x300005,1,9))
            self.assertEqual(field_word(0x200000,v,12,0x10000c,4,33),33)

    @research
    def test_repeat_read_keeps_first_word(self):
        from block_run import prepare,field_word
        from wide_trace import ptr
        # Read the same word first through a+0, then through (a-4)+4.
        # The field initializer must not retroactively alter the first load.
        code=struct.pack('<5I',0x8c820000,0x2484fffc,0x8c830004,0x03e00008,0)
        mode=next(m for m in range(0x200000,0x201000) if field_word(m,0,0,ptr(0),4,9)==9
                  and field_word(m,0,4,ptr(0),4,9)!=9)
        rows,_,_=prepare(0,{0:(0,code,'',set())},{0:{}},mode=mode,seeds=[0])
        args,events,initial=rows[0]
        self.assertEqual(events[:4],events[4:8])
        self.assertEqual(initial[args[0]],events[3])

    @research
    def test_word_carry_in_branch_delay(self):
        from wide_c import recover
        # Shift one into the high half, then branch with a nonempty delay slot.
        code=struct.pack('<7I',0x24020001,0x0002103c,0x14400002,0x24030003,
                         0x24030004,0x03e00008,0x0060102d)
        text,_,_=recover(1,code,4096,ee_product=True,allow_loops=True,extended=True)
        self.assertIn('take = !!(',text)
        self.assertIn('upper2',text)

    @research
    def test_stack_local_is_not_a_saved_register(self):
        from wide_c import recover
        body=struct.pack('<6I',0x67bdffe0,0xffb00010,0xdfb00000,0xdfb00010,
                         0x03e00008,0x67bd0020)
        text,skip,_=recover(1,body,4096,ee_product=True,allow_loops=True,extended=True)
        self.assertEqual(skip,{1,3})
        self.assertIn('read32(address)',text)
