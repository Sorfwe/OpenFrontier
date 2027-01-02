"""Synthetic checks for the local C recovery and the PS2 call boundary."""
import struct
import unittest
from importlib.util import find_spec


@unittest.skipUnless(all(find_spec(n) for n in ("rabbitizer","elftools","unicorn","capstone")),
                     "optional local research dependencies")
class ExpandedChecks(unittest.TestCase):
    def test_delay_and_mock(self):
        from wide_trace import capture
        from wide_c import recover
        # Synthetic leaf caller, with argument update in the call delay slot.
        data = struct.pack("<8I",0x27bdfff0,0xffbf0000,0x0c000040,0x24840008,
                           0x24420001,0xdfbf0000,0x03e00008,0x27bd0010)
        src, spills, calls = recover(1,data,0x200)
        self.assertEqual(spills,{1,5})
        self.assertEqual(calls,{2:256})
        self.assertLess(src.index("a = a + 8u"),src.index("invoke("))
        for args,events in capture((1,dict(address=512),data),3):
            self.assertEqual(events[:3],[3,256,args[0]+8])
            self.assertEqual(len(events),15)
            self.assertEqual(events[-3:],[4,events[10]+1,events[11]])

    def test_loop_rejected(self):
        from wide_c import recover
        data = struct.pack("<4I",0x1000ffff,0,0x03e00008,0)
        with self.assertRaisesRegex(ValueError,"loop"):
            recover(1,data,0x200)

    def test_store_and_load(self):
        from wide_trace import capture
        data = struct.pack("<3I",0xac850004,0x03e00008,0x8c820004)
        for args,events in capture((2,dict(address=256),data),3):
            a,b=args[:2]
            self.assertEqual(events,[2,4,a+4,b,1,4,a+4,b,4,b,0])
