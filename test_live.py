import unittest,struct,tempfile
from pathlib import Path
from unittest.mock import patch
import pcsx2_capture as cap
from pcsx2_replay import recording,pad
from pcsx2_live import Guest
from block_strings import operate
from importlib.util import find_spec

research = unittest.skipUnless(
    all(find_spec(n) for n in ("rabbitizer","elftools","unicorn","capstone")),
    "optional local research dependencies")


class RuntimeTests(unittest.TestCase):
    @research
    def test_mixed_outcomes(self):
        from pcsx2_report import summarize
        a=dict(results={'10':'pass','20':'pass'},initial_words={'10':7,'20':0})
        b=dict(results={'10':'mismatch'},failures={'10':dict(at=0,expected=[0x7fffffff],got=[0xffc00000])})
        s=summarize([a,b])
        self.assertEqual(s['mixed'],['10'])
        self.assertEqual(s['any_ram_pass'],1)
        self.assertEqual(s['ram_pass_without_difference'],0)
        self.assertEqual(s['other_mismatch'],[])

    @research
    def test_relocations(self):
        from pcsx2_reloc import data_change,fixups
        data=bytearray(384)
        data[:4]=b'SNR2'
        for i,n in ((1,300),(11,332),(13,320)):
            struct.pack_into('<I',data,i*4,n)
        struct.pack_into('<BIBBBI',data,320,1,256,4,6,0,0)
        self.assertEqual(fixups(data),{256:1,260:0,264:2})
        with self.assertRaises(ValueError):fixups(data[:330])
        self.assertTrue(data_change(0x3c020018,0x3c0200a2,1,0x8a6680))
        self.assertTrue(data_change(0x3c020018,0x3c0200a3,1,0x8a6680))
        self.assertTrue(data_change(0x8c42ae58,0x8c4214d8,0,0x8a6680))
        self.assertFalse(data_change(0x8c42ae58,0x8c4314d8,0,0x8a6680))
        self.assertFalse(data_change(0x8c42ae58,0x8c4214d9,0,0x8a6680))
        self.assertFalse(data_change(0x0c000000,0x0c006680,0,0x8a6680))

    @research
    def test_sector_boundaries(self):
        from pcsx2_disk import plan_read,CACHE,DEST
        def plan(pos,n,cached=-1):
            return plan_read(123,5000,pos,n,cached)
        self.assertEqual(plan(0,2049),(123,2,DEST))
        self.assertEqual(plan(2048,65535),(124,2,DEST))
        self.assertEqual(plan(2047,1),(123,1,CACHE))
        self.assertIsNone(plan(2047,1,123))
        self.assertEqual(plan(2047,2,123),(124,1,DEST+1))
        self.assertIsNone(plan(4999,5000,125))
        self.assertIsNone(plan(5000,1))
        self.assertIsNone(plan(1,0))
        for pos,n in ((-1,1),(5001,0),(0,-1),(1,0xffffffff)):
            with self.assertRaises(ValueError):plan(pos,n)

    @research
    def test_argument_masks(self):
        from block_run import argument_profile
        args=list(range(101,109))
        argument_profile(0x505,9,args)
        self.assertEqual(args,[64,102,64,104,105,106,107,108])
        argument_profile(0x782,9,args)
        self.assertEqual(args,[64,64,64,104,105,106,107,64])

    def test_movie(self):
        data=recording(['idle=2','cross=3','left=1'])
        self.assertEqual(len(data),570+36*6)
        self.assertEqual(struct.unpack_from('<IIB',data,561),(6,0,1))
        self.assertEqual(data[570:606],pad('idle')*2)
        self.assertEqual(data[643],191)
        self.assertEqual(data[654],255)
        self.assertEqual(data[-36],127)
        self.assertEqual(data[-18:],pad('idle'))
        with self.assertRaises(ValueError):recording(['idle=-1'])

    def test_guest_bounds(self):
        guest=object.__new__(Guest)
        guest.base=10
        guest.pointer=lambda:10
        guest._read=lambda p,n:(p,n)
        self.assertEqual(guest.read(cap.EE-1,1),(cap.EE+9,1))
        for a,n in [(-1,4),(cap.EE,1),(0,0),(0,cap.EE+1)]:
            with self.assertRaises(ValueError):guest.read(a,n)
        guest.pointer=lambda:11
        with self.assertRaises(ValueError):guest.read(0,1)

    def test_relocated_header(self):
        base=128
        raw=bytearray(2048)
        raw[:4]=b'SNR2'
        fields=struct.unpack_from('<12I',raw)
        chunks=[(256+i*64,bytes([i+1])*64) for i in range(12)]
        for pos,data in chunks:raw[pos:pos+64]=data
        ram=bytearray(base)+raw
        with patch.object(cap,'module_index',return_value={fields:[Path('A.REL')]}),patch.object(cap,'probes',return_value=chunks):
            self.assertEqual(list(cap.loaded_modules(None,ram)),[])
            for i in (1,3,5,6,7,8):struct.pack_into('<I',ram,base+4*i,base)
            self.assertEqual(list(cap.loaded_modules(None,ram))[0]['hits'],12)
            ram[base+256:base+512]=bytes(256)
            self.assertFalse(list(cap.loaded_modules(None,ram)))

    def test_packed(self):
        self.assertEqual(operate(0x248,0x123400,1),0x1234ff)
        self.assertEqual(operate(0x389,7,9),7<<64|9)
        self.assertEqual(operate(0x3a9,7<<64,9<<64),9<<64|7)
        self.assertEqual(operate(0x489,0xff,0x101),1)
        self.assertEqual(operate(0x4e9,0,0),(1<<128)-1)

    @research
    def test_ee_division_edges(self):
        from block_run import exceptional_division as special
        self.assertEqual(special(-7,0,True),(1,-7))
        self.assertEqual(special(-7,0,False),(-1,-7))
        self.assertEqual(special(0,0,True),(-1,0))
        self.assertEqual(special(1<<31,-1,True),(-(1<<31),0))
        self.assertIsNone(special(5,2,True))

    @research
    def test_variation_and_sites(self):
        from block_search import varied
        a=([],[3,7,4,1,2])
        b=([],[3,7,4,2,2])
        self.assertTrue(varied(([a,b,b,a],[7],0)))
        self.assertFalse(varied(([a,b,b,b],[7],0)))
        self.assertFalse(varied(([a,b,b,a],[7,8],0)))

    @research
    def test_extended_mips(self):
        import block_run
        from wide_c import recover
        # Copy an unaligned word via little-endian left/right pairs.
        load=[(34<<26)|(4<<21)|(2<<16)|4,(38<<26)|(4<<21)|(2<<16)|1,
              (42<<26)|(5<<21)|(2<<16)|4,(46<<26)|(5<<21)|(2<<16)|1]
        # A packed copy with two aligned quadword operands.
        vector=[(30<<26)|(4<<21)|(2<<16),(31<<26)|(5<<21)|(2<<16)]
        madd=[(4<<21)|19,0x70000000|(5<<21)|(6<<16)|(2<<11)]
        for sequence in (load,vector,madd):
            body=struct.pack('<%dI'%(len(sequence)+2),*sequence,0x03e00008,0)
            source,skip,_=recover(0,body,0x1000,allow_loops=True,extended=True)
            with patch.object(block_run,'EXTENDED',True):
                result=block_run.prepare(0,{0:(0,body,source,skip)},{0:{}},seeds=[3],unit='2189')
            args,events=result[0][0][:2]
            if sequence==load:
                self.assertEqual(events[:3],[1,4,args[0]+1])
                self.assertEqual(events[4:8],[2,4,args[1]+1,events[3]])
            if sequence==vector:
                self.assertEqual(events[3:16:4],events[19:32:4])
                self.assertEqual(events[18],args[1])
            if sequence==madd:
                self.assertEqual(events[1],(args[0]+args[1]*args[2])&0xffffffff)
