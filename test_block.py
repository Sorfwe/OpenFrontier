"""Synthetic regressions for closed call graph linkage."""
import unittest
import struct
from importlib.util import find_spec


@unittest.skipUnless(all(find_spec(n) for n in ("rabbitizer","elftools","unicorn","capstone")),
                     "optional local research dependencies")
class BlockIntegration(unittest.TestCase):
    def test_boundary(self):
        from block_graph import procedure_size
        data=struct.pack('<7I',0x14800003,0,0x03e00008,0,0x24020001,0x03e00008,0)
        self.assertEqual(procedure_size(data,0,len(data)),28)
        self.assertIsNone(procedure_size(data,0,24))

    def test_gate(self):
        from block_status import allowed
        self.assertFalse(allowed(1945,1944,4067,4067))
        self.assertFalse(allowed(1945,1945,4067,4066))
        self.assertFalse(allowed(0,0,0,0))
        self.assertTrue(allowed(1945,1945,4067,4067))

    def test_unresolved_and_cycle(self):
        from block_graph import closure
        g={0:{1:2},2:{},3:{0:4},4:{0:3},5:{9:6},7:{2:0,5:3}}
        self.assertEqual(closure(g),{0,2})
        self.assertEqual(closure(g,recursive=True),{0,2,3,4,7})
        g[3][1]=6
        self.assertEqual(closure(g,recursive=True),{0,2})

    def test_nested_real_argument_and_return(self):
        from block_run import prepare
        from block_link import linked_source
        from wide_c import recover
        code=struct.pack('<8I',0x27bdfff0,0xffbf0000,0x0c000040,0x24840008,
                          0x24420001,0xdfbf0000,0x03e00008,0x27bd0010)
        leaf=struct.pack('<2I',0x03e00008,0x24820010)
        nodes={}
        for j,body in enumerate((code,leaf)):
            source,skip,_=recover(j,body,512)
            nodes[j]=j,body,source,skip
        graph={0:{2:1},1:{}}
        src=linked_source(({0:dict(id=10)},nodes,graph,{},[],{0,1}))
        self.assertIn('sub1(r);',src)
        self.assertNotIn('invoke(',src)
        cases,sites,_=prepare(0,nodes,graph)
        self.assertEqual(sites,[2])
        for args,events in cases:
            self.assertEqual(events,[3,2,4,args[0]+25,0])

    def test_sound_list_and_slot(self):
        from block_run import sound_fixture
        for i in range(128):
            data=sound_fixture(i,0x123400)
            node=data[0x1e3ffe8]
            if not i%8:
                self.assertEqual(node,0)
                continue
            self.assertEqual(data[node+0x74],0)
            self.assertEqual(data[node+0x88]==0x123400,i%8!=1)
            self.assertEqual(data[node+4]!=0,i%8!=4)

    def test_backward_branch_is_bounded(self):
        from wide_c import recover
        data=struct.pack('<5I',0x2484ffff,0x1480fffe,0,0x03e00008,0)
        text,_,_=recover(1,data,0x200,allow_loops=True)
        self.assertIn('if (!--fuel)',text)
        self.assertIn('goto block0',text)

    def test_paired_access_requires_matching_registers(self):
        from wide_c import recover
        data=struct.pack('<4I',0x68820007,0x6c830000,0x03e00008,0)
        with self.assertRaisesRegex(ValueError,'unaligned pair'):
            recover(1,data,0x200,allow_loops=True)
