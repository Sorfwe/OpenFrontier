"""Offline guard and boundary checks. No game or emulator is needed."""
from importlib.util import find_spec
from struct import pack
import unittest
from unittest.mock import patch
import block_cache,block_services,block_close,block_virtual,block_optional

research=unittest.skipUnless(all(find_spec(x) for x in ('unicorn','capstone','rabbitizer','elftools')),
                             'optional local research dependencies')

class RuntimeGuards(unittest.TestCase):
    @research
    def test_rank_accounts_for_shared_obstacles(self):
        from block_queue import rank
        rows=rank({'1':['x','x'],'2':['x','y'],'3':['z'],'4':['z'],'5':['y','x']})
        self.assertEqual(rows,[('z',2,2,[3,4]),('x',3,1,[1,2,5]),('y',2,0,[2,5])])

    def test_unknown_kernel(self):
        self.assertFalse(block_cache.checked(b''))
        self.assertFalse(block_services.valid(bytes(256)))
        self.assertFalse(block_virtual.observed(bytes(256)))
        self.assertIsNone(block_optional.callback(bytes(144)))
        self.assertIsNone(block_optional.callback(bytes(356)))

    def test_semaphore_cases(self):
        for seed in range(256):
            args=[10,0,0]
            mem={}
            block_services.fixture('2722',seed,args,mem)
            self.assertEqual(args[2],seed%2)
            if args[1]<256:
                self.assertIn(mem[block_services.TABLE+args[1]*32+4],(1,2,3,4,0xffffffff))
            self.assertEqual(mem[block_services.CURRENT],seed%16)

    def test_close_paths(self):
        for seed in range(128):
            mem={}
            args=[0]
            block_close.fixture('2203',seed,args,mem)
            slot=args[0]-1
            if slot<16:
                self.assertEqual(mem[block_close.ENTRY+slot*8],block_close.TABLE)
                self.assertIn(mem[block_close.TABLE+32],(0,block_close.BACKEND))
            else:self.assertNotIn(block_close.ENTRY+slot*8,mem)
            self.assertLess(mem[0x1e40000-0xf48],5)

    def test_bounded_object_list(self):
        for seed in range(14):
            mem={}
            block_virtual.fixture(seed,[0x1000000],mem)
            p=mem[mem[0x1000004]]
            seen=set()
            while p:
                self.assertNotIn(p,seen)
                seen.add(p)
                self.assertEqual(mem[mem[p+8]+20],block_virtual.BASE+0x120610)
                p=mem[p]
            self.assertIn(len(seen),(0,3))

    @research
    def test_null_propagation(self):
        # s3 receives argument 5, survives a call and feeds a2.
        words=[0x0120982d,0x0c000400,0,0x0c000404,0x0260302d,0x03e00008,0]
        state=block_optional.arguments(pack('<7I',*words),0x2000)
        self.assertEqual(state[3][6],9)
        self.assertEqual(state[3][9],-1)
        # One path bypasses the clear in a different basic block.
        words=[0x10800002,0,0x0000302d,0x0c000404,0,0x03e00008,0]
        self.assertEqual(block_optional.arguments(pack('<7I',*words),0x2000)[3][6],-1)

    def test_restricted_graph(self):
        nodes={i:(i,bytes([i]),'',set()) for i in range(4)}
        graph={0:{1:1},1:{2:2},2:{},3:{3:1}}
        calls=[{1:{9:0}},{2:{6:9}},{},{3:{9:-1}}]
        with patch.object(block_optional,'callback',side_effect=lambda b:6 if b==bytes([2]) else None), \
             patch.object(block_optional,'arguments',side_effect=lambda b,a:calls[b[0]]):
            nodes={('src',i):v for i,v in nodes.items()}
            wrapped={('src',i):{j:('src',t) for j,t in e.items()} for i,e in graph.items()}
            closed=block_optional.restrict({('src',0),('src',3)},nodes,wrapped,set(nodes))
            self.assertIn(('src',0),closed)
            self.assertNotIn(('src',3),closed)
