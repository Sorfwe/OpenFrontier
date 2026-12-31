"""Offline tests for PCSX2 captures. Synthetic bytes only."""
import tempfile
import unittest
from pathlib import Path
import struct
import zipfile
from unittest.mock import patch
import pcsx2_capture as cap


class CaptureTests(unittest.TestCase):
    def test_deflate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.p2s'
            with zipfile.ZipFile(p,'w',compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr(cap.MEMBER,bytes(range(128)))
            self.assertEqual(cap.read_state(p,128),bytes(range(128)))
            with self.assertRaises(ValueError):cap.read_state(p,129)

    def test_zstd_crc(self):
        try:import zstandard
        except ImportError:self.skipTest('optional zstandard')
        import zlib
        raw=bytes(range(256))*512
        packed=zstandard.ZstdCompressor(write_content_size=False).compress(raw)
        self.assertGreater(zstandard.get_frame_parameters(packed).window_size,65536)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'state.p2s'
            with zipfile.ZipFile(p,'w') as z:z.writestr(cap.MEMBER,packed)
            data=bytearray(p.read_bytes())
            pos=data.index(b'PK\x01\x02')
            for off in (8,pos+10):
                struct.pack_into('<H',data,off,93)
                struct.pack_into('<III',data,off+6,zlib.crc32(raw),len(packed),len(raw))
            p.write_bytes(data)
            self.assertEqual(cap.read_state(p,len(raw)),raw)
            data[pos+16]^=1
            p.write_bytes(data)
            with self.assertRaises(ValueError):cap.read_state(p,len(raw))

    def test_boot_and_probes(self):
        ram=bytes(range(256))*256
        with self.assertRaises(ValueError):cap.match_boot(bytes(len(ram)),0,ram)
        self.assertEqual(cap.match_boot(ram,0,ram),[16,16])
        chunks=[bytes([j])*64 for j in range(1,13)]
        probes=[(64*j,c) for j,c in enumerate(chunks)]
        self.assertEqual(cap.locate(bytes(32)+b''.join(chunks),probes)[0]['base'],32)
        self.assertFalse(cap.locate(b''.join(chunks[:4]),probes))

    def test_pointer_and_relocated_call(self):
        self.assertEqual(cap.physical(0x80100000),0x100000)
        self.assertIsNone(cap.physical(0xffffffff))
        with tempfile.TemporaryDirectory() as d,patch.object(cap,'PRIVATE',Path(d)/'captures'):
            inv=Path(d)/'links01'
            inv.mkdir()
            (inv/'sites.csv').write_text('source,target_module,site,destination,caller\nBIN/A.REL,BIN/A.REL,0x8,0x20,1\n')
            ram=bytearray(512)
            struct.pack_into('<I',ram,264,0x0c000000+288//4)
            mod=dict(base=256,module='A.REL')
            self.assertEqual(cap.direct_calls(ram,[mod])['match'],1)
            self.assertEqual(cap.direct_calls(ram,[])['missing'],1)
            ram[264]^=1
            self.assertEqual(cap.direct_calls(ram,[mod])['different'],1)
            observations={}
            cap.direct_calls(ram,[mod],observations)
            ram[264]^=1
            for _ in range(2):cap.direct_calls(ram,[mod],observations)
            self.assertEqual(observations,{('BIN/A.REL',8):{'match','different'}})
