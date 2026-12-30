"""Offline regression tests using published metadata only."""
import csv
import unittest
from pathlib import Path


def rows(name):
    with (Path(__file__).parent/"results"/(name+".csv")).open(encoding="utf8") as f:
        return list(csv.DictReader(f))


class Stage3(unittest.TestCase):
    def test_groups(self):
        tests=rows("hundred")
        self.assertEqual(len(tests),100)
        self.assertEqual(len({(x["source"],x["address"]) for x in tests}),100)
        for cat in ("global","loop","float","call","rel"):
            self.assertEqual(sum(x["group"]==cat for x in tests),20)
        self.assertEqual(len({x["source"] for x in tests if x["group"]=="rel"}),20)
        self.assertEqual([sum(int(x[k]) for x in tests) for k in ("size","draft","object_ok","strict","equal","packet")],
                         [36408,98,50,44,0,214961])

    def test_reuse(self):
        matches=rows("matches")
        self.assertEqual(len(set(x["sha256"] for x in matches)),184)
        self.assertEqual(sum(int(x["bounded"]) for x in matches),5043)
        self.assertEqual(len(rows("boot")),819)
        self.assertEqual(sum("size_candidate" in x.values() for x in rows("boot")),512)

    def test_scenario(self):
        for row in rows("scenarios"):
            unit=sum((int(x["packet"])+500+int(x["c_tokens"]))*
                     int(row["clean_rounds" if x["strict"]=="1" else "other_rounds"]) for x in rows("hundred"))
            self.assertEqual(unit*int(row["units"])//100,int(row["tokens"]))
