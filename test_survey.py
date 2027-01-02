"""Consistency checks for the published Block 01 survey, without game data."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent


def read(name):
    return json.loads((ROOT / name).read_text(encoding='utf-8'))


class SurveyCheckpoint(unittest.TestCase):
    def test_promoted_profiles(self):
        data = read('results/block01-survey.json')
        modes = read('block01-profiles.json')
        summary = read('results/block01-summary.json')
        additions = data['profiles']
        self.assertEqual(len(data['bases']), 4)
        occupied = set()
        for base in data['bases']:
            for delta in (0, 811):
                seeds = set(range(base + delta, base + delta + 128))
                self.assertTrue(occupied.isdisjoint(seeds))
                occupied.update(seeds)
        for unit, item in additions.items():
            self.assertEqual(modes[unit], item['mode'])
            self.assertIn(item['previous'], ('constant', 'partial', 'reference'))
            self.assertFalse(item['pixel'])
        self.assertEqual(summary['passed'], 802 + len(additions))
        self.assertEqual(summary['tested_sites'], 1395 + sum(
            item['sites'] for item in additions.values()))

    def test_pixel_partition(self):
        data = read('results/pixel-stops.json')
        groups = data['groups']
        ids = [i for group in groups for i in group['callers']]
        ids.extend(data['reference_completed'])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 38)
        self.assertEqual(len(data['reference_completed']), 4)
        self.assertEqual(sum(len(g['callers']) for g in groups
                             if g['reason'] == 'invalid address'), 25)
