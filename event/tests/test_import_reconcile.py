import unittest
from urllib.parse import parse_qs, urlsplit

import _load

importer = _load.load_importer()


class FakeCTFd:
    """Just enough of /api/v1 flags + hints to exercise the reconcile helpers."""

    def __init__(self, flags=(), hints=()):
        self.flags = {i: dict(f, id=i) for i, f in enumerate(flags, start=100)}
        self.hints = {i: dict(h, id=i) for i, h in enumerate(hints, start=500)}
        self.calls = []
        self._next = 1000

    def api_json(self, method, path, payload=None):
        self.calls.append((method, path))
        url = urlsplit(path)
        parts = url.path.strip("/").split("/")  # api v1 <thing> ...
        if parts[2] == "challenges" and parts[4] == "flags":
            return {"data": list(self.flags.values())}
        if parts[2] == "flags":
            if method == "POST":
                self._next += 1
                self.flags[self._next] = dict(payload, id=self._next)
            elif method == "PATCH":
                self.flags[int(parts[3])].update(payload)
            elif method == "DELETE":
                del self.flags[int(parts[3])]
            return {"data": {}}
        if parts[2] == "hints":
            if len(parts) == 3 and method == "GET":
                assert parse_qs(url.query).get("challenge_id")
                return {"data": [{"id": h["id"], "cost": h["cost"]} for h in self.hints.values()]}  # locked view
            if len(parts) == 3 and method == "POST":
                self._next += 1
                self.hints[self._next] = dict(payload, id=self._next)
                return {"data": {}}
            hid = int(parts[3])
            if method == "GET":
                return {"data": self.hints[hid]}
            if method == "PATCH":
                self.hints[hid].update(payload)
                return {"data": {}}
        raise AssertionError(f"unexpected call {method} {path}")

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


class SyncFlagTests(unittest.TestCase):
    def test_rotated_flag_is_patched(self):
        ctfd = FakeCTFd(flags=[{"type": "static", "content": "flag{old}"}])
        self.assertTrue(importer.sync_flag(ctfd, 7, "flag{new}"))
        self.assertEqual([f["content"] for f in ctfd.flags.values()], ["flag{new}"])

    def test_old_flag_stops_being_accepted_when_new_one_already_exists(self):
        ctfd = FakeCTFd(flags=[{"type": "static", "content": "flag{old}"}, {"type": "static", "content": "flag{new}"}])
        self.assertTrue(importer.sync_flag(ctfd, 7, "flag{new}"))
        self.assertEqual([f["content"] for f in ctfd.flags.values()], ["flag{new}"])

    def test_missing_flag_is_created(self):
        ctfd = FakeCTFd()
        self.assertTrue(importer.sync_flag(ctfd, 7, "flag{new}"))
        self.assertEqual([f["content"] for f in ctfd.flags.values()], ["flag{new}"])

    def test_up_to_date_flag_makes_no_writes(self):
        ctfd = FakeCTFd(flags=[{"type": "static", "content": "flag{ok}"}])
        self.assertFalse(importer.sync_flag(ctfd, 7, "flag{ok}"))
        self.assertEqual(ctfd.writes(), [])

    def test_non_static_flags_are_left_alone(self):
        ctfd = FakeCTFd(flags=[{"type": "regex", "content": "flag\\{.*\\}"}])
        importer.sync_flag(ctfd, 7, "flag{new}")
        self.assertEqual(sorted(f["type"] for f in ctfd.flags.values()), ["regex", "static"])


class SyncHintsTests(unittest.TestCase):
    WANT = [{"content": "  first  ", "cost": 5}, {"content": "second", "cost": 10}]

    def test_stale_hint_text_and_cost_are_patched(self):
        ctfd = FakeCTFd(hints=[{"content": "OLD: try OPEN SESAME", "cost": 15}, {"content": "second", "cost": 10}])
        changed, extra = importer.sync_hints(ctfd, 7, self.WANT)
        self.assertEqual((changed, extra), (1, 0))
        self.assertEqual([(h["content"], h["cost"]) for h in ctfd.hints.values()], [("first", 5), ("second", 10)])

    def test_missing_hints_are_created(self):
        ctfd = FakeCTFd(hints=[{"content": "first", "cost": 5}])
        changed, extra = importer.sync_hints(ctfd, 7, self.WANT)
        self.assertEqual((changed, extra), (1, 0))
        self.assertEqual(len(ctfd.hints), 2)

    def test_extra_hints_are_reported_but_never_deleted(self):
        ctfd = FakeCTFd(hints=[{"content": "first", "cost": 5}, {"content": "second", "cost": 10}, {"content": "third", "cost": 20}])
        changed, extra = importer.sync_hints(ctfd, 7, self.WANT)
        self.assertEqual((changed, extra), (0, 1))
        self.assertEqual(len(ctfd.hints), 3)
        self.assertFalse([c for c in ctfd.calls if c[0] == "DELETE"])

    def test_in_sync_makes_no_writes(self):
        ctfd = FakeCTFd(hints=[{"content": "first", "cost": 5}, {"content": "second", "cost": 10}])
        self.assertEqual(importer.sync_hints(ctfd, 7, self.WANT), (0, 0))
        self.assertEqual(ctfd.writes(), [])


class ChallengesYmlConsistency(unittest.TestCase):
    def test_every_challenge_has_flag_value_category_and_hint_costs(self):
        import yaml

        with open(_load.EVENT_DIR / "ctfd-import/challenges.yml", encoding="utf-8") as f:
            data = yaml.safe_load(f)["challenges"]
        self.assertEqual(len(data), 24)
        for ch in data:
            for key in ("title", "category", "value", "flag"):
                self.assertIn(key, ch)
            for hint in ch.get("hints", []):
                self.assertIsInstance(hint["cost"], int)
                self.assertTrue(hint["content"].strip())


if __name__ == "__main__":
    unittest.main()
