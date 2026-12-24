"""Tests for the PhantomEye blind index (stdlib unittest only).

Run from the repository root:  python3 -m unittest discover -s tests -v
"""

import secrets
import unittest

from phantomeye import BlindIndex

KEY = bytes(range(32))  # fixed test key -- never use a known key for real data
NEW_KEY = bytes(range(32, 64))
THIRD_KEY = bytes(range(64, 96))


class BlindIndexTest(unittest.TestCase):
    def setUp(self):
        self.index = BlindIndex(KEY)

    def test_index_build_and_search_hit(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        self.index.add("rec-002", "omar@example.com", field="email")
        self.assertEqual(len(self.index), 2)
        self.assertEqual(self.index.record_count, 2)
        self.assertEqual(
            self.index.search("sara@example.com", field="email"), ["rec-001"]
        )

    def test_search_miss_returns_empty_list(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        self.assertEqual(
            self.index.search("nobody@example.com", field="email"), []
        )

    def test_empty_index(self):
        self.assertEqual(len(self.index), 0)
        self.assertEqual(self.index.record_count, 0)
        self.assertEqual(self.index.search("sara@example.com"), [])
        self.assertEqual(self.index.lookup_token("0" * 64), [])

    def test_wrong_key_yields_no_match(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        other = BlindIndex(secrets.token_bytes(32))
        wrong_token = other.make_token("sara@example.com", field="email")
        self.assertEqual(self.index.lookup_token(wrong_token), [])
        self.assertNotEqual(
            wrong_token, self.index.make_token("sara@example.com", field="email")
        )

    def test_duplicate_values_keep_all_records_in_order(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        self.index.add("rec-002", "omar@example.com", field="email")
        self.index.add("rec-003", "sara@example.com", field="email")
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )
        self.assertEqual(len(self.index), 2)  # two distinct tokens
        self.assertEqual(self.index.record_count, 3)

    def test_readding_same_record_is_not_duplicated(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        self.index.add("rec-001", "sara@example.com", field="email")
        self.assertEqual(
            self.index.search("sara@example.com", field="email"), ["rec-001"]
        )
        self.assertEqual(self.index.record_count, 1)

    def test_token_determinism(self):
        first = self.index.make_token("sara@example.com", field="email")
        second = BlindIndex(KEY).make_token("sara@example.com", field="email")
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)  # full HMAC-SHA256 hex digest

    def test_plaintext_is_not_stored_in_index(self):
        self.index.add("rec-001", "sara@example.com", field="email")
        stored = repr(self.index._index)
        self.assertNotIn("sara", stored)
        self.assertNotIn("example.com", stored)
        for token in self.index.tokens():
            self.assertNotIn("sara", token)

    def test_field_separation(self):
        self.index.add("rec-001", "sara", field="username")
        self.assertEqual(self.index.search("sara", field="email"), [])
        self.assertNotEqual(
            self.index.make_token("sara", field="username"),
            self.index.make_token("sara", field="email"),
        )

    def test_normalization_is_consistent_between_add_and_search(self):
        self.index.add("rec-001", "Sara@Example.com", field="email")
        self.assertEqual(
            self.index.search("  sara@example.COM ", field="email"), ["rec-001"]
        )

    def test_case_sensitive_mode(self):
        index = BlindIndex(KEY, normalize_case=False)
        index.add("rec-001", "Sara@Example.com", field="email")
        self.assertEqual(index.search("sara@example.com", field="email"), [])
        self.assertEqual(
            index.search("Sara@Example.com", field="email"), ["rec-001"]
        )

    def test_lookup_token_needs_no_plaintext(self):
        token = self.index.add("rec-001", "sara@example.com", field="email")
        self.assertEqual(self.index.lookup_token(token), ["rec-001"])

    def test_add_many(self):
        added = self.index.add_many(
            [("rec-001", "sara@example.com"), ("rec-002", "omar@example.com")],
            field="email",
        )
        self.assertEqual(added, 2)
        self.assertEqual(
            self.index.search("omar@example.com", field="email"), ["rec-002"]
        )

    def test_invalid_key_rejected(self):
        with self.assertRaises(TypeError):
            BlindIndex("a-passphrase-is-not-a-key")
        with self.assertRaises(ValueError):
            BlindIndex(b"too-short")

    def test_invalid_value_and_field_rejected(self):
        with self.assertRaises(ValueError):
            self.index.add("rec-001", "   ")
        with self.assertRaises(ValueError):
            self.index.search("")
        with self.assertRaises(ValueError):
            self.index.add("rec-001", "sara@example.com", field=" ")
        with self.assertRaises(TypeError):
            self.index.add("rec-001", 12345)

    def test_repr_does_not_leak_key(self):
        self.assertNotIn(KEY.hex(), repr(self.index))


class KeyRotationTest(unittest.TestCase):
    def setUp(self):
        self.index = BlindIndex(KEY)
        self.index.add("rec-001", "sara@example.com", field="email")
        self.index.add("rec-003", "sara@example.com", field="email")
        self.index.add("rec-002", "omar@example.com", field="email")
        self.entries = [
            ("rec-001", "sara@example.com", "email"),
            ("rec-003", "sara@example.com", "email"),
            ("rec-002", "omar@example.com", "email"),
        ]

    def test_dual_token_lookup_during_rotation(self):
        old_token = self.index.make_token("sara@example.com", field="email")
        self.index.begin_rotation(NEW_KEY)
        self.assertTrue(self.index.rotation_in_progress)
        self.assertEqual(self.index.previous_key_count, 1)
        # Nothing re-indexed yet, but old records stay findable.
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )
        tokens = self.index.make_tokens("sara@example.com", field="email")
        self.assertEqual(len(tokens), 2)
        self.assertEqual(tokens[1], old_token)  # current first, then previous
        self.assertNotEqual(tokens[0], old_token)

    def test_new_writes_use_new_key_only(self):
        self.index.begin_rotation(NEW_KEY)
        token = self.index.add("rec-004", "layla@example.com", field="email")
        self.assertEqual(token, BlindIndex(NEW_KEY).make_token(
            "layla@example.com", field="email"))
        old_key_token = BlindIndex(KEY).make_token(
            "layla@example.com", field="email")
        self.assertEqual(self.index.lookup_token(old_key_token), [])
        self.assertEqual(
            self.index.search("layla@example.com", field="email"), ["rec-004"])

    def test_reindex_moves_records_and_removes_old_tokens(self):
        old_tokens = set(self.index.tokens())
        self.index.begin_rotation(NEW_KEY)
        moved = self.index.reindex(self.entries)
        self.assertEqual(moved, 3)
        self.assertEqual(self.index.record_count, 3)  # moved, not duplicated
        self.assertEqual(len(self.index), 2)          # two values, two tokens
        self.assertTrue(old_tokens.isdisjoint(self.index.tokens()))
        for token in old_tokens:
            self.assertEqual(self.index.lookup_token(token), [])
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )

    def test_finish_rotation_drops_old_key(self):
        self.index.begin_rotation(NEW_KEY)
        # Re-index only Sara's records; Omar's is deliberately forgotten.
        self.index.reindex(self.entries[:2])
        self.index.finish_rotation()
        self.assertFalse(self.index.rotation_in_progress)
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )
        # The forgotten record is no longer findable by search, even
        # though its old token still sits in the index.
        self.assertEqual(self.index.search("omar@example.com", field="email"), [])
        old_token = BlindIndex(KEY).make_token("omar@example.com", field="email")
        self.assertEqual(self.index.lookup_token(old_token), ["rec-002"])

    def test_rotate_key_end_to_end(self):
        old_tokens = set(self.index.tokens())
        moved = self.index.rotate_key(NEW_KEY, self.entries)
        self.assertEqual(moved, 3)
        self.assertFalse(self.index.rotation_in_progress)
        self.assertTrue(old_tokens.isdisjoint(self.index.tokens()))
        self.assertEqual(
            self.index.search("omar@example.com", field="email"), ["rec-002"])
        # Tokens now equal a fresh index built directly under the new key.
        fresh = BlindIndex(NEW_KEY)
        for record_id, value, field in self.entries:
            fresh.add(record_id, value, field=field)
        self.assertEqual(set(self.index.tokens()), set(fresh.tokens()))

    def test_search_deduplicates_across_keys(self):
        self.index.begin_rotation(NEW_KEY)
        # Same record added again under the new key before re-indexing:
        # it exists under both tokens but must be returned once.
        self.index.add("rec-001", "sara@example.com", field="email")
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )

    def test_invalid_rotation_keys_rejected_and_state_unchanged(self):
        with self.assertRaises(ValueError):
            self.index.begin_rotation(KEY)          # same as current
        with self.assertRaises(ValueError):
            self.index.begin_rotation(b"too-short")
        with self.assertRaises(TypeError):
            self.index.begin_rotation("a-passphrase-is-not-a-key")
        self.assertFalse(self.index.rotation_in_progress)
        self.index.begin_rotation(NEW_KEY)
        with self.assertRaises(ValueError):
            self.index.begin_rotation(KEY)          # retired key reuse
        self.assertEqual(self.index.previous_key_count, 1)

    def test_chained_rotation_searches_all_previous_keys(self):
        self.index.begin_rotation(NEW_KEY)
        self.index.add("rec-004", "layla@example.com", field="email")
        self.index.begin_rotation(THIRD_KEY)
        self.assertEqual(self.index.previous_key_count, 2)
        # Records from both earlier keys remain findable.
        self.assertEqual(
            self.index.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )
        self.assertEqual(
            self.index.search("layla@example.com", field="email"), ["rec-004"])
        moved = self.index.reindex(
            self.entries + [("rec-004", "layla@example.com", "email")])
        self.assertEqual(moved, 4)
        self.index.finish_rotation()
        self.assertEqual(
            self.index.search("layla@example.com", field="email"), ["rec-004"])

    def test_reindex_respects_field_separation(self):
        index = BlindIndex(KEY)
        index.add("rec-001", "sara", field="username")
        index.add("rec-002", "sara", field="email")
        index.begin_rotation(NEW_KEY)
        moved = index.reindex([("rec-001", "sara", "username")])
        self.assertEqual(moved, 1)
        index.finish_rotation()
        self.assertEqual(index.search("sara", field="username"), ["rec-001"])
        self.assertEqual(index.search("sara", field="email"), [])

    def test_rotation_stores_no_plaintext_and_repr_hides_keys(self):
        self.index.rotate_key(NEW_KEY, self.entries)
        self.assertNotIn("sara", repr(self.index._index))
        self.assertNotIn(KEY.hex(), repr(self.index))
        self.assertNotIn(NEW_KEY.hex(), repr(self.index))

    def test_previous_keys_constructor_argument(self):
        # A process restarted mid-rotation can resume dual lookup.
        old_token = self.index.make_token("sara@example.com", field="email")
        resumed = BlindIndex(NEW_KEY, previous_keys=[KEY])
        resumed._index[old_token] = {"rec-001": None, "rec-003": None}
        resumed._record_count = 2
        self.assertEqual(
            resumed.search("sara@example.com", field="email"),
            ["rec-001", "rec-003"],
        )
        with self.assertRaises(ValueError):
            BlindIndex(NEW_KEY, previous_keys=[NEW_KEY])


if __name__ == "__main__":
    unittest.main()
