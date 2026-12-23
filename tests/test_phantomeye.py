"""Tests for the PhantomEye blind index (stdlib unittest only).

Run from the repository root:  python3 -m unittest discover -s tests -v
"""

import secrets
import unittest

from phantomeye import BlindIndex

KEY = bytes(range(32))  # fixed test key -- never use a known key for real data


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


if __name__ == "__main__":
    unittest.main()
