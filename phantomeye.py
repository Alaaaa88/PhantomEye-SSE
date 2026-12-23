"""PhantomEye: a small HMAC-token blind index for exact-match search.

A blind index lets a system find records by a field value (for example an
email address) without storing that value in plaintext in the index and
without decrypting every record to search. The trusted side, which holds
the key, turns a value into a deterministic token with HMAC-SHA256. The
storage side keeps only ``token -> [record_id, ...]`` and can answer a
lookup for a token it is given, without holding the key or the plaintext.

This module implements only that index. It does **not** encrypt records,
it is not a zero-knowledge protocol, and it is not a post-quantum scheme.
See README.md for the threat model and the leakage this design accepts
(notably: equal values produce equal tokens, so equality and frequency
patterns are visible to whoever holds the index).

Typical use::

    import secrets
    from phantomeye import BlindIndex

    key = secrets.token_bytes(32)          # keep this on the trusted side
    index = BlindIndex(key)
    index.add("rec-001", "sara@example.com", field="email")
    index.add("rec-002", "omar@example.com", field="email")

    index.search("SARA@example.com", field="email")   # -> ["rec-001"]
    index.search("nobody@example.com", field="email") # -> []

Standard library only. Requires Python 3.10+.
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata
from collections.abc import Hashable, Iterable

__all__ = ["BlindIndex", "MIN_KEY_BYTES", "RECOMMENDED_KEY_BYTES"]

#: Keys shorter than this are rejected outright.
MIN_KEY_BYTES = 16
#: Generate keys of at least this length (e.g. ``secrets.token_bytes(32)``).
RECOMMENDED_KEY_BYTES = 32

# Domain-separation prefix, versioned so a future token format can coexist
# with tokens produced by this one instead of silently colliding with them.
_TOKEN_DOMAIN = b"phantomeye:v1"


class BlindIndex:
    """Deterministic HMAC-token index mapping field values to record IDs.

    Parameters
    ----------
    key:
        Secret key as ``bytes``, at least :data:`MIN_KEY_BYTES` long
        (32 bytes recommended). It must stay on the trusted side of the
        system: anyone who obtains it can test guesses against the index
        offline, which matters most for low-entropy values. A ``str``
        passphrase is rejected on purpose -- derive a key with a proper
        KDF first if a passphrase is all you have.
    normalize_case:
        When true (default), values are stripped of surrounding whitespace,
        Unicode-NFC-normalized, and case-folded before tokenizing, so
        ``" Sara@Example.com "`` and ``"sara@example.com"`` match. The
        same normalization is applied when indexing and when searching.
        Turn it off for case-sensitive identifiers. Normalization is a
        matching decision, not a security feature: it also means values
        that differ only by case or surrounding whitespace share a token.

    Notes
    -----
    Exact match only: no substring, prefix, range, or fuzzy search.
    Lookups are average-case O(1) dict lookups plus one HMAC; that is a
    statement about the data structure, not a latency guarantee.
    """

    def __init__(self, key: bytes, *, normalize_case: bool = True) -> None:
        if isinstance(key, (bytearray, memoryview)):
            key = bytes(key)
        if not isinstance(key, bytes):
            raise TypeError(
                "key must be bytes; generate one with secrets.token_bytes(32) "
                "or derive one with a KDF instead of passing a passphrase"
            )
        if len(key) < MIN_KEY_BYTES:
            raise ValueError(
                f"key must be at least {MIN_KEY_BYTES} bytes "
                f"({RECOMMENDED_KEY_BYTES} recommended), got {len(key)}"
            )
        self._key = key
        self._normalize_case = normalize_case
        # token -> ordered set of record IDs (dict used as an ordered set,
        # so re-adding the same record under the same value is a no-op and
        # results come back in insertion order).
        self._index: dict[str, dict[Hashable, None]] = {}
        self._record_count = 0

    # -- token generation (trusted side: needs the key) --------------------

    def _normalize(self, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"value must be str, got {type(value).__name__}")
        normalized = unicodedata.normalize("NFC", value).strip()
        if self._normalize_case:
            normalized = normalized.casefold()
        if not normalized:
            raise ValueError("value must not be empty or only whitespace")
        return normalized

    @staticmethod
    def _validate_field(field: str) -> str:
        if not isinstance(field, str):
            raise TypeError(f"field must be str, got {type(field).__name__}")
        field = field.strip()
        if not field:
            raise ValueError("field must not be empty")
        return field

    def make_token(self, value: str, *, field: str = "value") -> str:
        """Return the blind-index token for ``value`` under ``field``.

        The field name is part of the HMAC input (domain separation), so
        the same value indexed as an ``email`` and as a ``username``
        produces unrelated tokens and cannot be correlated across fields.
        Field names are labels, not secrets; they must simply be stable.

        The full 256-bit HMAC-SHA256 output is used (64 hex characters).
        Truncating would shrink the index but introduce token collisions
        and false-positive matches, so this implementation does not.
        """
        field = self._validate_field(field)
        message = (
            _TOKEN_DOMAIN
            + b"\x00"
            + field.encode("utf-8")
            + b"\x00"
            + self._normalize(value).encode("utf-8")
        )
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    # -- indexing ----------------------------------------------------------

    def add(self, record_id: Hashable, value: str, *, field: str = "value") -> str:
        """Index ``record_id`` under ``value``; return the token used.

        Several records may share one value (duplicate values are kept, in
        insertion order). Adding the same ``record_id`` under the same
        value again does not create a duplicate entry. Only the token is
        stored -- never the plaintext value.
        """
        if record_id is None or (isinstance(record_id, str) and not record_id):
            raise ValueError("record_id must be a non-empty identifier")
        token = self.make_token(value, field=field)
        bucket = self._index.setdefault(token, {})
        if record_id not in bucket:
            bucket[record_id] = None
            self._record_count += 1
        return token

    def add_many(
        self, entries: Iterable[tuple[Hashable, str]], *, field: str = "value"
    ) -> int:
        """Index ``(record_id, value)`` pairs under one field.

        Returns the number of new entries added.
        """
        before = self._record_count
        for record_id, value in entries:
            self.add(record_id, value, field=field)
        return self._record_count - before

    # -- searching ---------------------------------------------------------

    def lookup_token(self, token: str) -> list[Hashable]:
        """Return record IDs stored under an already-computed ``token``.

        This is the storage-side operation: it needs neither the key nor
        the plaintext, which is the point of the design. A trusted client
        computes the token with :meth:`make_token` and the server only
        ever sees the token and the matching record IDs.
        """
        if not isinstance(token, str):
            raise TypeError(f"token must be str, got {type(token).__name__}")
        return list(self._index.get(token, ()))

    def search(self, value: str, *, field: str = "value") -> list[Hashable]:
        """Return IDs of records whose ``field`` equals ``value``.

        Returns an empty list when nothing matches -- including when the
        index was built with a different key, since tokens then differ.
        """
        return self.lookup_token(self.make_token(value, field=field))

    # -- introspection -----------------------------------------------------

    def __len__(self) -> int:
        """Number of distinct tokens in the index."""
        return len(self._index)

    @property
    def record_count(self) -> int:
        """Number of indexed (record, value) entries."""
        return self._record_count

    def tokens(self) -> list[str]:
        """All tokens currently in the index (no plaintext is stored)."""
        return list(self._index)

    def __repr__(self) -> str:
        # Deliberately excludes the key.
        return (
            f"BlindIndex(tokens={len(self)}, records={self._record_count}, "
            f"normalize_case={self._normalize_case})"
        )
