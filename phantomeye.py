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

Key rotation is supported: ``begin_rotation(new_key)`` starts a
transition in which searches check tokens under both the new and the
previous key(s), ``reindex(entries)`` moves records to new-key tokens,
and ``finish_rotation()`` drops the old key(s). Re-indexing needs the
caller to supply the values again -- a token cannot be converted to a
token under a different key, which is the point of keying it.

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

    def __init__(
        self,
        key: bytes,
        *,
        normalize_case: bool = True,
        previous_keys: Iterable[bytes] = (),
    ) -> None:
        self._key = self._validate_key(key)
        # Keys retired by an in-progress rotation. Searches check tokens
        # under these as well as the current key, so records that have
        # not been re-indexed yet stay findable. New writes (add) only
        # ever use the current key.
        self._previous_keys: list[bytes] = []
        for previous in previous_keys:
            previous = self._validate_key(previous)
            if previous == self._key or previous in self._previous_keys:
                raise ValueError("previous_keys must differ from the current key and each other")
            self._previous_keys.append(previous)
        self._normalize_case = normalize_case
        # token -> ordered set of record IDs (dict used as an ordered set,
        # so re-adding the same record under the same value is a no-op and
        # results come back in insertion order).
        self._index: dict[str, dict[Hashable, None]] = {}
        self._record_count = 0

    @staticmethod
    def _validate_key(key: bytes) -> bytes:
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
        return key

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

    def _token_with_key(self, key: bytes, value: str, field: str) -> str:
        message = (
            _TOKEN_DOMAIN
            + b"\x00"
            + field.encode("utf-8")
            + b"\x00"
            + self._normalize(value).encode("utf-8")
        )
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def make_token(self, value: str, *, field: str = "value") -> str:
        """Return the blind-index token for ``value`` under ``field``.

        The field name is part of the HMAC input (domain separation), so
        the same value indexed as an ``email`` and as a ``username``
        produces unrelated tokens and cannot be correlated across fields.
        Field names are labels, not secrets; they must simply be stable.

        The full 256-bit HMAC-SHA256 output is used (64 hex characters).
        Truncating would shrink the index but introduce token collisions
        and false-positive matches, so this implementation does not.

        This always uses the current key, including during a rotation:
        new writes go under the new key only.
        """
        return self._token_with_key(self._key, value, self._validate_field(field))

    def make_tokens(self, value: str, *, field: str = "value") -> list[str]:
        """Tokens for ``value`` under the current and any previous keys.

        Current key first. Outside a rotation this is a one-element list
        equal to ``[make_token(value, field=field)]``. During a rotation
        a trusted client can send all of these tokens to the storage
        side, which looks each one up and merges the results -- that is
        the dual-token lookup that keeps not-yet-re-indexed records
        findable without the storage side holding any key.
        """
        field = self._validate_field(field)
        return [
            self._token_with_key(key, value, field)
            for key in (self._key, *self._previous_keys)
        ]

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

        During a key rotation this checks the token under the current
        key and under every previous key, merging the results without
        duplicates (a record re-indexed while its old entry still
        existed, or added both before and after rotation began, appears
        once). Current-key matches come first.
        """
        seen: dict[Hashable, None] = {}
        for token in self.make_tokens(value, field=field):
            for record_id in self.lookup_token(token):
                seen.setdefault(record_id, None)
        return list(seen)

    # -- key rotation ------------------------------------------------------
    #
    # Rotating the key means every token changes, and a token cannot be
    # converted into the token for the same value under a new key --
    # that irreversibility is what keying the HMAC buys. So rotation is
    # a three-step transition driven by the trusted side, which is the
    # only side that can recompute tokens from values:
    #
    #   1. begin_rotation(new_key): new writes use the new key; searches
    #      check tokens under both keys (dual-token lookup), so records
    #      indexed under the old key stay findable.
    #   2. reindex(entries): the caller supplies (record_id, value,
    #      field) entries again; each is added under the new key and
    #      removed from its old-key token.
    #   3. finish_rotation(): previous keys are dropped. Any record the
    #      caller forgot to re-index becomes unfindable by search (its
    #      old token is still in the index and still answers
    #      lookup_token, but no search will compute that token again).
    #
    # Leakage is unchanged by rotation: equality and frequency patterns
    # are visible under either key, and during the transition an
    # observer of the index can plausibly link an old token to its
    # replacement by identical record-ID sets and timing. Rotation
    # limits the value of a leaked old key for *future* index
    # snapshots; it does nothing for snapshots already taken, which
    # remain testable offline by whoever holds the old key.

    @property
    def rotation_in_progress(self) -> bool:
        """True while previous keys are still accepted for searching."""
        return bool(self._previous_keys)

    @property
    def previous_key_count(self) -> int:
        """How many retired keys searches still check (keys stay secret)."""
        return len(self._previous_keys)

    def begin_rotation(self, new_key: bytes) -> None:
        """Start rotating to ``new_key``; keep searching under old keys.

        Raises if ``new_key`` is invalid, equals the current key, or is
        already a previous key (rotating back to a retired key would
        resurrect its tokens). Beginning a second rotation before
        finishing the first is allowed: all retired keys stay searchable
        until :meth:`finish_rotation`.
        """
        new_key = self._validate_key(new_key)
        if new_key == self._key:
            raise ValueError("new_key must differ from the current key")
        if new_key in self._previous_keys:
            raise ValueError("new_key is a retired key; generate a fresh key instead")
        self._previous_keys.insert(0, self._key)
        self._key = new_key

    def reindex(
        self, entries: Iterable[tuple[Hashable, str] | tuple[Hashable, str, str]]
    ) -> int:
        """Move ``entries`` from previous-key tokens to current-key tokens.

        Each entry is ``(record_id, value)`` or ``(record_id, value,
        field)``. The caller must supply the values: they are not (and
        must not be) recoverable from the index. Each entry is added
        under the current key and removed from its token under every
        previous key; empty token buckets are deleted. Returns how many
        entries had an old-key entry removed (i.e. were actually moved);
        entries that were not in the index are simply added.
        """
        moved = 0
        for entry in entries:
            if len(entry) == 2:
                record_id, value = entry
                field = "value"
            elif len(entry) == 3:
                record_id, value, field = entry
            else:
                raise ValueError(
                    "reindex entries must be (record_id, value) or "
                    "(record_id, value, field)"
                )
            field = self._validate_field(field)
            self.add(record_id, value, field=field)
            removed = False
            for key in self._previous_keys:
                old_token = self._token_with_key(key, value, field)
                bucket = self._index.get(old_token)
                if bucket is not None and record_id in bucket:
                    del bucket[record_id]
                    self._record_count -= 1
                    removed = True
                    if not bucket:
                        del self._index[old_token]
            if removed:
                moved += 1
        return moved

    def finish_rotation(self) -> None:
        """Drop all previous keys; searches use only the current key.

        Call this only after every record has been re-indexed (or
        deliberately abandoned): un-re-indexed records stop being
        findable by :meth:`search` from this point.
        """
        self._previous_keys.clear()

    def rotate_key(
        self,
        new_key: bytes,
        entries: Iterable[tuple[Hashable, str] | tuple[Hashable, str, str]],
    ) -> int:
        """Rotate to ``new_key`` and re-index ``entries`` in one call.

        Equivalent to begin_rotation + reindex + finish_rotation, and
        returns reindex's moved count. If reindexing raises partway,
        the index is left mid-rotation (dual-token lookup still active)
        rather than with the old key dropped -- finish or retry from
        there instead of losing findability.
        """
        self.begin_rotation(new_key)
        moved = self.reindex(entries)
        self.finish_rotation()
        return moved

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
            f"normalize_case={self._normalize_case}, "
            f"previous_keys={len(self._previous_keys)})"
        )
