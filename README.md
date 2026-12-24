# PhantomEye-SSE — a blind index for searching encrypted records

**PhantomEye is a small, tested Python implementation of a blind index:**
it lets a system find records by an exact field value (for example, an
email address) without storing that value in plaintext in the index and
without decrypting every record to search.

I'm Alaa Aljohani, a Saudi developer working where business systems meet
application security. That intersection is where this project lives: real
business systems — HR, CRM, support, billing — constantly need to look a
record up by *something*, and the lazy options are storing searchable
fields in plaintext or decrypting the whole table. A blind index is the
pragmatic middle ground, with trade-offs I document below instead of
hiding. This repo is my maintained implementation of that idea; an
earlier native C++ counterpart, SovereignVault-SSE-Core (an
`unordered_map` blind-token lookup), has been archived in its favour so
there is one honest, tested version to read.

## What this is, and what it is not

| This is | This is not |
| --- | --- |
| An HMAC-token **blind index** for exact-match lookup | Record encryption (encrypt payloads separately, e.g. AES-GCM in your app) |
| A teaching/reference implementation, stdlib-only | A zero-knowledge protocol — the index holder learns equality/frequency patterns (see leakage) |
| PDPL-**aware** by design (data minimisation, below) | "PDPL fully compliant" — compliance is an organisational + legal property, not a library feature |
| Classical HMAC-SHA256, keyed and domain-separated | Post-quantum cryptography — HMAC is not a post-quantum scheme |
| Independent personal project | Affiliated with, endorsed by, or built for Nafath, Tawakkalna, or any government platform |

Earlier versions of this README claimed things the code did not support
(sub-0.0001 ms searches, post-quantum resilience, zero-knowledge, full
PDPL compliance). I removed those claims and the old `BENCHMARK.txt`,
whose numbers had no reproducible methodology. What is claimed below is
what the code does and what you can re-run.

## How it works

```
 trusted side (holds the key)              storage side (no key, no plaintext)
 ────────────────────────────              ────────────────────────────────────
 value ──► normalize ──► HMAC-SHA256 ──► token ──►  token → [record IDs]
              (NFC, strip,     (key, "phantomeye:v1"        │
               case-fold)       ‖ field ‖ value)            ▼
                                                    matching record IDs
                                                    (payloads stay encrypted,
                                                     decrypted only by the app)
```

1. **Indexing:** for each record, the trusted side computes
   `token = HMAC-SHA256(key, "phantomeye:v1" ‖ field ‖ normalized value)`
   and stores only `token → [record_id, ...]`. The plaintext value is
   never stored in the index (there is a test for that).
2. **Searching:** the trusted side computes the token for the query
   value and sends only the token. The storage side does a dict lookup
   (`lookup_token`) and returns matching record IDs — it needs neither
   the key nor the plaintext.
3. **Field separation:** the field name is part of the HMAC input, so
   the same value indexed as `email` and as `username` produces
   unrelated tokens and cannot be correlated across fields.
4. **Exact match only.** No substring, prefix, range, or fuzzy search —
   that is the honest scope of a blind index. Duplicate values are
   supported: several records can share one token, returned in
   insertion order.

Why HMAC and not a plain hash? A plain `SHA256(email)` index can be
reversed by anyone with a dictionary of candidate emails — no key
needed. Keying the hash means an attacker who steals only the index
cannot test guesses offline; they would also need the key. That makes
**key custody the security boundary**: keep the key on the trusted side
or in a KMS/HSM, never next to the index.

## Quick start

Requires Python 3.10+. No dependencies.

```bash
python3 demo.py                                  # synthetic end-to-end demo
python3 -m unittest discover -s tests -v         # 27 tests
python3 benchmark.py                             # reproducible benchmark
```

```python
import secrets
from phantomeye import BlindIndex

key = secrets.token_bytes(32)        # trusted side only; store it safely
index = BlindIndex(key)

index.add("rec-001", "sara@example.com", field="email")
index.add("rec-003", "sara@example.com", field="email")   # duplicates kept

index.search(" SARA@Example.com ", field="email")  # -> ["rec-001", "rec-003"]
index.search("nobody@example.com", field="email")  # -> []
index.search("sara@example.com", field="username") # -> [] (field separation)

# Storage side: given only a token, no key and no plaintext needed.
token = index.make_token("sara@example.com", field="email")
index.lookup_token(token)                          # -> ["rec-001", "rec-003"]
```

Normalization (strip, Unicode NFC, case-fold) is applied identically
when indexing and searching, and can be disabled with
`BlindIndex(key, normalize_case=False)` for case-sensitive identifiers.
Normalization is a matching decision: values differing only by case or
surrounding whitespace intentionally share a token.

## Key rotation

Keys eventually need rotating — suspected exposure, staff changes, policy.
Rotation here is a three-step transition, because of a constraint worth
stating plainly: **a token cannot be converted into the token for the same
value under a new key.** That irreversibility is what keying the HMAC buys,
so re-indexing requires the trusted side to supply the values again; the
storage side cannot do it alone.

```python
index.begin_rotation(secrets.token_bytes(32))
# Dual-token lookup: searches now check tokens under the new key AND the
# previous key (make_tokens returns both), so records not yet re-indexed
# stay findable. New writes go under the new key only.
index.search("sara@example.com", field="email")   # still works

moved = index.reindex([("rec-001", "sara@example.com", "email"), ...])
# Each entry is added under the new key and removed from its old token.

index.finish_rotation()
# Previous key dropped. Anything not re-indexed is no longer findable by
# search — re-index everything, or use rotate_key(new_key, entries) to do
# all three steps in one call.
```

Beginning a second rotation before finishing the first is allowed (all
retired keys stay searchable until `finish_rotation()`), and
`BlindIndex(new_key, previous_keys=[old_key])` resumes a rotation after a
restart. Rotating back to a retired key is rejected.

What rotation does **not** do: the leakage below is unchanged — equality
and frequency patterns are visible under either key, and during the
transition an observer of the index can plausibly link an old token to its
replacement by identical record-ID sets and timing. Rotation limits the
value of a leaked old key for future index snapshots; snapshots already
taken remain testable offline by whoever holds that key. Treat a leaked
key as leaked data for low-entropy fields, rotated or not.

## Threat model and leakage — read this before using the idea

A blind index trades some information for searchability. Anyone who
holds the index (or can observe queries) learns:

- **Equality:** which records share the same field value, and when a
  query repeats a previous query — equal values produce equal tokens.
  This is inherent to deterministic searchable encryption.
- **Frequency:** how common each value is. If the value distribution is
  known or guessable (common surnames, status fields, governorates),
  frequency analysis can identify likely values *without* the key.
  Blind-index only fields where this leakage is acceptable.
- **Access patterns and result sizes:** which records are returned, and
  how many, for each query.
- **Dictionary attacks if the key leaks, or via a query oracle.** With
  the key, guessing is trivial — especially for low-entropy fields
  (national IDs, phone numbers, dates of birth have small search
  spaces). Protect the key, rate-limit and audit token generation, and
  think twice before blind-indexing low-entropy identifiers at all.

Tokens are **pseudonymous, not anonymous**: combined with other data
they can still relate to an identifiable person, so treat the index
itself as sensitive personal data.

### PDPL-aware design note (not a compliance claim)

Working in Saudi Arabia, I design with the Personal Data Protection Law
in mind: a blind index supports **data minimisation** (the searchable
copy of a field is a keyed token, not plaintext) and **purpose
limitation** (exact-match lookup for a stated purpose, not open-ended
browsing of decrypted records). That is a design contribution, nothing
more — PDPL compliance also depends on lawful basis, consent, retention,
access control, breach handling, and organisational measures that no
library can provide. This project makes no compliance claim.

## Benchmark (reproducible, methodology included)

`benchmark.py` measures, in-process: building an index of synthetic
`user-<i>@example.com` values, and exact-match searches for values known
to be present (fixed seed, HMAC token generation included). Each phase
runs 5 repetitions after a warm-up and reports the **median**. It
excludes record encryption, disk/database I/O, and network time — in a
deployed system those dominate, so read this as the cost of the index
operation itself, not end-to-end search latency.

Measured 2026-12-23, CPython 3.12.3 on Linux x86_64 (development
environment; re-run `python3 benchmark.py` on your own machine):

| Phase | Corpus | Repetitions | Median |
| --- | --- | --- | --- |
| Index build | 100,000 records | 5 | ≈ 0.47 s (≈ 210k records/s) |
| Search (token + lookup) | 10,000 lookups/rep | 5 | ≈ 4.7 µs per lookup |

Lookup is an average-case O(1) dict operation plus one HMAC — a
statement about the data structure, not a latency guarantee, and not a
claim that response time is identical at any scale.

## Design decisions

- **Full 256-bit tokens.** Truncating would shrink the index but add
  collisions and false positives; not worth it here.
- **Keys must be bytes, ≥ 16 (32 recommended).** A passphrase string is
  rejected on purpose — derive a key with a proper KDF if needed.
- **Versioned domain separation** (`phantomeye:v1 ‖ field ‖ value`) so a
  future token format can coexist with existing tokens.
- **Rotation keeps records findable throughout** via dual-token lookup,
  and fails safe: if re-indexing raises partway, the old key is not
  dropped, so nothing silently becomes unfindable.
- **Stdlib only, tests in CI** on Python 3.10–3.12. If a claim in this
  README is not backed by code or a test, it is a bug — please open an
  issue.

## Project layout

```
phantomeye.py            the BlindIndex implementation
demo.py                  synthetic end-to-end demo
benchmark.py             reproducible benchmark (methodology in docstring)
tests/test_phantomeye.py unittest suite
```

## License

MIT — see [LICENSE](LICENSE). Built by
[Alaa Aljohani](https://github.com/Alaaaa88) · application security ×
business systems, from Saudi Arabia.
