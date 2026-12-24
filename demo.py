"""Runnable PhantomEye demo: exact-match search without a plaintext index.

All records below are synthetic. A fresh key is generated for each run;
in a real system the key would be generated once, kept on the trusted
(client) side or in a KMS/HSM, and never sent to the storage server --
the server only receives tokens and returns matching record IDs.

Run:  python3 demo.py
"""

import secrets

from phantomeye import BlindIndex

# Synthetic demo records. In a real system these payloads would be stored
# encrypted by the application (that encryption is out of scope here);
# the blind index only answers "which record IDs have this field value?".
RECORDS = [
    ("rec-001", "sara@example.com"),
    ("rec-002", "omar@example.com"),
    ("rec-003", "sara@example.com"),  # duplicate value, kept on purpose
    ("rec-004", "layla@example.com"),
]


def main() -> None:
    key = secrets.token_bytes(32)
    index = BlindIndex(key)
    for record_id, email in RECORDS:
        token = index.add(record_id, email, field="email")
        print(f"indexed {record_id}: email -> token {token[:16]}...")

    print(f"\nindex holds {len(index)} tokens for {index.record_count} records")
    print("(the plaintext emails above are not stored in the index)\n")

    # Search is exact-match, with the same normalization as indexing.
    for query in ("sara@example.com", " SARA@Example.com ", "nobody@example.com"):
        print(f"search email={query.strip()!r:28} -> {index.search(query, field='email')}")

    # Field separation: the same value under another field does not match.
    print(
        f"search username='sara@example.com'      "
        f"-> {index.search('sara@example.com', field='username')}"
    )

    # The storage side needs no key: a trusted client sends only a token.
    token = index.make_token("omar@example.com", field="email")
    print(f"\nserver-side lookup of token {token[:16]}... -> {index.lookup_token(token)}")

    # A different key produces a different token for the same value,
    # so looking that token up in this index finds nothing.
    wrong_key = BlindIndex(secrets.token_bytes(32))
    wrong_token = wrong_key.make_token("sara@example.com", field="email")
    print(
        f"token for same value under a wrong key  "
        f"-> lookup {index.lookup_token(wrong_token)}"
    )

    # Key rotation: begin (dual-token lookup keeps old records
    # findable), re-index from the values only the trusted side has,
    # then drop the old key. Every token changes; results do not.
    print("\nrotating to a fresh key...")
    index.begin_rotation(secrets.token_bytes(32))
    print(f"during rotation, search sara@example.com "
          f"-> {index.search('sara@example.com', field='email')}")
    moved = index.reindex(
        [(record_id, email, "email") for record_id, email in RECORDS]
    )
    index.finish_rotation()
    print(f"re-indexed {moved} records; after rotation, "
          f"search sara@example.com "
          f"-> {index.search('sara@example.com', field='email')}")
    print(f"index still holds {len(index)} tokens for "
          f"{index.record_count} records, under the new key only")


if __name__ == "__main__":
    main()
