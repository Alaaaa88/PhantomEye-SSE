"""Reproducible PhantomEye benchmark -- methodology first, numbers second.

What is measured, in-process, with the standard library only:

* **Index build**: inserting ``--records`` synthetic values
  (``user-<i>@example.com``) into a fresh :class:`BlindIndex`.
* **Search**: ``--searches`` exact-match lookups of values known to be
  present (chosen with a fixed seed), each including HMAC token
  generation plus the dict lookup.

Each phase is repeated ``--repetitions`` times after one warm-up pass,
and the **median** is reported (means hide outliers; a single timed
search, as in an earlier version of this repo, measures timer noise).
Timings use ``time.perf_counter_ns``.

What is *not* measured: record encryption/decryption, disk or database
I/O, and network round-trips. In a deployed system those dominate, so
treat these numbers as the cost of the index operation itself on the
machine you run it on -- not as end-to-end search latency, and not as a
figure that transfers to other hardware.

Run:  python3 benchmark.py                 # defaults below
      python3 benchmark.py --records 1000000 --repetitions 3
"""

from __future__ import annotations

import argparse
import platform
import random
import secrets
import statistics
import time

from phantomeye import BlindIndex


def build_index(records: int, key: bytes) -> BlindIndex:
    index = BlindIndex(key)
    for i in range(records):
        index.add(i, f"user-{i}@example.com", field="email")
    return index


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--records", type=int, default=100_000)
    parser.add_argument("--searches", type=int, default=10_000)
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args()
    if min(args.records, args.searches, args.repetitions) <= 0:
        parser.error("--records, --searches and --repetitions must be positive")

    key = secrets.token_bytes(32)
    # Fixed seed: every run searches for the same spread of present values.
    rng = random.Random(20261223)
    queries = [
        f"user-{rng.randrange(args.records)}@example.com"
        for _ in range(args.searches)
    ]

    # Warm-up (untimed) so first-run effects stay out of the medians.
    warm = build_index(min(args.records, 1_000), key)
    for query in queries[:100]:
        warm.search(query, field="email")

    build_seconds: list[float] = []
    search_microseconds: list[float] = []
    index = None
    for _ in range(args.repetitions):
        start = time.perf_counter_ns()
        index = build_index(args.records, key)
        build_seconds.append((time.perf_counter_ns() - start) / 1e9)

        start = time.perf_counter_ns()
        hits = sum(1 for q in queries if index.search(q, field="email"))
        elapsed_ns = time.perf_counter_ns() - start
        assert hits == args.searches, "benchmark queries must all hit"
        search_microseconds.append(elapsed_ns / args.searches / 1_000)

    print("PhantomEye blind-index benchmark")
    print(f"  python            : {platform.python_implementation()} "
          f"{platform.python_version()} on {platform.system()} "
          f"{platform.machine()}")
    print(f"  corpus            : {args.records:,} synthetic records "
          f"(user-<i>@example.com), field='email'")
    print(f"  searches per rep  : {args.searches:,} present-value lookups "
          f"(fixed seed), token generation included")
    print(f"  repetitions       : {args.repetitions} (after warm-up), "
          f"median reported")
    print(f"  index build       : median {statistics.median(build_seconds):.3f} s "
          f"({args.records / statistics.median(build_seconds):,.0f} records/s)")
    print(f"  search            : median "
          f"{statistics.median(search_microseconds):.2f} us per lookup "
          f"(in-process; excludes encryption, I/O, network)")


if __name__ == "__main__":
    main()
