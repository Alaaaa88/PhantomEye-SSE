# Contributing

Thanks for your interest in PhantomEye.

## Ground rules

- **Standard library only.** No runtime or test dependencies.
- **Honest claims.** Every performance or security statement in the
  README must be backed by code, a test, or a reproducible benchmark
  with stated methodology (corpus, repetitions, median). No
  single-run timings, no compliance claims.
- **Leakage changes need discussion.** Anything that changes what the
  index reveals (token format, normalization, truncation) should be
  raised in an issue first, with the threat-model impact spelled out.

## Development

```bash
python3 -m unittest discover -s tests -v   # run the test suite
python3 demo.py                            # synthetic demo
python3 benchmark.py                       # benchmark (see its docstring)
```

Please add or update tests for any behaviour change, and keep the
README in sync with the code — in this project, the documentation is
part of the security story.
