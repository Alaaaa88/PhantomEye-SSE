# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub's
**"Report a vulnerability"** flow (Security tab of this repository)
rather than opening a public issue. Do not include real keys, tokens
from a production index, or personal data in a report — synthetic
examples only.

## Scope and expectations

PhantomEye is a reference/teaching implementation of an HMAC-token
blind index. Its security depends on things outside this code:

- **Key custody.** Anyone with the key can test guesses against the
  index offline, which is practical for low-entropy fields. Keep the
  key on the trusted side or in a KMS/HSM, never beside the index.
- **Leakage.** Equal values produce equal tokens, so equality and
  frequency patterns are visible to whoever holds the index. See the
  threat model in the README before adopting the design.
- **Record encryption is out of scope.** This code indexes; it does
  not encrypt payloads.

Reports that a documented limitation exists (equality/frequency
leakage, exact-match only) are appreciated as documentation feedback
but are design trade-offs, not vulnerabilities. Reports that the code
does something weaker than the README claims — for example storing
plaintext, or tokens colliding across fields — are very welcome.
