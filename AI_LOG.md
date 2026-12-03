# AI Use Log

## Week 5 — Diffie-Hellman, MITM, and PKI

**Tool:** OpenAI Codex

**What I asked:** Complete every requested part of the Week 5 studio and provide
a summary of the work.

**What I got:** Implementations of the Diffie-Hellman public/shared values, the
two-legged MITM simulation, and non-mutating trust-store poisoning; a conditional
Control Scorecard for DH, certificate chains, and TLS 1.3; and concise analysis
of the authentication and trust-anchor failures.

**What I did with it:** The implementation was checked with the provided Week 5
test suite, including the two guarantee-collapse tests. The conceptual answers
were recorded in `studios/week-05/analysis-notes.md` and the required rows in
`studios/week-05/control-scorecard.md`.

**Did I understand it?** To be confirmed by the student. I should be able to
explain why unauthenticated DH permits two different shared secrets, why both
forgeries fail at the trust anchor, why copying the trust store matters, and why
TLS 1.3 depends on all of DH authentication, PKI trust, key strength, and correct
AEAD nonce use.

## Week 6 — Injection Oracles and Scanner Duel

**Tool:** OpenAI Codex

**What I asked:** Complete the Week 6 studio and explain the work performed.

**What I got:** Implementations for oracle-confirmed SQL injection, reflected
XSS, and command injection; a parser that converts the canned LLM review into
structured scan results; the LLM-versus-regex comparison; a four-axis SQLi
Control Scorecard; and a two-line responsible-disclosure note. Codex also found
that the supplied harness referenced a missing Duel-2 fixture and added a fallback
to the ground-truth file shipped inside the Week 6 folder.

**What I did with it:** Ran all six provided tests with the repository root on
`PYTHONPATH`, checked the vulnerable source against the hand-written ground truth,
and recorded the observed precision, recall, false positives, and missed SQLi in
`studios/week-06/analysis-notes.md`.

**Did I understand it?** To be confirmed by the student. I should be able to
explain why a leaked canary is stronger SQLi evidence than a changed response,
why escaped reflection is not confirmed XSS, why the regex scanner missed a
multi-line query, and why the LLM's access-control claim is a false positive.
