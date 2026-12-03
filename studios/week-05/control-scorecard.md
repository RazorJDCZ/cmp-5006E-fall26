# Week 5 Control Scorecard

| Mechanism | Guarantee (axis 2) | Condition / failure | Evidence from the studio |
|---|---|---|---|
| Diffie-Hellman | Establishes a shared secret against a passive eavesdropper, provided the endpoints are authenticated. | Without endpoint authentication, an active attacker can replace both public values and perform a man-in-the-middle attack. | `test_mitm_breaks_unauthenticated_dh` shows that Mallory shares a distinct secret with Alice and Bob while Alice and Bob do not share one with each other. |
| Certificate chain | Binds a public key to a name, provided every signature validates and the chain ends at a correctly managed trusted root. | A compromised, coerced, negligent, or locally installed rogue root can make an attacker-controlled chain appear valid. | Both forged chains fail at the trust anchor under the clean store; the rogue chain succeeds after its root is deliberately installed. |
| TLS 1.3 | Provides a confidential, integrity-protected, authenticated channel, provided its DH exchange is authenticated, its certificate chain and trust anchors are valid, its keys remain strong, and AEAD nonces are not reused. | Failure of any composed condition—authentication, trust, key strength, or nonce uniqueness—invalidates part of the channel guarantee. | The studio demonstrates the DH MITM and poisoned-root failures; the earlier crypto studios cover weak keys and AEAD nonce reuse. |

These guarantees are conditional. Diffie-Hellman supplies key agreement rather
than identity, PKI supplies identity only relative to configured trust anchors,
and TLS 1.3 composes those controls with authenticated encryption.
