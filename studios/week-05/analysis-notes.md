# Week 5 Analysis Notes

## Task 1 — Authenticated Diffie-Hellman

In TLS 1.3, authentication of the ephemeral Diffie-Hellman exchange comes from
the server's certificate chain and its `CertificateVerify` signature over the
handshake transcript, which binds the server's authenticated identity to that
specific exchange.

The MITM simulation replaces the public value traveling in both directions.
Alice derives `g^(am)` and Bob derives `g^(bm)`, while Mallory can derive each
matching value from Alice's and Bob's public values. Encryption may protect each
individual leg, but Alice and Bob have not authenticated whom each leg reaches.

## Task 2 — Certificate-chain validation

The legitimate leaf-to-intermediate-to-root chain validates because every
signature is issued by the next certificate and its final public key is in the
trust store. The self-signed forgery and rogue-CA chain both fail at the same
check: Mallory can create valid signatures with her own private keys, but she
cannot place the corresponding root public key in a clean trust store.

## Task 3 — Trust-store poisoning

`poison_trust_store` copies the original set before adding the rogue root, so the
caller's clean trust store remains unchanged. Once the rogue public key becomes
a configured trust anchor, the exact chain previously rejected by `validate`
is accepted. The signature algorithm did not fail; the validator was given a
malicious trust decision.

This toy attack models failures such as malware installing a local root or a CA
wrongly issuing a certificate. Certificate Transparency is a detective control:
it can expose mis-issuance but does not prevent the issuance itself.
