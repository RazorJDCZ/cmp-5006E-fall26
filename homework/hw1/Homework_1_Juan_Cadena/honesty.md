# Where our breaks or design might be unfair

**Student:** Juan Diego Cadena
**Student ID:** 329220

## 1. The final bytes in the stream attacks

In `reused_pad`, the target is 70 bytes long while the other messages are at most
69 bytes long. The same thing happens in `ctr_log`. Reuse makes it possible to
recover the first 69 bytes, but there is no second ciphertext that reveals the
keystream at the final position. Saying that the final characters are `k` and `2`
is reasonable because of the language and the scenario, but it is not a
cryptographic confirmation. The scripts separate the recovered prefix from the
inferred byte. I think this is the clearest limitation in the provided material.

## 2. The ECB attack needs outside context

The repeated blocks prove that records 0 and 2 share a role and department, but
the ciphertext alone does not say that the role is called `admn`. To assign that
label, the attacker must know Alice's role, know one example row, or have access
to an encryption function. My inference assumes that the attacker knows the
format and one record. This is common with structured data, but it is still an
additional assumption.

## 3. The token contains two `role` fields

The forged token passes `verify_token`, which is the confirmation oracle that is
available. However, the result contains `role=user` followed by `role=admin`.
The target does not include the parser that decides permissions. The escalation
only works if the system uses the last value, as some parsers do. If it uses the
first value or rejects duplicate fields, the MAC is still forged but there is no
privilege escalation. For that reason, I do not claim that escalation is
unconditional.

## 4. The timing attack depends on the computer

This is the attack I consider least stable. Taking the median helps, and the
target deliberately amplifies the work done for every matching byte, but the OS
scheduler, power saving, temperature, and other processes still add noise. The
script reports how many measurements it used and verifies the secret at the end.
Over a real network, latency would require many more samples and probably a more
careful statistical analysis.

## 5. SECS depends on trust that it cannot create by itself

The design depends on the CA not issuing Alice's certificate to an attacker, on
private keys being protected, and on the application displaying the same bytes
that it signs. If any of those conditions fail, a valid signature may be
technically correct while representing the wrong person or a document that the
person never saw. PKI moves part of the trust problem; it does not remove it.

## 6. Receiving is not the same as reading

RA and RB prove that the application verified the final copy and signed a
receipt. They cannot prove that a person understood or even read the contract. A
party may also quit before signing its receipt. My solution handles this by
leaving the operation incomplete, but it cannot force someone to cooperate. A
truly fair exchange protocol would probably need a trusted third party or another
mechanism, which would make the system more complex.

## 7. Confidentiality versus auditability

Encrypting the terms protects the contract from the network and intermediaries,
but it also makes it harder for a third party to audit the contents without
permission. Keeping F, certificates, and receipts improves evidence and
non-repudiation, but it increases the impact of a leak from the local archive.
Access should be limited and a retention period should be defined. Keeping
everything forever is not automatically safer.
