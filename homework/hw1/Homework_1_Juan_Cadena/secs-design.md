# Part B - Secure Electronic Contract Signing (SECS) Design

**Student:** Juan Diego Cadena

**Student ID:** 329220

## 1. Goal and scope

SECS allows Alice, the provider, and Bob, the client, to sign the same contract
and keep evidence of what happened. The protocol aims to provide four properties:
non-repudiation of origin, non-repudiation of receipt, integrity, and
confidentiality while the data is in transit.

The considered attacker can observe the network, modify messages, delete them,
replay old messages, or try to impersonate one of the parties. I do not assume
that the network is trustworthy. If Alice's or Bob's device is already completely
compromised, the attacker may be able to sign with that person's key, and the
protocol cannot solve that problem by itself. The design also does not promise
availability: an attacker may interrupt the connection, although this should not
let the attacker complete a valid contract.

In this design, **receiving** means that a participant's software decrypted,
verified, and accepted the final package. It does not prove that the person
actually read it.

## 2. Selected cryptographic primitives

| Element | Choice | Purpose |
|---|---|---|
| Digital signature | Ed25519 | Alice and Bob sign the contract and their receipts. This provides evidence that can be checked with their public keys. |
| Hash | SHA-256 | Creates a short contract identifier and connects signatures, receipts, and the transcript to the same exact bytes. |
| Key exchange | Ephemeral X25519 | Produces a session secret without sending it over the network and provides forward secrecy if identity keys are later exposed. |
| Key derivation | HKDF-SHA-256 | Converts the X25519 secret into separate keys for each direction and separate nonce bases. |
| Authenticated encryption | AES-256-GCM | Keeps the terms confidential and detects changes to messages within the session. |
| Identity | X.509 certificates and a trusted CA | Connects each Ed25519 verification key to Alice's or Bob's identity. |
| Randomness | Operating-system CSPRNG | Generates session identifiers, challenges, and ephemeral keys without predictable seeds. |

Ed25519 and X25519 have different jobs. The long-term Ed25519 key is used for
identity and evidence. The temporary X25519 key is used to agree on a session
secret. I would not reuse one key for both purposes.

To avoid having two programs serialize the same contract in different ways, the
contract is stored as canonical UTF-8 JSON: keys are sorted, dates use ISO 8601,
amounts include their currency, and optional whitespace is removed. `H(C)` always
means SHA-256 over those exact bytes, not over what the document happens to look
like on the screen.

## 3. Trust boundaries

```text
+-------------------------+      UNTRUSTED NETWORK       +-------------------------+
| TB1: Alice's device     | <==========================> | TB2: Bob's device       |
| - Ed25519 private key   |   signed and AEAD messages   | - Ed25519 private key   |
| - plaintext contract    |                              | - plaintext contract    |
+------------+------------+                              +------------+------------+
             |                                                        |
             | validate certificates and revocation                  |
             v                                                        v
      +--------------------------------------------------------------------+
      | TB3: Trusted PKI / CA                                              |
      | Binds identity to public key; does not receive plaintext terms     |
      +--------------------------------------------------------------------+

      +--------------------------------------------------------------------+
      | TB4: Each party's local evidence archive                           |
      | Stores C, signatures, receipts, certificates, and revocation state |
      +--------------------------------------------------------------------+
```

TB1 and TB2 must protect their private keys. The network is considered fully
hostile. TB3 is trusted only to issue and revoke certificates correctly; it does
not need to learn the contract terms. For this assignment, the evidence archive
can be on the same device, although a real system should probably back it up in
immutable storage.

## 4. Common data

The following values are defined before the main exchange:

- `sid`: a unique random 128-bit session identifier.
- `NA`, `NB`: random challenges created by Alice and Bob.
- `EA`, `EB`: ephemeral X25519 public keys.
- `CertA`, `CertB`: certificates for the Ed25519 public keys.
- `C`: the canonical contract containing both identities, its version, expiration
  date, and terms.
- `hc = SHA256(C)`: identifier of the signed content.
- `seq`: message counter that begins at zero and never repeats within the session.

Labels such as `SECS-HANDSHAKE`, `SECS-CONTRACT`, and `SECS-RECEIPT` provide
domain separation. They prevent a signature created for one purpose from being
presented as if it had another purpose.

## 5. Message flow

```mermaid
sequenceDiagram
    participant A as Alice (TB1)
    participant N as Untrusted network
    participant B as Bob (TB2)
    participant CA as CA / PKI (TB3)

    A->>CA: Validate CertB and revocation status
    B->>CA: Validate CertA and revocation status
    A->>N: M1: sid, NA, EA, CertA, SigA(handshake A)
    N->>B: M1
    B->>N: M2: sid, NA, NB, EA, EB, CertB, SigB(M1-M2 transcript)
    N->>A: M2
    Note over A,B: Both validate certificates and signatures, run X25519, and derive keys with HKDF
    A->>N: M3 AEAD: C, hc, and origin signature SA
    N->>B: M3
    Note right of B: Bob verifies AEAD, hc, identity, version, and SA
    B->>N: M4 AEAD: acceptance and signature SB over hc and SA
    N->>A: M4
    Note left of A: Alice verifies SB and creates the final package F
    A->>N: M5 AEAD: F=(C, SA, SB) and receipt RA
    N->>B: M5
    Note right of B: Bob verifies the final package and RA
    B->>N: M6 AEAD: receipt RB over the hash of F and RA
    N->>A: M6
    A->>N: M7 AEAD: COMPLETE, RA, and RB
    N->>B: M7
    Note over A,B: Only now do both mark the contract COMPLETE and archive F, RA, RB, and the certificates
```

### 5.1 Authenticated setup and session keys

Alice sends M1 containing `sid`, her challenge, her ephemeral key, and her
certificate. She signs:

```text
SigA("SECS-HANDSHAKE-A" || sid || Alice || Bob || NA || EA)
```

Bob validates the certificate, the expected identity, its validity period, and
its revocation status. He responds with M2, signing the relevant information from
both sides:

```text
SigB("SECS-HANDSHAKE-B" || sid || Alice || Bob || NA || NB || EA || EB)
```

Alice performs the same checks. Both sides calculate X25519 using their ephemeral
private key and the other party's public key. They apply HKDF and include `sid`,
both challenges, the identities, and the M1-M2 transcript hash in the derivation.
The result provides `K_A->B`, `K_B->A`, and two nonce bases. This prevents a
message from one session from working in another, and each direction has a
different key.

Each AEAD message uses a 12-byte nonce made from an eight-byte nonce base for its
direction concatenated with the 32-bit `seq` counter. The session must close
before that counter is exhausted. The associated data (AAD) contains the protocol
version, `sid`, message type, sender, receiver, and `seq`. The receiver rejects
repeated or out-of-order counters.

### 5.2 Contract signing

Alice reviews the contract and creates:

```text
SA = SigA("SECS-CONTRACT" || sid || Alice || Bob || version || hc || expiration)
```

She sends C, `hc`, SA, and the certificate chain inside encrypted M3. Bob decrypts
the message, recalculates `hc`, verifies SA, and shows the information to the
client for approval. If Bob accepts, he creates:

```text
SB = SigB("SECS-ACCEPT" || sid || Alice || Bob || version || hc || SHA256(SA))
```

M4 carries SB in encrypted form. Including the hash of SA makes it clear that Bob
accepted the exact version already signed by Alice, not another contract with the
same title.

### 5.3 Final copy and receipts

When Alice receives and validates SB, she creates the final package:

```text
F = C || metadata || SA || SB || CertA || CertB
hf = SHA256(F)
```

Alice now possesses the copy with both signatures, so she creates:

```text
RA = SigA("SECS-RECEIPT" || sid || hf || "final-received-and-verified")
```

M5 sends F and RA to Bob. After decrypting and verifying C, SA, SB, and RA, Bob
creates:

```text
RB = SigB("SECS-RECEIPT" || sid || hf || SHA256(RA)
          || "final-received-and-verified")
```

Alice verifies RB and responds with M7 containing both receipts. Both sides store
F, RA, RB, the certificate chains, and evidence that the certificates were valid
when the signing happened. The `COMPLETE` state is assigned only after both valid
receipts exist. If one party leaves earlier, the exchange remains incomplete and
the system does not claim non-repudiation of receipt for both parties.

## 6. Control Scorecard: guarantee and condition

### 6.1 Non-repudiation of origin

**Conditional guarantee:** Alice cannot reasonably deny offering the contract,
and Bob cannot reasonably deny accepting it, **provided that** their Ed25519
private keys were not compromised at signing time, the CA correctly connected
each key to its identity, verifiers use the correct canonical bytes, and the
signature algorithms remain secure.

SA is the evidence for Alice's origin, while SB is the evidence for Bob's
acceptance. The signatures include identities, version, `sid`, and the contract
hash, so they cannot be cleanly transferred to another session or document.

### 6.2 Non-repudiation of receipt

**Conditional guarantee:** each party keeps evidence that the other application
received and verified the final copy, **provided that** RA and RB are generated
only after validating F, the receipt-signing keys are not compromised, the CA is
trustworthy, and the evidence archive is not lost or modified.

RA demonstrates receipt by Alice, and RB demonstrates receipt by Bob. This
guarantee does not prove that a human read every clause; it proves receipt and
verification at the system level. It also does not apply to an exchange abandoned
before both receipts are collected.

### 6.3 Integrity

**Conditional guarantee:** any unauthorized change to the contract, signatures,
or metadata will be detected, **provided that** SHA-256 remains collision
resistant, Ed25519 remains unforgeable, private keys are protected, and both
parties calculate hashes over the same canonical serialization.

During transmission, GCM authenticates the complete message and its AAD. For
long-term evidence, SA and SB bind the contract hash, while RA and RB bind the
hash of the final package.

### 6.4 Confidentiality in transit

**Conditional guarantee:** a network observer cannot learn the contract terms,
**provided that** X25519 and AES-256-GCM remain secure, the ephemeral private keys
are not exposed, HKDF receives the correct transcript, and a nonce is never
repeated with the same key.

The certificates, challenges, and public handshake keys are not secret. The
contract and all business signatures are sent only from M3 onward, inside AEAD.
The design does not promise confidentiality if one authorized device later leaks
its decrypted copy.

## 7. How the six Part A mistakes are avoided

| Target flaw | SECS measure |
|---|---|
| Reused pad | SECS does not use an OTP or a manually built keystream. Each session derives fresh keys using X25519 and HKDF. |
| ECB leaks patterns | SECS uses AES-GCM, which does not encrypt every block as an independent deterministic mapping. |
| Reused CTR nonce | Each direction gets a different nonce base and combines it with a unique counter. Repeated and out-of-order values are rejected. |
| `hash(secret || data)` | SECS does not invent a MAC. GCM authenticates transport messages, and Ed25519 signatures authenticate evidence. HKDF is used only for key derivation. |
| Repeated RSA primes | SECS uses modern curves and generates keys with the operating-system CSPRNG. Entropy quality is still a condition that must be checked. |
| Early-exit comparison | Tags, sensitive hashes, and authentication values are compared with constant-time library functions, never byte by byte with an early return. |

## 8. Error handling and storage

- If a certificate, signature, GCM tag, counter, or hash fails, the session is
  canceled without partially processing the contract.
- A completed `sid` is never accepted again. This limits replay attacks.
- Errors sent over the network are generic. Details stay in the local log to
  avoid creating new oracles.
- Private keys are stored in encrypted form and, if possible, inside a TPM,
  Secure Enclave, or hardware token. Evidence backups do not include private keys.
- The system archives certificates and evidence of their status at signing time.
  If validity for many years is required, a trusted timestamp authority can be
  added. This introduces another trusted party, so I do not treat it as a magical
  solution.
- The software should display `hc`, or a short code derived from it, on the
  confirmation screen. This reduces the chance that the interface displays one
  document but signs different bytes.

## 9. Expected result

After a successful exchange, Alice and Bob have exactly the same F and can verify
SA, SB, RA, and RB without contacting the other party again. If the flow is
interrupted, they can prove what was actually signed, but they must not present an
incomplete session as if it had all four guarantees.
