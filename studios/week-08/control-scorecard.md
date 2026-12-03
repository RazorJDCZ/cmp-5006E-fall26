# Week 8 Control Scorecard — Trust the Artifact

| Attack | Trusted name | Substituted artifact | Pin that fixes it | Guarantee (axis 2) |
|---|---|---|---|---|
| Dependency confusion | The package name `acme-auth` | The attacker's public package version `9.9.9` | Lockfile with the exact source and SHA-256 hash | Only the vetted internal artifact is accepted, provided the lockfile and internal registry are controlled and protected. |
| Transitive backdoor | A dependency assumed to be safe | Compromised `xz-utils` code pulled through another dependency | Complete SBOM, provenance checks, and pinned dependency versions and hashes | Every included dependency can be identified and checked against advisories, provided the SBOM is complete and generated from the real build. |
| JWT `alg=none` | The token's `alg` header | An unsigned token that claims the `admin` role | Server-side `HS256` algorithm pinning and signature verification | Only a token with a valid HS256 signature is accepted, provided the signing key remains secret and the verifier always enforces the pinned algorithm. |

## Where we may have been unfair, and what we did not test

The examples use small fixed datasets and one attack per control. We did not test
real registries, signed package provenance, a large dependency graph, key
rotation, replay protection, token expiration, or other JWT algorithms. The
tests prove the intended behavior for this studio, not complete supply-chain or
authentication security.
