# Token

What all [profiles](README.md) share. The structure is in [token.cddl](token.cddl), this document explains it and adds the rules that CDDL cannot express.

The profiles are full profiles for evidence (RFC 9711, 6.2).

## Definitions according to RFC 9711, section 6.3

| Section | Definition |
|---|---|
| 6.3.1 JSON or CBOR | CBOR only |
| 6.3.2 Maps and arrays | definite length only |
| 6.3.3 Strings | definite length only |
| 6.3.4 Preferred Serialization | Required. The verifier rejects other encodings, including in embedded byte strings. |
| 6.3.5 CBOR tags | **None** around the token and in the claims below, neither the CWT tag (61) nor the COSE_Sign1 tag (18). Only unknown claims may contain tags. The token always has the same transport, so the type is known. |
| 6.3.6 Protection | exactly one COSE_Sign1, no encryption |
| 6.3.7 Algorithms | exactly one per profile, no negotiation |
| 6.3.8 Detached EAT Bundles | not allowed |
| 6.3.9 Keys | `kid`, 32 bytes: COSE Key Thumbprint with SHA-256 (RFC 9679). A new key means a new `kid`. |
| 6.3.10 Endorsements | none |
| 6.3.11 Freshness | exactly one `eat_nonce` per token, created by the verifier for exactly one request |
| 6.3.12 Claims | see below. Unknown claims are accepted, but ignored and not reported as checked. |

`alg` and `kid` are both in the protected header. The unprotected header is empty.

## Claims

All are required. The profiles restrict some claims, as section 6.3.12 allows: a nonce has exactly 32 bytes (the RFC allows 8 to 64), and `oemid` only has the random form with 16 bytes. A verifier for all kinds of EAT would have to accept the other two forms of `oemid` as well (4.2.3).

| Key | Name | Content |
|---|---|---|
| 10 | eat_nonce | 32 bytes |
| 256 | ueid | `0x02` and the 6 bytes of the MAC address from the factory, permanent, see below |
| 258 | oemid | 16 bytes (oemid-random), see below |
| 262 | oemboot | `true` only with Secure Boot active, see below |
| 263 | dbgstat | 0 to 4, derived from eFuses, the weaker value if in doubt |
| 265 | eat_profile | URI of the profile |
| 268 | bootseed | 16 random bytes, created on every boot |
| 273 | measurements | app and TEE, one measured component each |
| 274 | measres | one group `esphome-tee` with `iram`, `mmu`, `tasks`, `vtables` in this order. Only es256-v2 has more. |
| -70001 | flash encryption | bool |
| -70002 | anti-rollback version | 0 to 65535, from the eFuses |
| -70003 | measurement counter | runs of the runtime checks since boot |
| -70004 | violations | map from check to the number of runs with a deviation since boot. Empty means: none. |
| -70005 | hash chain | 32 bytes |

There is no registered replacement for the claims from -70001 on. The keys are in the private use range (less than -65536).

`iat`, `nbf` and `exp` are missing on purpose: the device has no trustworthy clock, the nonce provides the freshness. A sender does not include them. The verifier rejects an `iat` that is not an integer (RFC 9711, 4.3.1).

### ueid, oemid, oemboot and bootseed

- **ueid:** RFC 9711 requires it to be permanent. The TEE reads the MAC address directly from the eFuses, as type EUI (4.2.1.1). A complete flash erase does not change it. It does create a new signing key, so the device must still be registered again. The UEID is not a secret and proves nothing on its own, only the signature does.
- **ueid at the verifier:** it accepts 7 to 33 bytes, treats them as opaque and does not look at the type byte (4.2.1.2).
- **oemid:** the default is one random ID for this project. RFC 9711 means the manufacturer of the hardware. Here it stands for whoever is responsible for the device and its firmware, not for the maker of the chip.
- **oemboot:** `true` means that the software was authorized by the manufacturer named in `oemid`. Whoever enables Secure Boot with their own key takes this role and should set their own `oem_id`.
- **bootseed:** without it, the verifier cannot tell a restart from a reset counter. The TEE creates it at boot, before the app runs. The random numbers are still weak at that point, but the value only has to be different on every boot. It is public, and no secret may depend on it (4.2.13). If it repeats, the verifier compares with the counter from before the restart: with the same or a lower one it does not trust the device, with a higher one it does not notice the restart.

### measurements

Each entry is `[295, bstr]` with a measured component (RFC 10013). 295 is the CoAP content format `application/measured-component+cbor`. The first entry is the app, the second the TEE.

| Key | Name | Content |
|---|---|---|
| 1 | id | only the name, `app` or `tee`. No version, because the TEE does not measure it. |
| 2 | digested-measurement | `[1, hash]`, 1 is SHA-256 |
| 3 | authorities | **not used** |
| 4 | flags | **not used** |
| 5 | raw-measurement | **not used** |

The verifier rejects a measurement with other fields. Measured components fit better than CoSWID (RFC 9393), which describes files.

The hash is SHA-256 over the whole image from the first byte up to and including the appended hash. Signature block and appended TEE image are not included. Because the appended hash is hashed as well, the measured value differs from it and cannot simply be copied.

### measres

| Value | Meaning here |
|---|---|
| 1 success | check ran and matches the expected state |
| 2 fail | check ran and deviates |
| 3 not-run | check is built in but did not run |
| 4 absent | check is not built into this firmware |

### Hash chain

```
chain_0 = 32 zero bytes
chain_n = SHA-256(chain_(n-1) || n || results)
```

- `n` is the measurement counter as 4 bytes big endian, the first run has `n = 1`.
- `results` are 4 bytes with the measres values in the order iram, mmu, tasks, vtables.
- Every request triggers one run, plus the random runs of the timer.

The verifier recomputes the chain from the last known state. If the device reports no violations, every intermediate step must have had the current result. Otherwise the chain does not match.

## Rules for the sender

- Map keys sorted according to RFC 8949, section 4.2.1. The verifier does not require this, but it makes the test vectors comparable byte by byte.
- ECDSA signatures with randomness. The test vectors use deterministic ECDSA (RFC 6979) so that they are reproducible.

## Rules for the verifier

Order of the checks: encoding, key, algorithm, signature, profile, claims, nonce, policy.

- Algorithm and profile are stored with the registered key. The `alg` header must match them, it determines nothing.
- A token only uses up its nonce after a valid signature.
