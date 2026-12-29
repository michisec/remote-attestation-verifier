# EAT profiles

A profile is the set of rules for a token: which signature, which encoding, which claims. An EAT leaves many of these open, so sender and verifier must agree on them (RFC 9711, section 6). The token names its profile with a URI in the claim `eat_profile`. The URI is only a name, there is no page behind it.

The profiles here are for evidence from ESPHome devices on the ESP32-C5, ESP32-C6 and ESP32-H2.

## Overview

| | [es256-v1](es256-v1.md) | [ps256-v1](ps256-v1.md) | [es256-v2](es256-v2.md) |
|---|---|---|---|
| Purpose | the profile of all devices so far | for a signer with RSA | more runtime checks than the four of v1 |
| Signature | ES256 (-7) with P-256 | PS256 (-37), salt 32 bytes, RSA 2,048 to 4,096 bits | like es256-v1 |
| Runtime checks | `iram`, `mmu`, `tasks`, `vtables` | like es256-v1 | these four, then at least one more |
| Everything else | [token.md](token.md) | [token.md](token.md) | [token.md](token.md) |
| Basis | derived from the Constrained Device Standard Profile (RFC 9711, 6.4) | independent, because the constrained profile requires ES256, ES384 or ES512 | like es256-v1 |
| Status | verifier, simulator and device done | verifier and simulator done, device side only after approval | **in development**, this version of the verifier rejects it |

The full URI is `https://github.com/michisec/remote-attestation-verifier/eat-profile/` and the name, for example `https://github.com/michisec/remote-attestation-verifier/eat-profile/es256-v1`.

| File | Content |
|---|---|
| [es256-v1.md](es256-v1.md), [ps256-v1.md](ps256-v1.md), [es256-v2.md](es256-v2.md) | what is special about each profile |
| [token.md](token.md) | what all profiles share: encoding, claims, hash chain, rules for sender and verifier |
| [token.cddl](token.cddl) | the exact structure, readable by machines. The tests check tokens against it. |

What a token contains, in short:

| Question | Claims |
|---|---|
| Is the answer fresh? | `eat_nonce` |
| Which device is it? | `ueid`, `oemid`, and `kid` in the header |
| Which firmware is running? | `measurements`: hash of app and TEE |
| Was it changed while running? | `measres`, violations, measurement counter, hash chain, `bootseed` |
| How well is the device protected? | `oemboot`, `dbgstat`, flash encryption, anti-rollback version |
| Which rules apply to the token? | `eat_profile` |

## Where the profiles are implemented

This folder is the definition. The other places follow it:

| Place | Content |
|---|---|
| [testdata/token-vectors.json](../../testdata/token-vectors.json) | valid and invalid examples, each with a description and the reason for the rejection |
| [internal/eat/profile.go](../../internal/eat/profile.go) | verifier: URI, algorithm and key type of each profile |
| [internal/eat/claims.go](../../internal/eat/claims.go) | verifier: checks the claims |
| [tests/attsim.py](../../tests/attsim.py) | simulated device |
| [signer_tee_ecdsa.c](https://github.com/michisec/remote-attestation-for-esphome/blob/main/components/attestation/tee/att_service/signer_tee_ecdsa.c) | device: URI and algorithm |
| [att_token.c](https://github.com/michisec/remote-attestation-for-esphome/blob/main/components/attestation/tee/att_service/att_token.c) | device: builds the token |

## Changing a profile

**Until the first stable release, a profile can still change under the same name.** Devices then need new firmware that fits the new verifier, and may have to be registered again.

**From the first stable release on, a profile does not change anymore.** Another algorithm, another required claim or another content of a claim then needs a new profile with a new URI. Otherwise verifier and device could understand the same name differently.
