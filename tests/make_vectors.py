"""Creates testdata/token-vectors.json. Only run again when the token format changes.

Go tests check the vectors, and the TEE encoder must produce the same payloads.
"""

import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import attsim as sim

DATA = Path(__file__).resolve().parent.parent / "testdata"
NONCE = bytes(range(32))


def rsa_test_key():
    path = DATA / "TEST-ONLY-rsa.pem"
    if not path.exists():
        path.write_bytes(
            rsa.generate_private_key(65537, 3072).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    return serialization.load_pem_private_key(path.read_bytes(), None)


def device(signer) -> sim.SimDevice:
    d = sim.SimDevice(
        signer=signer, ueid=b"\x02" + b"\x11" * 6, oemid=b"\x22" * 16, app_hash=b"\x33" * 32, tee_hash=b"\x44" * 32
    )
    d.bootseed = b"\x55" * 16
    return d


def indefinite_map(claims: dict) -> bytes:
    return b"\xbf" + sim.encode(claims)[1:] + b"\xff"


CLAIM_NAMES = {
    10: "eat_nonce", 256: "ueid", 258: "oemid", 262: "oemboot", 263: "dbgstat", 265: "eat_profile", 268: "bootseed",
    273: "measurements", 274: "measres", -70001: "flash-encryption", -70002: "secure-version",
    -70003: "measurement-counter", -70004: "violations", -70005: "measurement-log",
}  # fmt: skip


def vectors() -> list[dict]:
    es = sim.ES256(ec.derive_private_key(0x1234567890ABCDEF, ec.SECP256R1()))
    ps = sim.PS256(rsa_test_key())
    out = []

    # error is part of the message with which the verifier must reject the token, None means that it is valid.
    def add(name, description, signer, payload, error, protected=None, wrap=lambda t: t, key=None):
        header = {1: signer.alg, 4: sim.kid(signer)} if protected is None else protected
        registered = key or signer
        out.append({
            "name": name,
            "description": description,
            "valid": error is None,
            "error": error,
            "profile": registered.uri,
            "public_key": sim.SimDevice(signer=registered).registration()["public_key"],
            "payload": payload.hex(),
            "to_be_signed": sim.encode(["Signature1", sim.encode(header), b"", payload]).hex(),
            "token": wrap(sim.sign1(signer, payload, header)).hex(),
        })  # fmt: skip

    def claims(signer, **change):
        d = device(signer)
        d.measure()
        c = d.claims(NONCE) | {int(k[1:].replace("m", "-")): v for k, v in change.items()}
        return {k: v for k, v in c.items() if v is not None}

    enc = sim.encode
    good = enc(claims(es))

    # Valid tokens
    add("es256", "Healthy device, profile es256-v1", es, good, None)
    add("ps256", "Healthy device, profile ps256-v1", ps, enc(claims(ps)), None)
    bad = device(es)
    bad.results = {"iram": sim.SUCCESS, "mmu": sim.FAIL, "tasks": sim.NOT_RUN, "vtables": sim.ABSENT}
    bad.secure_boot, bad.debug_status, bad.flash_encryption = False, 0, False
    for _ in range(300):
        bad.measure()
    add("es256-violations", "Failed checks and no hardening. The token itself is valid, rating it is up to the policy",
        es, enc(bad.claims(NONCE)), None)  # fmt: skip
    extra = enc(claims(es, c999=1.5, cm99999=[1, {"a": None}, cbor2.CBORTag(1, 5)]) | {"text": b"x"})
    add("unknown-claims", "Three claims that the profile does not define. They are ignored", es, extra, None)

    add("ueid-33-bytes", "UEID of type RAND with 33 bytes. The devices do not send it, but a verifier must accept it", es,
        enc(claims(es, c256=b"\x01" + b"\x11" * 32)), None)  # fmt: skip

    # Claims that are missing or have the wrong content
    for claim, name in CLAIM_NAMES.items():
        payload = enc(claims(es, **{"c" + str(claim).replace("-", "m"): None}))
        add(f"missing-{claim}", f"Without claim {claim} ({name})", es, payload, f"required claim {name} is missing")
    add("two-nonces", "Array with two nonces instead of one nonce", es, enc(claims(es, c10=[NONCE, NONCE])),
        "claim eat_nonce is invalid")  # fmt: skip
    add("short-nonce", "Nonce with 31 instead of 32 bytes", es, enc(claims(es, c10=NONCE[:31])),
        "claim eat_nonce does not have 32 bytes")  # fmt: skip
    add("nonce-as-int-array", "Nonce as an array of 32 numbers instead of a byte string", es,
        enc(claims(es, c10=list(NONCE))), "claim eat_nonce is invalid")  # fmt: skip
    for size in (6, 34):
        add(f"ueid-{size}-bytes", f"UEID with {size} bytes, 7 to 33 are allowed", es,
            enc(claims(es, c256=b"\x02" * size)), "claim ueid does not have 7 to 33 bytes")  # fmt: skip
    add("null-oemboot", "Secure Boot status is null", es, enc(claims(es) | {262: None}), "claim oemboot is empty")
    add("dbgstat-5", "Debug status 5, only 0 to 4 exist", es, enc(claims(es, c263=5)), "claim dbgstat is invalid")
    add("measres-9", "Runtime checks with result 9, only 1 to 4 exist", es,
        enc(claims(es, c274=[["esphome-tee", [[n, 9] for n in sim.CHECKS]]])),
        "claim measres does not match the profile")  # fmt: skip
    app, tee = claims(es)[273]
    add("only-app-measured", "Measurement of the TEE is missing", es, enc(claims(es, c273=[app])),
        "claim measurements must contain exactly app and TEE")  # fmt: skip
    add("app-measured-twice", "Measurement of the app in place of the TEE", es, enc(claims(es, c273=[app, app])),
        "measurement tee is invalid: content does not match the profile")  # fmt: skip

    # Measurements in another form. RFC 10013 allows most of them, but not this profile
    def measured(name, description, error, content_format=295, **change):
        c = cbor2.loads(app[1]) | {int(k[1:]): v for k, v in change.items()}
        changed = [content_format, enc({k: v for k, v in c.items() if v is not None})]
        add(name, description, es, enc(claims(es, c273=[changed, tee])), f"measurement app is invalid: {error}")

    digest = b"\x33" * 32
    no_match = "content does not match the profile"
    measured("component-as-coswid", "Content format 258 (CoSWID) instead of 295", "not a measured component", 258)
    measured("component-other-name", "Component has an unknown name", no_match, c1=["bootloader"])
    measured("component-version", "Component with a version, which nobody has measured", "cbor", c1=["app", ["1.0"]])
    measured("component-authorities", "Component names who signed it", "cbor: found unknown field", c3=[b"x"])
    measured("component-flags", "Component with flags", "cbor: found unknown field", c4=bytes(8))
    measured("component-raw", "Raw value instead of a hash", "cbor: found unknown field", c2=None, c5=digest)
    measured("component-sha-384", "Hash algorithm 7 (SHA-384)", no_match, c2=[7, bytes(48)])
    measured("component-text-algorithm", "Hash algorithm as text instead of a number", "cbor", c2=["sha-256", digest])
    tagged = [295, enc(cbor2.CBORTag(55799, cbor2.loads(app[1])))]
    add("component-tagged", "Component with a CBOR tag, the profile forbids tags", es,
        enc(claims(es, c273=[tagged, tee])), "measurement app is invalid: cbor: CBOR tag isn't allowed")  # fmt: skip

    add("tagged-oemboot", "Secure Boot status with a CBOR tag, the profile forbids tags", es,
        enc(claims(es, c262=cbor2.CBORTag(1000, True))),
        "claim oemboot is invalid: cbor: CBOR tag isn't allowed")  # fmt: skip
    add("wrong-profile", "Names ps256-v1, but the key is registered for es256-v1", es, enc(claims(es, c265=ps.uri)),
        "eat_profile does not match the registered key")  # fmt: skip
    add("generic-profile", "Names the general EAT profile of RFC 9711", es,
        enc(claims(es, c265="urn:ietf:rfc:rfc9711")), "eat_profile does not match the registered key")  # fmt: skip

    # Right content in a forbidden encoding
    add("indefinite-map", "Claims as a map of indefinite length", es, indefinite_map(claims(es)),
        "indefinite length is not allowed")  # fmt: skip
    add("non-preferred-int", "Key 262 in 5 instead of 3 bytes", es,
        good.replace(b"\x19\x01\x06\xf5", b"\x1a\x00\x00\x01\x06\xf5", 1), "not Preferred Serialization")  # fmt: skip
    add("duplicate-claim", "Claim 262 (oemboot) twice", es, b"\xaf" + good[1:] + b"\x19\x01\x06\xf5",
        "found duplicate map key 262")  # fmt: skip
    add("trailing-data", "One more byte after the token", es, good, "data after the CBOR item",
        wrap=lambda t: t + b"\x00")  # fmt: skip
    add("cose-tag", "Token with the COSE_Sign1 tag 18", es, good, "not a COSE_Sign1 without tag",
        wrap=lambda t: b"\xd2" + t)  # fmt: skip
    add("cwt-tag", "Token with the CWT tag 61 and the COSE_Sign1 tag 18", es, good, "not a COSE_Sign1 without tag",
        wrap=lambda t: b"\xd8\x3d\xd2" + t)  # fmt: skip

    # Header and signature
    add("alg-ps256-for-es256-key", "Header names PS256, but the key is registered for ES256", es, good,
        "algorithm does not match the registered key", {1: -37, 4: sim.kid(es)})  # fmt: skip
    add("alg-esp256", "Header names ESP256 (-9), the newer name for ES256 with P-256", es, good,
        "algorithm does not match the registered key", {1: -9, 4: sim.kid(es)})  # fmt: skip
    add("no-kid", "Header without the fingerprint of the key", es, good,
        "header must contain exactly alg and kid", {1: -7})  # fmt: skip
    add("extra-header", "Header with a content type in addition", es, good,
        "header must contain exactly alg and kid", {1: -7, 3: 263, 4: sim.kid(es)})  # fmt: skip
    other = sim.ES256(ec.derive_private_key(0x42, ec.SECP256R1()))
    add("other-key", "Signed with a foreign key, but names the registered one", other, good, "invalid signature",
        {1: -7, 4: sim.kid(es)}, key=es)  # fmt: skip
    add("changed-token", "App hash changed after signing", es, good, "invalid signature",
        wrap=lambda t: t.replace(b"\x33" * 32, b"\x34" * 32))  # fmt: skip
    return out


if __name__ == "__main__":
    DATA.mkdir(exist_ok=True)
    data = vectors()
    (DATA / "token-vectors.json").write_text(json.dumps(data, indent=1) + "\n", newline="\n")
    print(len(data), "vectors")
