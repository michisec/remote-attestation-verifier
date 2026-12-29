"""Simulated device: creates the same tokens that the TEE creates later.

As a program: registers with the verifier and runs through challenge and verify once.
    ATT_ADMIN_TOKEN=... python tests/attsim.py http://localhost:8080
"""

from dataclasses import dataclass, field
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

URI = "https://github.com/michisec/remote-attestation-verifier/eat-profile/"
CHECKS = ("iram", "mmu", "tasks", "vtables")
SUCCESS, FAIL, NOT_RUN, ABSENT = 1, 2, 3, 4


def encode(obj) -> bytes:
    return cbor2.dumps(obj, canonical=True)


class ES256:
    alg, uri = -7, URI + "es256-v1"

    def __init__(self, private=None):
        self.private = private or ec.generate_private_key(ec.SECP256R1())

    def cose_key(self):
        n = self.private.public_key().public_numbers()
        return {1: 2, -1: 1, -2: n.x.to_bytes(32), -3: n.y.to_bytes(32)}

    def sign(self, data: bytes) -> bytes:
        # Deterministic so that test vectors are reproducible. The TEE signs with randomness.
        der = self.private.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32) + s.to_bytes(32)


class PS256:
    alg, uri = -37, URI + "ps256-v1"

    def __init__(self, private=None):
        self.private = private or rsa.generate_private_key(65537, 3072)

    def cose_key(self):
        n = self.private.public_key().public_numbers()
        return {1: 3, -1: n.n.to_bytes((n.n.bit_length() + 7) // 8), -2: n.e.to_bytes((n.e.bit_length() + 7) // 8)}

    def sign(self, data: bytes) -> bytes:
        return self.private.sign(data, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())


def kid(signer) -> bytes:
    """COSE Key Thumbprint with SHA-256 (RFC 9679)."""
    return hashlib.sha256(encode(signer.cose_key())).digest()


def component(name: str, digest: bytes) -> bytes:
    """Measured component (RFC 10013)."""
    return encode({1: [name], 2: [1, digest]})


def sign1(signer, payload: bytes, protected: dict | None = None) -> bytes:
    header = encode({1: signer.alg, 4: kid(signer)} if protected is None else protected)
    signature = signer.sign(encode(["Signature1", header, b"", payload]))
    return encode([header, {}, payload, signature])


@dataclass
class SimDevice:
    device_id: str = "sim-device"
    signer: ES256 | PS256 = field(default_factory=ES256)
    ueid: bytes = field(default_factory=lambda: b"\x01" + os.urandom(32))
    oemid: bytes = field(default_factory=lambda: os.urandom(16))
    app_hash: bytes = field(default_factory=lambda: os.urandom(32))
    tee_hash: bytes = field(default_factory=lambda: os.urandom(32))
    secure_boot: bool = True
    debug_status: int = 4
    flash_encryption: bool = True
    secure_version: int = 0
    results: dict = field(default_factory=lambda: dict.fromkeys(CHECKS, SUCCESS))

    def __post_init__(self):
        self.reboot()

    def reboot(self):
        self.bootseed = os.urandom(16)
        self.counter = 0
        self.chain = bytes(32)
        self.violations = {}

    def measure(self):
        """One run of the runtime checks, as triggered by a request or the timer."""
        self.counter += 1
        for name, result in self.results.items():
            if result == FAIL:
                self.violations[name] = self.violations.get(name, 0) + 1
        record = self.counter.to_bytes(4) + bytes(self.results[n] for n in CHECKS)
        self.chain = hashlib.sha256(self.chain + record).digest()

    def claims(self, nonce: bytes) -> dict:
        return {
            10: nonce,
            256: self.ueid,
            258: self.oemid,
            262: self.secure_boot,
            263: self.debug_status,
            265: self.signer.uri,
            268: self.bootseed,
            273: [
                [295, component("app", self.app_hash)],
                [295, component("tee", self.tee_hash)],
            ],
            274: [["esphome-tee", [[n, self.results[n]] for n in CHECKS]]],
            -70001: self.flash_encryption,
            -70002: self.secure_version,
            -70003: self.counter,
            -70004: dict(self.violations),
            -70005: self.chain,
        }

    def attest(self, nonce: bytes, change: dict | None = None) -> bytes:
        """Token as from the TEE. `change` overrides claims, None removes one."""
        self.measure()
        claims = self.claims(nonce) | (change or {})
        return sign1(self.signer, encode({k: v for k, v in claims.items() if v is not None}))

    def registration(self) -> dict:
        pem = self.signer.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "device_id": self.device_id,
            "ueid": self.ueid.hex(),
            "oemid": self.oemid.hex(),
            "public_key": pem.decode(),
            "profile": self.signer.uri,
            "secure_boot": self.secure_boot,
        }

    def reference(self) -> dict:
        return {
            "device_id": self.device_id,
            "app_hash": self.app_hash.hex(),
            "tee_hash": self.tee_hash.hex(),
            "version": "sim",
            "required_checks": [n for n, r in self.results.items() if r != ABSENT],
            "interval_max": 120,
            "key_storage": "release",
        }


def post(url: str, path: str, body: dict, admin: str | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if admin:
        headers["Authorization"] = f"Bearer {admin}"
    request = urllib.request.Request(url.rstrip("/") + path, json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def main() -> int:
    if len(sys.argv) != 2 or not os.environ.get("ATT_ADMIN_TOKEN"):
        print(__doc__, file=sys.stderr)
        return 2
    url, admin, device = sys.argv[1], os.environ["ATT_ADMIN_TOKEN"], SimDevice()
    for path, body in (
        ("/devices", device.registration() | {"replace": True}),
        ("/reference-values", device.reference() | {"replace": True}),
    ):
        status, answer = post(url, path, body, admin)
        if status != 201:
            print(answer, file=sys.stderr)
            return 1
    _, challenge = post(url, "/challenge", {"device_id": device.device_id})
    token = device.attest(bytes.fromhex(challenge["nonce"]))
    _, result = post(url, "/verify", {"device_id": device.device_id, "token": base64.b64encode(token).decode()})
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("result") == "trusted" else 1


if __name__ == "__main__":
    sys.exit(main())
