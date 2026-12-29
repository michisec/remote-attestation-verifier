"""Conformance: CDDL, independent COSE libraries and encoding."""

import json

import cbor2
import cwt
from cwt import COSE, COSEKey
from pycose.keys import EC2Key, RSAKey
from pycose.messages import Sign1Message
import pytest

import attsim as sim
import make_vectors
from paths import ROOT

VECTORS = json.loads((ROOT / "testdata" / "token-vectors.json").read_text())
NONCE = bytes(32)

# These errors are not in the structure but in the encoding or signature.
NOT_VISIBLE_IN_CDDL = {
    "indefinite-map", "non-preferred-int", "duplicate-claim", "trailing-data", "other-key", "changed-token",
    "wrong-profile", "alg-ps256-for-es256-key",
}  # fmt: skip


@pytest.fixture(params=[sim.ES256, sim.PS256], ids=["es256", "ps256"], scope="module")
def device(request):
    return sim.SimDevice(signer=request.param())


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vectors_against_cddl(cddl, v):
    if v["name"] in NOT_VISIBLE_IN_CDDL:
        pytest.skip("CDDL only describes the structure")
    assert cddl(bytes.fromhex(v["token"])) == v["valid"]


def test_generated_tokens_match_cddl(cddl, device):
    assert cddl(device.attest(NONCE))
    device.results["mmu"] = sim.FAIL
    device.measure()
    assert cddl(device.attest(NONCE))
    device.results["mmu"] = sim.SUCCESS


@pytest.mark.parametrize("iat, valid", [(1_700_000_000, True), (-1, True), (1.5, False), ("1", False), (None, True)])
def test_iat_must_be_an_integer(cddl, device, iat, valid):
    """The verifier checks the same, see TestIssuedAt. None means: without iat."""
    assert cddl(device.attest(NONCE, {6: iat})) == valid


def test_signature_with_pycose(device):
    k = device.signer.cose_key()
    key = EC2Key("P_256", k[-2], k[-3]) if isinstance(device.signer, sim.ES256) else RSAKey(k[-1], k[-2])
    message = Sign1Message.from_cose_obj(cbor2.loads(device.attest(NONCE)), allow_unknown_attributes=False)
    message.key = key
    assert message.verify_signature()
    message.payload = message.payload[:-1] + bytes([message.payload[-1] ^ 1])
    assert not message.verify_signature()


def test_signature_with_python_cwt(device):
    key = COSEKey.from_pem(device.registration()["public_key"], alg=type(device.signer).__name__, kid=sim.kid(device.signer))
    token = cbor2.dumps(cbor2.CBORTag(18, cbor2.loads(device.attest(NONCE))))
    payload = COSE.new().decode(token, key)
    assert cbor2.loads(payload)[10] == NONCE
    broken = token[:-1] + bytes([token[-1] ^ 1])
    with pytest.raises(cwt.VerifyError):
        COSE.new().decode(broken, key)


def test_kid_is_rfc9679_thumbprint():
    # example from RFC 9679, section 6
    x = bytes.fromhex("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d")
    y = bytes.fromhex("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")

    class Key:
        def cose_key(self):
            return {1: 2, -1: 1, -2: x, -3: y}

    assert sim.kid(Key()).hex() == "496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec"


def test_vectors_are_up_to_date():
    for old, new in zip(VECTORS, make_vectors.vectors(), strict=True):
        for field in ("name", "description", "valid", "error", "profile", "public_key", "payload", "to_be_signed"):
            assert old[field] == new[field], old["name"]
        if old["profile"] == sim.ES256.uri:
            assert old["token"] == new["token"]
