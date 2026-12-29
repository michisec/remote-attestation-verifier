"""End to end: simulated device (Python) against the real verifier (Go)."""

import base64
from concurrent.futures import ThreadPoolExecutor
import os
import re
import subprocess
import sys
import time

import pytest

import attsim as sim
from goverifier import ADMIN, Verifier
from paths import ROOT

@pytest.fixture
def device(verifier, request):
    return verifier.enroll(sim.SimDevice(device_id=f"dev-{os.urandom(4).hex()}"))


def test_valid_token(verifier, device):
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())


def test_valid_ps256_token(verifier):
    device = verifier.enroll(sim.SimDevice(device_id="rsa", signer=sim.PS256()))
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())


def test_replay(verifier, device):
    token = device.attest(verifier.nonce(device))
    assert verifier.verify(device, token)[0] == "trusted"
    assert verifier.verify(device, token) == ("untrusted", {"nonce_used"})


def test_parallel_replay_succeeds_once(verifier, device):
    token = device.attest(verifier.nonce(device))
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: verifier.verify(device, token)[0], range(16)))
    assert results.count("trusted") == 1


def test_unknown_nonce(verifier, device):
    assert verifier.verify(device, device.attest(os.urandom(32))) == ("untrusted", {"nonce_unknown"})


def test_expired_nonce(binary, tmp_path):
    v = Verifier(binary, tmp_path / "v.db", ATT_NONCE_TTL="1s")
    try:
        device = v.enroll(sim.SimDevice())
        token = device.attest(v.nonce(device))
        time.sleep(1.1)
        assert v.verify(device, token) == ("untrusted", {"nonce_expired"})
    finally:
        v.stop()


def test_wrong_device(verifier, device):
    other = verifier.enroll(sim.SimDevice(device_id=f"dev-{os.urandom(4).hex()}"))
    # token of another registered device
    assert verifier.verify(device, other.attest(verifier.nonce(device))) == ("untrusted", {"unknown_key"})
    # nonce that was issued for another device
    assert verifier.verify(device, device.attest(verifier.nonce(other))) == ("untrusted", {"nonce_wrong_device"})
    # right key, foreign UEID
    result, codes = verifier.verify(device, device.attest(verifier.nonce(device), {256: other.ueid}))
    assert (result, "wrong_device" in codes) == ("untrusted", True)


def test_wrong_signature(verifier, device):
    nonce = verifier.nonce(device)
    token = device.attest(nonce)
    broken = token[:-1] + bytes([token[-1] ^ 1])
    assert verifier.verify(device, broken) == ("untrusted", {"invalid_signature"})
    # An invalid token must not use up the nonce.
    assert verifier.verify(device, token)[0] == "trusted"


def test_changed_token(verifier, device):
    token = device.attest(verifier.nonce(device))
    changed = token.replace(device.app_hash, bytes(32))
    assert changed != token
    assert verifier.verify(device, changed) == ("untrusted", {"invalid_signature"})


def test_unknown_hash(verifier, device):
    device.app_hash = os.urandom(32)
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_app"})


@pytest.mark.parametrize("claim", [10, 256, 258, 262, 263, 265, 268, 273, 274, -70001, -70002, -70003, -70004, -70005])
def test_missing_claim(verifier, device, claim):
    token = device.attest(verifier.nonce(device), {claim: None})
    assert verifier.verify(device, token) == ("untrusted", {"invalid_claims"})


def test_wrong_algorithm_for_known_key(verifier, device):
    payload = sim.encode(device.claims(verifier.nonce(device)))
    token = sim.sign1(device.signer, payload, {1: -37, 4: sim.kid(device.signer)})
    assert verifier.verify(device, token) == ("untrusted", {"wrong_algorithm"})


@pytest.mark.parametrize("uri", [sim.PS256.uri, "urn:ietf:rfc:rfc9711", ""])
def test_wrong_profile(verifier, device, uri):
    token = device.attest(verifier.nonce(device), {265: uri})
    assert verifier.verify(device, token) == ("untrusted", {"wrong_profile"})


def test_unknown_claim_is_ignored(verifier, device):
    token = device.attest(verifier.nonce(device), {4711: "new", -99999: [1, 2]})
    assert verifier.verify(device, token) == ("trusted", set())


def test_unhardened_device_is_warning(verifier):
    device = sim.SimDevice(device_id="devkit", secure_boot=False, debug_status=0, flash_encryption=False)
    verifier.enroll(device, key_storage="development")
    result, codes = verifier.verify(device, device.attest(verifier.nonce(device)))
    assert result == "warning"
    assert codes == {"secure_boot_off", "debug_enabled", "key_storage", "flash_encryption_off"}


def test_forged_oemboot_is_not_trusted(verifier):
    device = sim.SimDevice(device_id="forged")
    status, _ = verifier.post("/devices", device.registration() | {"secure_boot": False}, ADMIN)
    assert status == 201
    assert verifier.post("/reference-values", device.reference(), ADMIN)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("warning", {"secure_boot_unconfirmed"})


def test_violation_stays_visible_until_reboot(verifier, device):
    device.results["vtables"] = sim.FAIL
    device.measure()
    device.results["vtables"] = sim.SUCCESS
    for _ in range(2):
        assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"violation"})
    device.reboot()
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "trusted"


def test_hidden_violation_breaks_the_chain(verifier, device):
    device.results["iram"] = sim.FAIL
    device.measure()
    device.results["iram"] = sim.SUCCESS
    token = device.attest(verifier.nonce(device), {-70004: {}})
    assert verifier.verify(device, token) == ("untrusted", {"chain"})


@pytest.mark.parametrize("result", [sim.NOT_RUN, sim.ABSENT])
def test_check_that_did_not_run(verifier, device, result):
    device.results["mmu"] = result
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"check_missing"})


@pytest.mark.parametrize("token", ["", "not base64!", base64.b64encode(bytes(9000)).decode()])
def test_garbage(verifier, device, token):
    status, answer = verifier.post("/verify", {"device_id": device.device_id, "token": token})
    assert (status, answer["result"]) == (200, "untrusted")


def from_device(verifier, device, interval=120, token=None, admin=ADMIN):
    token = token or device.attest(verifier.nonce(device))
    body = {"device_id": device.device_id, "token": base64.b64encode(token).decode(), "version": "2026.12.2",
            "interval_max": interval}  # fmt: skip
    return verifier.post("/reference-values/from-device", body, admin)


def enrolled(verifier):
    device = sim.SimDevice(device_id=f"learn-{os.urandom(4).hex()}")
    assert verifier.post("/devices", device.registration(), ADMIN)[0] == 201
    return device


def test_reference_from_device(verifier):
    device = enrolled(verifier)
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_firmware"})
    assert from_device(verifier, device)[0] == 201
    # never more than a warning: the signing key counts as a development key
    expected = ("warning", {"key_storage", "reference_from_device"})
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == expected
    # the firmware file replaces what was taken from the device
    assert verifier.post("/reference-values", device.reference(), ADMIN)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())
    # a later change is noticed
    device.app_hash = os.urandom(32)
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_app"})


def test_reference_from_device_keeps_the_one_from_a_file(verifier, device):
    assert from_device(verifier, device)[0] == 200
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())


def test_reference_from_device_is_refused(verifier):
    device = enrolled(verifier)
    assert from_device(verifier, device, admin=None)[0] == 401
    assert from_device(verifier, device, interval=0)[0] == 422  # runtime checks without interval
    token = device.attest(verifier.nonce(device))
    assert from_device(verifier, device, token=token)[0] == 201
    assert from_device(verifier, device, token=token)[0] == 422  # replay
    failing = enrolled(verifier)
    failing.results["tasks"] = sim.FAIL
    status, answer = from_device(verifier, failing)
    assert status == 422 and "tasks" in answer["error"], answer
    assert verifier.verify(failing, failing.attest(verifier.nonce(failing)))[0] == "untrusted"


def test_reference_from_device_without_runtime_checks(verifier):
    device = enrolled(verifier)
    device.results = dict.fromkeys(device.results, sim.ABSENT)
    assert from_device(verifier, device, interval=0)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"


def test_admin_token_is_required(verifier):
    device = sim.SimDevice(device_id="noadmin")
    for path, body in (("/devices", device.registration()), ("/reference-values", device.reference())):
        for admin in (None, "wrong", ADMIN + "x"):
            assert verifier.post(path, body, admin)[0] == 401
    assert verifier.post("/challenge", {"device_id": "noadmin"})[0] == 404


def test_device_is_not_overwritten_by_accident(verifier, device):
    new = sim.SimDevice(device_id=device.device_id)
    assert verifier.post("/devices", new.registration(), ADMIN)[0] == 409
    assert verifier.post("/devices", new.registration() | {"replace": True}, ADMIN)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_key"})


def test_bad_registrations(verifier):
    good = sim.SimDevice(device_id="bad").registration()
    weak = sim.PS256(sim.rsa.generate_private_key(65537, 1024))
    for change in (
        {"profile": "urn:ietf:rfc:rfc9711"},
        {"profile": sim.PS256.uri},  # profile does not match the key type
        {"ueid": "00"},
        {"device_id": "../x"},
        {"secure_boot": None},
        {"extra": 1},
        {"profile": sim.PS256.uri, "public_key": sim.SimDevice(signer=weak).registration()["public_key"]},
    ):
        assert verifier.post("/devices", good | change, ADMIN)[0] == 400, change


def identity(device, **change):
    """What the device answers to attestation_identity."""
    parts = {"profile": device.signer.uri, "key": device.signer.cose_key(), "ueid": device.ueid, "oemid": device.oemid}
    return base64.b64encode(sim.encode(list((parts | change).values()))).decode()


def enroll(verifier, device, admin=ADMIN, **change):
    body = {"device_id": device.device_id, "identity": identity(device)} | change
    return verifier.post("/devices/from-identity", body, admin)


@pytest.mark.parametrize("signer", [sim.ES256, sim.PS256])
def test_enroll_with_identity(verifier, signer):
    device = sim.SimDevice(device_id=f"identity-{os.urandom(4).hex()}", signer=signer())
    status, answer = enroll(verifier, device)
    assert (status, answer) == (201, {"device_id": device.device_id, "kid": sim.kid(device.signer).hex()})
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "untrusted"  # no firmware yet
    assert from_device(verifier, device)[0] == 201
    # the device claims Secure Boot, but only attctl can confirm it
    result, codes = verifier.verify(device, device.attest(verifier.nonce(device)))
    assert (result, "secure_boot_unconfirmed" in codes) == ("warning", True)


def test_enroll_with_identity_again_changes_nothing(verifier, device):
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())
    for replace in (False, True):
        assert enroll(verifier, device, replace=replace)[0] == 200
    # the confirmed Secure Boot and the firmware from the file are still there
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("trusted", set())


def test_enroll_with_identity_replaces_only_on_request(verifier, device):
    new = sim.SimDevice(device_id=device.device_id)
    assert enroll(verifier, new)[0] == 409
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "trusted"
    assert enroll(verifier, new, replace=True)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_key"})
    # the same device under another name
    new.device_id = f"renamed-{os.urandom(4).hex()}"
    assert enroll(verifier, new, replace=True)[0] == 409


@pytest.mark.parametrize("size", [7, 33])
def test_content_of_the_ueid_is_opaque(verifier, size):
    """RFC 9711, section 4.2.1.2: a consumer accepts up to 33 bytes and must not look at the type byte."""
    device = sim.SimDevice(device_id=f"opaque-ueid-{size}", ueid=b"\x7f" + os.urandom(size - 1))
    assert enroll(verifier, device)[0] == 201
    assert from_device(verifier, device)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"


def test_bad_identities(verifier):
    device = sim.SimDevice(device_id="bad-identity")
    for admin in (None, "wrong"):
        assert enroll(verifier, device, admin=admin)[0] == 401
    weak = sim.PS256(sim.rsa.generate_private_key(65537, 1024))
    for change in (
        {"identity": ""},
        {"identity": "no base64"},
        {"identity": base64.b64encode(b"\x80").decode()},
        {"identity": identity(device, ueid=b"\x02" * 6)},
        {"identity": identity(device, ueid=b"\x02" * 34)},
        {"identity": identity(device, oemid=b"")},
        {"identity": identity(device, key={})},
        {"identity": identity(device, key=device.signer.cose_key() | {-1: 2})},  # P-384
        {"identity": identity(device, profile=sim.PS256.uri)},
        {"identity": identity(sim.SimDevice(signer=weak))},
        {"device_id": "../x"},
        {"secure_boot": True},  # only attctl confirms it
    ):
        assert enroll(verifier, device, **change)[0] == 400, change
    assert verifier.post("/challenge", {"device_id": "bad-identity"})[0] == 404


def test_old_firmware_is_rejected_after_replace(verifier, device):
    old = device.app_hash
    device.app_hash = os.urandom(32)
    assert verifier.post("/reference-values", device.reference(), ADMIN)[0] == 201
    device.app_hash, new = old, device.app_hash
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "trusted"
    device.app_hash = new
    assert verifier.post("/reference-values", device.reference() | {"replace": True}, ADMIN)[0] == 201
    device.app_hash = old
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_app"})


def test_open_nonces_are_limited(verifier, device):
    for _ in range(20):
        verifier.nonce(device)
    assert verifier.post("/challenge", {"device_id": device.device_id})[0] == 429


def test_state_survives_restart(binary, tmp_path):
    device = sim.SimDevice()
    v = Verifier(binary, tmp_path / "v.db")
    v.enroll(device)
    token = device.attest(v.nonce(device))
    assert v.verify(device, token)[0] == "trusted"
    v.stop()
    v = Verifier(binary, tmp_path / "v.db")
    try:
        assert v.verify(device, token) == ("untrusted", {"nonce_used"})
        assert v.verify(device, device.attest(v.nonce(device)))[0] == "trusted"
        device.reboot()
        device.counter, device.chain = 0, bytes(32)
        assert v.verify(device, device.attest(v.nonce(device)))[0] == "trusted"
    finally:
        v.stop()


def test_admin_token_is_generated(binary, tmp_path):
    # Verifier always sets ATT_ADMIN_TOKEN, this starts the program without it.
    without_token = tmp_path / "without-token"
    without_token.write_text(f'#!/bin/sh\nunset ATT_ADMIN_TOKEN\nexec "{binary}"\n')
    without_token.chmod(0o755)
    data = tmp_path / "data"
    data.mkdir()

    def show(**env):
        env["ATT_DB"] = str(data / "v.db")
        return subprocess.run([binary, "token"], env=env, capture_output=True, text=True, timeout=10)

    p = show()
    assert p.returncode == 1 and "Start the verifier first" in p.stderr
    assert not list(data.iterdir())  # only the start generates one

    def start(program):
        v = Verifier(program, data / "v.db")
        generated = show().stdout.strip()
        status = {token: v.post("/devices", {}, token)[0] for token in (generated, ADMIN, None)}
        v.stop()
        return generated, status, v.process.stderr.read().decode()

    token, status, log = start(without_token)
    assert re.fullmatch("[0-9a-f]{48}", token)
    assert status == {token: 400, ADMIN: 401, None: 401}  # 400: signed in, but the body is empty
    assert "/verifier token" in log and token not in log
    assert (data / "admin-token").stat().st_mode & 0o777 == 0o600

    again, _, log = start(without_token)
    assert again == token and "generated" not in log

    # The environment takes precedence and leaves the file alone.
    kept, status, _ = start(binary)
    assert kept == token and status == {token: 401, ADMIN: 400, None: 401}
    assert show(ATT_ADMIN_TOKEN=ADMIN).stdout.strip() == ADMIN


@pytest.mark.parametrize("value", ["", "too-short"])
def test_bad_admin_token_stops_the_start(binary, tmp_path, value):
    env = {"ATT_DB": str(tmp_path / "v.db")}
    p = subprocess.run([binary], env=env | {"ATT_ADMIN_TOKEN": value}, capture_output=True, text=True, timeout=10)
    assert p.returncode == 1 and "at least 16 characters" in p.stderr
    assert not list(tmp_path.iterdir())
    (tmp_path / "admin-token").write_text(value)
    p = subprocess.run([binary], env=env, capture_output=True, text=True, timeout=10)
    assert p.returncode == 1 and "is damaged" in p.stderr


def test_cli_and_simulator(binary, tmp_path):
    v = Verifier(binary, tmp_path / "v.db")
    try:
        env = os.environ | {"ATT_ADMIN_TOKEN": ADMIN}
        p = subprocess.run([sys.executable, ROOT / "tests" / "attsim.py", v.url], env=env, capture_output=True, text=True)
        assert p.returncode == 0, p.stdout + p.stderr
    finally:
        v.stop()
