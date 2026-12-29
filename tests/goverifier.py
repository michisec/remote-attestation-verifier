"""Runs the real verifier (Go) for a test."""

import base64
import socket
import subprocess
import time

import attsim as sim

ADMIN = "test-admin-token-1234"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Verifier:
    def __init__(self, binary, db, **env):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        env = {"ATT_ADMIN_TOKEN": ADMIN, "ATT_DB": str(db), "ATT_LISTEN": f"127.0.0.1:{self.port}"} | env
        self.process = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.1).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("verifier does not start")

    def stop(self):
        self.process.terminate()
        assert self.process.wait(10) == 0

    def post(self, path, body, admin=None):
        return sim.post(self.url, path, body, admin)

    def enroll(self, device, **reference):
        for path, body in (("/devices", device.registration()), ("/reference-values", device.reference() | reference)):
            status, answer = self.post(path, body, ADMIN)
            assert status == 201, answer
        return device

    def nonce(self, device):
        status, answer = self.post("/challenge", {"device_id": device.device_id})
        assert status == 200, answer
        return bytes.fromhex(answer["nonce"])

    def verify(self, device, token):
        body = {"device_id": device.device_id, "token": base64.b64encode(token).decode()}
        status, answer = self.post("/verify", body)
        assert status == 200, answer
        return answer["result"], {r["code"] for r in answer["reasons"]}
