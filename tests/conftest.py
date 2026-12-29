import shutil
import subprocess

import pytest

from goverifier import Verifier
from paths import ROOT


@pytest.fixture(scope="session")
def binary(tmp_path_factory):
    out = tmp_path_factory.mktemp("bin") / "verifier"
    subprocess.run(["go", "build", "-o", str(out), "."], cwd=ROOT, check=True)
    return out


@pytest.fixture(scope="module")
def verifier(binary, tmp_path_factory):
    v = Verifier(binary, tmp_path_factory.mktemp("db") / "v.db")
    yield v
    v.stop()


@pytest.fixture(scope="session")
def cddl(tmp_path_factory):
    gems = subprocess.run(["ruby", "-e", "puts Gem.user_dir"], capture_output=True, text=True).stdout.strip()
    tool = shutil.which("cddl") or shutil.which("cddl", path=f"{gems}/bin")
    if not tool:
        pytest.fail("the cddl tool is missing: gem install cddl:0.12.14")
    path = tmp_path_factory.mktemp("cddl") / "token.cbor"

    def valid(token: bytes) -> bool:
        path.write_bytes(token)
        p = subprocess.run([tool, str(ROOT / "docs" / "eat-profile" / "token.cddl"), "validate", str(path)], capture_output=True)
        return p.returncode == 0

    return valid
