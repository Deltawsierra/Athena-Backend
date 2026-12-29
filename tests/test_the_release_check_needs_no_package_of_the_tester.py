"""The check of a release needs one small file of this repository, and nothing of whoever tests it.

``tools/check_release_decision.py`` reads a signed decision offline. The same file is in each repository
whose releases are checked so;
the workflow names its digest and so does this test. No workflow and no tool here fetches a
package of the tester or asks for a token that could. The keys and the decisions are made up here.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
#: Loaded by its path: ``tools`` need not be on the path of a plain ``pytest``.
_spec = importlib.util.spec_from_file_location(
    "check_release_decision", ROOT / "tools" / "check_release_decision.py"
)
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

#: Change the file where its rules are kept, copy it here, and change this and the workflow.
SAME_EVERYWHERE = "dac88c41ea1f4c9dedb8b49c6b3358768b18d718768a044954fab5677fb8878d"
#: The workflows are named one by one: one that is not named is not read.
WORKFLOWS = ("ci.yml", "release-gate.yml")
TESTER = re.compile(
    r"minotaur_read_token|minotaur_(backend|engine)_wheel|minotaur-(backend|engine)"
    r"|minotaur_(backend|engine)\b|gh release download",
    re.IGNORECASE,
)
ENGINE, BUILD, STORE = "athena-backend", "a1" * 20, "store-1"
KEY, OTHER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def workflow(name: str = "release-gate.yml") -> str:
    return (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def decision(**changes) -> dict:
    """A decision that lets ENGINE ship at BUILD, with ``changes``, signed as it then stands."""
    asked = ENGINE in tool.ABILITIES
    ten = [{"number": n, "word": tool.PASSED} for n in range(1, 11)] if asked else []
    held = {
        "kind": tool.KIND,
        "version": tool.VERSION,
        "id": 7,
        "previous": None,
        "engine": ENGINE,
        "build": BUILD,
        "evaluated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "store": {"id": STORE, "path": "/s"},
        "baseline": {},
        "gates": [{"gate": one, "state": tool.GREEN, "reasons": ["why"]} for one in tool.GATES],
        "all_green": True,
        "abilities": {"word": tool.PASSED if asked else tool.NOT_ASKED, "gates": ten},
        "sealed": True,
        "releasable": True,
        "blocking": [],
        **changes,
    }
    held["digest"] = tool.digest_of(held)
    signature = KEY.sign(tool.sealed_bytes(held["digest"], "release-1", held["evaluated_at"]))
    held["seal"] = {
        "algorithm": tool.ALGORITHM,
        "key_id": "release-1",
        "signature": signature.hex(),
    }
    return held


def test_the_file_is_the_one_the_workflow_names():
    raw = (ROOT / "tools" / "check_release_decision.py").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SAME_EVERYWHERE
    text = workflow()
    assert f"CHECK_SHA256: {SAME_EVERYWHERE}\n" in text
    held = text.index("sha256sum --check --strict")
    asked, run = (
        text.index("/releases/latest?engine="),
        text.index("release_decision.py decision.json"),
    )
    assert held < asked < run
    # What it installs for that is what reads a signature, each file by its hash.
    lock = text.split("<<'LOCK'\n")[1].split(" LOCK\n")[0]
    names = re.findall(r"^ +([a-z0-9-]+)==\S+ \\\n +--hash=sha256:[0-9a-f]{64}", lock, re.M)
    assert names == ["cffi", "cryptography", "pycparser"]
    assert "--require-hashes --only-binary=:all: --no-deps -r check.lock" in text
    # The one secret of the check, and the role its key has.
    assert set(re.findall(r"secrets\.(MINOTAUR\w*)", text)) == {"MINOTAUR_STORE_READ_KEY"}
    assert "release-verifier" in text


def test_nothing_here_fetches_a_package_of_the_tester():
    assert TESTER.search("secrets.MINOTAUR_READ_TOKEN") and TESTER.search("-m minotaur_backend.x")
    assert not TESTER.search("vars.MINOTAUR_ENGINE_NAME")
    tools = sorted((ROOT / "tools").rglob("*.py"))
    assert len(tools) > 2
    texts = {name: workflow(name) for name in WORKFLOWS}
    texts |= {one.name: one.read_text(encoding="utf-8") for one in tools}
    assert {name: TESTER.findall(text) for name, text in texts.items() if TESTER.search(text)} == {}


@pytest.mark.skipif(os.name != "posix", reason="the workflow's step is run by bash")
def test_the_step_lets_a_good_decision_through_and_no_other(tmp_path):
    step = workflow().split("- name: Verify it (offline)")[1].split("run: |\n")[1]
    script = "\n".join(line[10:] for line in step.split("\n\n")[0].splitlines())
    copy = tmp_path / "check" / "tools" / "check_release_decision.py"
    copy.parent.mkdir(parents=True)
    copy.write_bytes((ROOT / "tools" / "check_release_decision.py").read_bytes())
    public = KEY.public_key().public_bytes_raw().hex()

    def run(held, **env) -> tuple[int, str]:
        (tmp_path / "decision.json").write_text(json.dumps(held), encoding="utf-8")
        said = subprocess.run(
            ["bash", "-e", "-c", script],
            env={
                "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                **{"ENGINE": ENGINE, "SHA": BUILD, "STORE_ID": STORE, "MAX_AGE": "6h"},
                "KEYS": f"release-1:{public}",
                **env,
            },
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        return said.returncode, said.stdout

    code, said = run(decision())
    assert code == 0 and f"{ENGINE}@{BUILD} is releasable" in said
    stranger = OTHER.public_key().public_bytes_raw().hex()
    old = (datetime.now(UTC) - timedelta(hours=7)).isoformat(timespec="seconds")
    red = [{"gate": g, "state": "red", "reasons": ["what was found"]} for g in tool.GATES]
    for held, env, why in (
        ({**decision(), "id": 8}, {}, "tampered"),
        (decision(), {"KEYS": f"release-1:{stranger}"}, "forged"),
        (decision(), {"KEYS": f"release-2:{stranger}"}, "a key --keys does not hold"),
        (decision(), {"SHA": "b2" * 20}, "it decides build"),
        (decision(), {"ENGINE": "another"}, "it decides engine"),
        (decision(), {"STORE_ID": "store-2"}, "--store-id"),
        (decision(evaluated_at=old), {}, "longer ago"),
        (decision(gates=red), {}, "gate Detection is red"),
        (decision(releasable=False), {}, "does not say releasable"),
    ):
        code, said = run(held, **env)
        assert code == 1 and why in said and "may NOT ship" in said, why
    # This repository's logs are public: a gate that holds is named, and not what was found.
    assert "what was found" not in run(decision(gates=red))[1]
    assert run(decision(), KEYS="")[0] == 2
