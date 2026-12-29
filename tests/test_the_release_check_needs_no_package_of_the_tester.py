"""The check of a release needs one small file of this repository, and nothing of whoever tests it.

``tools/check_release_decision.py`` reads the short signed answer on a release offline. The same file is in each repository
whose releases are checked so;
the workflow names its digest and so does this test. No workflow and no tool here fetches a
package of the tester or asks for a token that could. The keys and the answers are made up here.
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
SAME_EVERYWHERE = "2c567db27d11b94842cf977a59337514516d5c4f53903b2aa7c62b04c199bef0"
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


def answer(word: str = tool.PASSED, **changes) -> dict:
    """An answer that lets ENGINE ship at BUILD, with ``changes``, signed as it then stands."""
    now = datetime.now(UTC).replace(microsecond=0)
    names = (*tool.GATES, *tool.MORE_GATES.get(ENGINE, ()))
    held = {
        "schema": tool.SCHEMA,
        "product": ENGINE,
        "build": BUILD,
        "decision": tool.RELEASE,
        "gates": [{"gate": one, "word": word} for one in names],
        "made_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "holds_until": (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reference": "c3" * 16,
        **changes,
    }
    signature = KEY.sign(tool.signed_bytes(held, key_id="release-1", store_id=STORE))
    signed = {"algorithm": tool.ALGORITHM, "key_id": "release-1", "value": signature.hex()}
    return {**held, "signature": signed}


def test_the_file_is_the_one_the_workflow_names():
    raw = (ROOT / "tools" / "check_release_decision.py").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SAME_EVERYWHERE
    text = workflow()
    assert f"CHECK_SHA256: {SAME_EVERYWHERE}\n" in text
    held = text.index("sha256sum --check --strict")
    asked, run = (
        text.index("/releases/latest/answer?engine="),
        text.index("release_decision.py answer.json"),
    )
    assert held < asked < run
    # What it installs for that is what reads a signature, each file by its hash.
    lock = text.split("<<'LOCK'\n")[1].split(" LOCK\n")[0]
    names = re.findall(r"^ +([a-z0-9-]+)==\S+ \\\n +--hash=sha256:[0-9a-f]{64}", lock, re.M)
    assert names == ["cffi", "cryptography", "pycparser"]
    assert "--require-hashes --only-binary=:all: --no-deps -r check.lock" in text
    # The one secret of the check, and the role its key has.
    assert set(re.findall(r"secrets\.(MINOTAUR\w*)", text)) == {"MINOTAUR_STORE_READ_KEY"}
    assert "release-verifier@<product>" in text and "releases/latest?" not in text
    # What the store sends is never printed, and nothing of it is kept.
    assert not re.search(r"\b(cat|tee|head|tail|jq)\b[^\n]*(answer|decision)\.json", text)
    assert 'echo "$(<' not in text


def test_nothing_here_fetches_a_package_of_the_tester():
    assert TESTER.search("secrets.MINOTAUR_READ_TOKEN") and TESTER.search("-m minotaur_backend.x")
    assert not TESTER.search("vars.MINOTAUR_ENGINE_NAME")
    tools = sorted((ROOT / "tools").rglob("*.py"))
    assert len(tools) > 2
    texts = {name: workflow(name) for name in WORKFLOWS}
    texts |= {one.name: one.read_text(encoding="utf-8") for one in tools}
    assert {name: TESTER.findall(text) for name, text in texts.items() if TESTER.search(text)} == {}


@pytest.mark.skipif(os.name != "posix", reason="the workflow's step is run by bash")
def test_the_step_lets_a_good_answer_through_and_no_other(tmp_path):
    step = workflow().split("- name: Verify it (offline)")[1].split("run: |\n")[1]
    script = "\n".join(line[10:] for line in step.split("\n\n")[0].splitlines())
    copy = tmp_path / "check" / "tools" / "check_release_decision.py"
    copy.parent.mkdir(parents=True)
    copy.write_bytes((ROOT / "tools" / "check_release_decision.py").read_bytes())
    public = KEY.public_key().public_bytes_raw().hex()

    def run(held, **env) -> tuple[int, str]:
        (tmp_path / "answer.json").write_text(json.dumps(held), encoding="utf-8")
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

    code, said = run(answer())
    assert code == 0 and f"{ENGINE}@{BUILD} may ship" in said and "Detection: passed" in said
    stranger = OTHER.public_key().public_bytes_raw().hex()
    old = (datetime.now(UTC) - timedelta(hours=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    over = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for held, env, why in (
        ({**answer(), "decision": tool.HOLD}, {}, "does not fit"),
        ({**answer(), "signature": None}, {}, "nobody signed it"),
        (answer(), {"KEYS": f"release-1:{stranger}"}, "does not fit"),
        (answer(), {"KEYS": f"release-2:{stranger}"}, "a key that --keys does not hold"),
        (answer(), {"SHA": "b2" * 20}, "it is not about the commit"),
        (answer(), {"ENGINE": "another"}, "it is not about another"),
        (answer(), {"STORE_ID": "store-2"}, "another store"),
        (answer(made_at=old, holds_until=over), {}, "it held until"),
        (answer(decision=tool.HOLD), {}, "the decision is: hold"),
        (answer(decision=tool.NOT_KNOWN), {}, "the decision is: not known"),
        (answer(tool.NOT_KNOWN), {}, "its gates do not come to that"),
        (answer(gates=[]), {}, "it does not name the gates"),
        ({"kind": "release-decision", "gates": ["what was found"]}, {}, "full decision"),
        ({"id": 7, "decision": {"gates": ["what was found"]}}, {}, "full decision"),
    ):
        code, said = run(held, **env)
        assert code == 1 and why in said and "may NOT ship" in said, why
        assert "what was found" not in said
    # A gate that did not pass is named, and why is asked of whoever runs the tester.
    said = run(answer(tool.NOT_PASSED, decision=tool.HOLD))[1]
    assert "SPINE: not passed (ask whoever runs the tester)" in said
    assert "what is not known: Detection, " in run(answer(tool.NOT_KNOWN))[1]
    assert run(answer(), KEYS="")[0] == 2
