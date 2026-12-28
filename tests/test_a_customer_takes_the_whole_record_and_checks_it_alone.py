"""A customer takes the whole record out in an open form, and checks it without this service.

Two customers stand in every table (``tests/customer_worlds.py``). What is taken out holds
every row of the one that a removal would take, no word of the other, and no stored
credential; and the check in it runs in a folder of its own, on a Python with nothing
installed, and says what was changed.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import stat
import subprocess
import sys
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.core.management import CommandError, call_command

from assurance.customer_data import evidence, removal
from assurance.customer_data.catalogue import CATALOGUE, PART, REMOVE, SIGNED
from assurance.customer_data.holdings import find, model_of
from assurance.models import ConnectorBinding, PostureBinding
from pentest.models import PentestScan
from tests.customer_worlds import World

pytestmark = pytest.mark.django_db(transaction=True)

SIGNER = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"a signer of these tests").digest())
STORED = "zq-stored-and-never-out"


def _signed(said: dict) -> dict:
    """A signed paper as an engine makes one (DSSE)."""
    payload, kind = json.dumps(said).encode(), "application/vnd.test+json"
    over = b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(payload), payload)
    return {
        "payload": base64.b64encode(payload).decode(), "payloadType": kind,
        "signatures": [{"keyid": "k1", "sig": base64.b64encode(SIGNER.sign(over)).decode()}],
    }


@pytest.fixture
def worlds(django_user_model, settings, tmp_path):
    settings.MEDIA_ROOT = str(tmp_path / "media")
    settings.ASSURANCE_INGEST_ON_COMPLETE = False
    owner = django_user_model.objects.create_user("owner", password=None, role="analyst")
    leaving, staying = World("leaving", owner), World("staying", owner)
    for label in SIGNED:
        kind = next(kind for kind in CATALOGUE if kind.label == label)
        model_of(kind)._base_manager.update(envelope=_signed({"of": label}))
    for model in (ConnectorBinding, PostureBinding):
        model._base_manager.update(secret_ciphertext=STORED)
    PentestScan._base_manager.filter(pk=leaving.scan.pk).update(
        target_url=f"https://someone:{STORED}@{leaving.mark}.example/a?t={STORED}",
        recipient_email=f"{STORED}@mail.example", assurance={"said": STORED},
        engine_response={"said": f"asked https://someone:{STORED}@{leaving.mark}.example/a?t={STORED}"},
    )
    return leaving, staying


@pytest.fixture
def taken(worlds, tmp_path):
    leaving, _staying = worlds
    path = tmp_path / "evidence.zip"
    return path, evidence.take_out(find([leaving.engagement.pk], []), path)


def _check(path, *args) -> tuple[int, str]:
    """The check that is in the evidence, run in a folder with nothing else, on a Python with
    no packages."""
    apart = path.parent / "apart"
    apart.mkdir(exist_ok=True)
    with zipfile.ZipFile(path) as held:
        (apart / "check_evidence.py").write_bytes(held.read("check_evidence.py"))
    out = subprocess.run(
        [sys.executable, "-I", "-S", "check_evidence.py", str(path), *args], cwd=apart, capture_output=True,
        text=True, timeout=300,
    )
    assert out.stderr == "", out.stderr
    return out.returncode, out.stdout


def _again(path, to, change) -> None:
    """The same evidence with ``change`` made to its files, by their names."""
    with zipfile.ZipFile(path) as held:
        files = {name: held.read(name) for name in held.namelist()}
    change(files)
    with zipfile.ZipFile(to, "w") as out:
        for name, said in files.items():
            out.writestr(name, said)


def _rows(manifest) -> dict[str, int]:
    return {table["table"]: table["rows"] for table in manifest["tables"] if "/shared/" not in table["file"]}


def test_the_evidence_holds_all_of_one_customer_and_nothing_of_another(worlds, taken):
    leaving, staying = worlds
    path, manifest = taken
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with zipfile.ZipFile(path) as held:
        files = {name: held.read(name) for name in held.namelist()}
    whole = b"\n".join(files.values())
    assert leaving.mark.encode() in whole and staying.mark.encode() not in whole
    assert STORED.encode() not in whole, "a stored credential, a login or an address is in the evidence"
    rows = _rows(manifest)
    for kind in CATALOGUE:
        if kind.does in (REMOVE, PART):
            assert rows[kind.label] >= 1 or kind.label == "assurance.DecisionDispatchDue", kind.label
    assert rows["pentest.Engagement"] == 1 and rows["pentest.PentestScan"] == 2
    assert files[f"reports/{leaving.scan.uuid}.pdf"] == leaving.mark.encode()
    left_out = {(each["table"], each["column"]) for each in manifest["left_out"]}
    assert ("assurance.ConnectorBinding", "secret_ciphertext") in left_out
    # What the customer's rows lead to for everybody is there, and of an account no more
    # than its name.
    providers = [table for table in manifest["tables"] if table["table"] == "assurance.Provider"]
    assert providers and providers[0]["rows"] >= 1
    accounts = files[next(t["file"] for t in manifest["tables"] if t["table"] == "accounts.CustomUser")]
    assert json.loads(accounts.splitlines()[0]) == {"id": leaving.owner.pk, "username": "owner"}


def test_what_a_removal_takes_was_taken_out_before(worlds, taken, django_user_model):
    """The two go by one catalogue: count for count, and paper for paper."""
    leaving, _staying = worlds
    _path, manifest = taken
    first = django_user_model.objects.create_user("first", password=None, role="admin")
    second = django_user_model.objects.create_user("second", password=None, role="admin")
    order = removal.ask([leaving.engagement.pk], [], "customer_asked", by=first)
    removal.approve(order, by=second)
    said = removal.carry_out(order, by=second)
    rows = _rows(manifest)
    for line in said["kinds"]:
        if "before" in line:
            assert rows[line["table"]] == line["before"], line["table"]
    papers = {each["digest"] for each in manifest["signed_papers"]}
    assert papers == {each["digest"] for each in said["signed_papers"]} and papers


def test_the_check_needs_nothing_of_ours_and_finds_every_change(taken, tmp_path):
    path, manifest = taken
    code, said = _check(path, "--digest", manifest["digest"])
    assert code == 0 and said.startswith("WHOLE"), said
    assert "no signature was checked" in said and "not in this evidence" in said
    assert "It does not show that it is right" in said
    assert "nothing here shows that the whole was not made again" in _check(path)[1]
    assert _check(path, "--digest", "0" * 64)[0] == 1

    findings = "records/assurance.Finding.jsonl"

    def alter(files):
        files[findings] = files[findings].replace(b"zq-leaving", b"zq-another", 1)

    def shorten(files):
        files[findings] = b""

    def lose(files):
        del files["records/assurance.Evidence.jsonl"]

    def bring(files):
        files["records/more.jsonl"] = b"{}"

    changed = tmp_path / "changed.zip"
    for change, word in (
        (alter, "was changed"), (shorten, "was changed"), (lose, "is missing"), (bring, "not in the manifest"),
    ):
        _again(path, changed, change)
        code, said = _check(changed)
        assert code == 1 and said.startswith("NOT WHOLE") and word in said, said


def test_a_manifest_made_to_fit_a_change_is_not_the_one_that_was_handed_over(taken, tmp_path):
    path, manifest = taken

    def fit(files):
        findings, written = "records/assurance.Finding.jsonl", json.loads(files["manifest.json"])
        files[findings] = files[findings].replace(b"zq-leaving", b"zq-another", 1)
        entry = next(each for each in written["files"] if each["path"] == findings)
        entry["sha256"] = hashlib.sha256(files[findings]).hexdigest()
        files["manifest.json"] = json.dumps(written).encode()

    changed = tmp_path / "changed.zip"
    _again(path, changed, fit)
    assert _check(changed)[0] == 0, "nothing in the file itself can show this"
    code, said = _check(changed, "--digest", manifest["digest"])
    assert code == 1 and "not the one whose digest you were given" in said


def test_the_signatures_are_checked_with_keys_from_elsewhere(taken, tmp_path):
    from assurance.customer_data import check_evidence

    path, _manifest = taken
    ring, other = tmp_path / "ring.json", tmp_path / "other.json"
    for to, key in ((ring, SIGNER), (other, Ed25519PrivateKey.generate())):
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        to.write_text(json.dumps([{"key_id": "k1", "public_key": base64.b64encode(raw).decode()}]))
    wrong, known = check_evidence.check(str(path), keyring=str(ring))
    assert wrong == [] and "2 of 2 signatures were checked and hold" in known
    wrong, _known = check_evidence.check(str(path), keyring=str(other))
    assert len(wrong) == 2 and all("none of the keys" in each for each in wrong)


def test_the_command_writes_a_new_file_and_never_over_one(worlds, tmp_path, monkeypatch):
    leaving, _staying = worlds
    path, out = tmp_path / "out.zip", io.StringIO()
    args = ("take_out_evidence", "--engagement", str(leaving.engagement.pk), "--out", str(path))
    leaving.stopped.pdf_file.storage.delete(leaving.stopped.pdf_file.name)
    call_command(*args, stdout=out)
    said, held = out.getvalue(), path.read_bytes()
    with zipfile.ZipFile(path) as zipped:
        assert f"digest of the manifest: {hashlib.sha256(zipped.read('manifest.json')).hexdigest()}" in said
    assert f"could not be read: reports/{leaving.stopped.uuid}.pdf" in said and leaving.mark not in said
    assert _check(path)[0] == 0
    with pytest.raises(CommandError, match="a file of that name is there"):
        call_command(*args)
    assert path.read_bytes() == held

    def fail(*_args):
        raise OSError("no room")

    monkeypatch.setattr(evidence, "_fill", fail)
    with pytest.raises(CommandError, match="nothing is left of it"):
        call_command(*args[:-1], str(tmp_path / "half.zip"))
    assert not (tmp_path / "half.zip").exists()
