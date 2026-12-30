"""Everything this service holds about one customer, taken out in an open form.

One zip: a line of JSON for each record, the report files, the signed papers as they were
signed, a manifest with the digest of every file, and ``check_evidence.py``, which checks all
of it with a plain Python and none of our services. It only reads, and it opens no
transaction, so nothing waits for it: a record written while it reads may be in it or not, and
the manifest says between which two times it was made.

Which tables, and which rows of them, is what a removal goes by
(:mod:`assurance.customer_data.catalogue`): what an order would remove, the customer can take
out first.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import zipfile
from pathlib import Path

from django.db import models
from django.utils import timezone

from assurance.records.equipment import said_taken_out
from pentest.models import target_said

from .catalogue import BY_LABEL, CATALOGUE, SHARED, SIGNED, Kind
from .holdings import Customer, model_of, rows_of
from .removal import digest_of

SCHEMA = "mythos.customer-evidence/1"
CHECKER = Path(__file__).with_name("check_evidence.py")

STORED = "a stored credential, encrypted under a key of this service"
#: Columns that are never taken out, each with why. A credential of the customer's is theirs,
#: and is asked for where it was made and not read out of a record.
LEFT_OUT = {
    "pentest.PentestScan": {
        "assurance": "the engine's words about its own state, which no answer of this service shows",
        "recipient_email": "an address, which no answer of this service shows",
    },
    "assurance.ConnectorBinding": {"secret_ciphertext": STORED},
    "assurance.PostureBinding": {"secret_ciphertext": STORED},
    "assurance.ScanSignIn": {"secret_ciphertext": STORED},
    "assurance.DecisionDispatchDue": {"run_token": "a token of the run that has the work in hand"},
}

#: Rows for everybody that a customer's row may lead to: taken out where it does, so that a
#: system's provider has its name. What another customer has is never followed.
FOR_EVERYBODY = {
    "assurance.LegalObligation": "", "assurance.ModelInventoryEntry": "", "assurance.Provider": "",
    "assurance.FinancialSource": "deployment",
}
ACCOUNTS = "accounts.CustomUser"

NOT_HERE = (
    "what the engines and the console keep of their own",
    "the records of stops, the log of who did what and accounts: they are not one customer's",
    "rows of uploaded logs and flaw lookups: they name no customer",
    "backups, log files, tickets and mails that were sent",
    "the value of a device's setting that its sheet marks secret now: it reads null, also where it was recorded before",
)

#: How many systems the read-me names one by one.
SYSTEMS_NAMED = 100

README = """This is everything this service held about one customer when it was made.

records/   one file for each kind of record, one record on each line, as JSON;
           shared/ holds the rows for everybody that yours lead to
reports/   the report files, by the id of their scan
signed/    papers that were signed, exactly as they were signed
manifest.json   every file with its size and its SHA-256, every kind with its columns,
                and what was left out and why

To check it, with Python 3.9 or later and nothing else:

    python check_evidence.py THIS.zip --digest THE_NUMBER_YOU_WERE_GIVEN

The number is the SHA-256 of manifest.json. Keep it somewhere else than this file.
A column that ends in _id is a link: the manifest says to which kind of record.
In which mode a gate was (gate_mode in assurance.MeasuredRun, both ways in assurance.CrossoverRun) and
that an order was drawn is stated by an administrator, not signed by an engine, unless the run has an
envelope: then it is what that envelope signs.
Times are in UTC. Of an account there is its number and its name, and nothing else.
"""


def tables() -> list[Kind]:
    """The kinds of record that are one customer's."""
    return [
        kind for kind in CATALOGUE
        if kind.does != SHARED and model_of(kind) is not None
        and (kind.reach or kind.label in ("pentest.Engagement", "pentest.PentestScan", "assurance.Deployment"))
    ]


def _columns(label: str) -> list[models.Field]:
    fields, left = model_of(BY_LABEL[label])._meta.concrete_fields, LEFT_OUT.get(label, {})
    if label == ACCOUNTS:
        return [field for field in fields if field.name in ("id", "username")]
    return [field for field in fields if field.name not in left]


def _described(field) -> dict:
    said = {"name": field.attname, "is": field.get_internal_type()}
    if field.is_relation:
        said["to"] = field.related_model._meta.label
    return said


def _plain(value):
    if value is None or isinstance(value, (bool, int, str, dict, list)):
        return value
    if isinstance(value, float):
        return repr(value) if value != value or value in (float("inf"), float("-inf")) else value
    if isinstance(value, datetime.datetime):
        return value.astimezone(datetime.timezone.utc).isoformat() if timezone.is_aware(value) else value.isoformat()
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, (bytes, memoryview)):
        return {"base64": base64.b64encode(bytes(value)).decode("ascii")}
    return str(value)  # a decimal, an id or a length of time, as text: no digit of it is lost


def _without_login(value, target: str):
    """``value`` with the login, the query and the fragment of ``target`` taken out wherever
    a text of it says them, as every answer of this service has it."""
    if isinstance(value, str):
        return target_said(value, target)
    if isinstance(value, list):
        return [_without_login(each, target) for each in value]
    if isinstance(value, dict):
        return {_without_login(key, target): _without_login(each, target) for key, each in value.items()}
    return value


def _record(row, columns) -> dict:
    """One row. Its own key is ``id`` in every kind, so that a link finds it."""
    said = {}
    for field in columns:
        if isinstance(field, models.FileField):
            said[field.attname] = f"reports/{row.uuid}.pdf" if getattr(row, field.attname) else None
        else:
            said[field.attname] = _plain(getattr(row, field.attname))
    if row._meta.label == "assurance.ProviderAssertion":
        # What a source said of itself is no proof: the class that counts, as everywhere else,
        # and beside it the one that was declared, under that name.
        said = {
            **said, "evidence_class": row.effective_evidence_class,
            "declared_evidence_class": row.declared_evidence_class,
        }
    if row._meta.label in ("assurance.DeviceSheet", "assurance.DeviceReport"):
        said = {**said, "said": said_taken_out(row)}
    if row._meta.label == "pentest.PentestScan":
        said = {**_without_login(said, row.target_url), "target_url": row.target_shown}
    return {**said, "id": row.pk}


class _Zip:
    """A new zip, what went into it, and which rows its rows lead to."""

    def __init__(self, handle):
        self.files: list[dict] = []
        self.tables: list[dict] = []
        self.held: dict[str, set] = {}
        self.wanted: dict[str, set] = {}
        self.zip = zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED)

    def add(self, name: str, parts) -> int:
        """Write ``parts``, bytes after bytes, as ``name``. How many parts there were."""
        seen, size, number = hashlib.sha256(), 0, 0
        with self.zip.open(name, "w", force_zip64=True) as handle:
            for part in parts:
                handle.write(part)
                seen.update(part)
                size += len(part)
                number += 1
        self.files.append({"path": name, "sha256": seen.hexdigest(), "bytes": size})
        return number

    def table(self, kind: Kind, name: str, rows) -> None:
        columns = _columns(kind.label)
        links = [(field.attname, field.related_model._meta.label) for field in columns if field.is_relation]
        held = self.held.setdefault(kind.label, set())

        def lines():
            for row in rows.order_by("pk").iterator(chunk_size=100):
                held.add(row.pk)
                for attname, label in links:
                    if getattr(row, attname) is not None:
                        self.wanted.setdefault(label, set()).add(getattr(row, attname))
                yield json.dumps(_record(row, columns), ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"

        number = self.add(name, lines())
        self.tables.append({
            "table": kind.label, "kind": kind.said, "file": name, "rows": number,
            "columns": [_described(field) for field in columns],
        })


def _for_everybody(out: _Zip) -> None:
    """The rows for everybody that the customer's lead to, and those that these lead to."""
    for _step in range(5):
        found = False
        for label in (*FOR_EVERYBODY, ACCOUNTS):
            keys = sorted(out.wanted.get(label, set()) - out.held.get(label, set()))
            if not keys:
                continue
            kind, owner = BY_LABEL[label], FOR_EVERYBODY.get(label)
            rows = model_of(kind)._base_manager.filter(pk__in=keys, **({f"{owner}__isnull": True} if owner else {}))
            if rows.exists():
                found = True
                out.table(kind, f"records/shared/{label}-{_step + 1}.jsonl", rows)
        if not found:
            return


def take_out(customer: Customer, path: str | os.PathLike) -> dict:
    """Write the evidence of ``customer`` to a new zip at ``path``, readable by its owner
    alone, and return its manifest with the manifest's own digest under ``digest``. A file
    that is there is never written over, and one that was not finished is not left."""
    path = Path(path)
    handle = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), "w+b")
    try:
        with handle:
            out = _Zip(handle)
            with out.zip:
                manifest = _fill(out, customer)
                raw = (json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8")
                out.zip.writestr("manifest.json", raw)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {**manifest, "digest": hashlib.sha256(raw).hexdigest()}


def _first_lines(customer: Customer) -> str:
    """Under which agreement each system is tested now, for the head of the read-me."""
    from assurance.tested_under import lines_of_many

    systems = rows_of(BY_LABEL["assurance.Deployment"], customer).order_by("pk")
    lines = lines_of_many(systems[:SYSTEMS_NAMED])
    more = systems.count() - len(lines)
    if more > 0:
        lines.append(f"{more} more systems are not named here: records/assurance.AssessmentAgreement.jsonl holds every agreement.")
    return "".join(f"{line}\n" for line in ["Under which agreement each system was tested when this was made:", *lines, ""])


def _fill(out: _Zip, customer: Customer) -> dict:
    began, papers, unread = timezone.now(), [], []
    out.add("READ_ME.txt", [_first_lines(customer).encode(), README.encode()])
    out.add("check_evidence.py", [CHECKER.read_bytes()])
    for kind in tables():
        out.table(kind, f"records/{kind.label}.jsonl", rows_of(kind, customer))
    _for_everybody(out)
    scans = rows_of(BY_LABEL["pentest.PentestScan"], customer)
    for scan in scans.exclude(pdf_file__isnull=True).exclude(pdf_file="").iterator(chunk_size=100):
        name = f"reports/{scan.uuid}.pdf"
        try:
            with scan.pdf_file.storage.open(scan.pdf_file.name, "rb") as handle:
                out.add(name, iter(lambda handle=handle: handle.read(1 << 20), b""))
        except OSError:
            unread.append(name)
    for label in SIGNED:
        kind = BY_LABEL[label]
        for number, envelope in rows_of(kind, customer).order_by("pk").values_list("pk", "envelope").iterator():
            name = f"signed/{label.split('.')[1]}-{number}.json"
            out.add(name, [json.dumps(envelope, ensure_ascii=False).encode("utf-8")])
            papers.append({"path": name, "digest": digest_of(envelope)})
    return {
        "schema": SCHEMA, "named": customer.named,
        "read_from": began.isoformat(), "read_until": timezone.now().isoformat(),
        "files": out.files, "tables": out.tables, "signed_papers": papers,
        "left_out": [
            {"table": label, "column": column, "why": why}
            for label, columns in LEFT_OUT.items() for column, why in columns.items()
        ],
        "not_readable": unread,
        "not_here": [*NOT_HERE, *(f"{name}: the file could not be read" for name in unread)],
    }
