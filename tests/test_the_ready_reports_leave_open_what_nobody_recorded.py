"""The four ready-made reports: filled from the records, open where nothing is recorded, never an
answer that is a person's, and never another customer's."""

# ruff: noqa: F811 - the fixtures are imported by name
from __future__ import annotations

import json
from decimal import Decimal

import pytest

from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    other_deployment,
    people,
)
from tests.test_what_changed_between_two_runs_adds_up import accept, version

pytestmark = pytest.mark.django_db
INVOICE = {"kind": "invoice", "said": "invoice 17"}


def lose(people, system, *, confirm=True, **more):
    address = f"/api/assurance/deployments/{system.uuid}/economics/losses/"
    said = {
        "kind": "incident_response",
        "what": "wrong answers <script>alert(1)</script>",
        "happened_on": "2025-03-04",
        "state": "final",
        "costs": [
            {
                "for": "outside help",
                "currency": "EUR",
                "exact": "1250000",
                "source": INVOICE,
            }
        ],
        "recovered": [
            {"from": "insurer", "currency": "EUR", "exact": "200000", "source": INVOICE}
        ],
        **more,
    }
    made = _client(people["analyst"]).post(address, said, format="json")
    assert made.status_code == 201, made.content
    if confirm:
        assert (
            _client(people["admin"])
            .post(f"{address}{made.json()['uuid']}/confirm/", {}, format="json")
            .status_code
            == 201
        )
    return made.json()["uuid"]


def section(document, heading):
    return next(
        one for one in document["sections"] if one["heading"].startswith(heading)
    )


def test_the_forms_hold_the_records_and_leave_the_rest_open(
    deployment, other_deployment, people
):
    lose(people, deployment)
    lose(
        people,
        deployment,
        happened_on="2025-06-01",
        what="slow answers",
        recovered="unknown",
    )
    lose(people, deployment, confirm=False, what="nobody confirmed this")
    lose(people, other_deployment, what="somebody else's loss")
    owner, address = (
        _client(people["owner"]),
        f"/api/assurance/deployments/{deployment.uuid}/economics/reports/",
    )

    form = owner.get(f"{address}eu-ict-costs/", {"year": "2025"}).json()
    first, second, total = section(form, "Costs, losses")["table"]["rows"]
    assert (first[6]["value"], first[7]["value"], second[7]["open"]) == (
        "1250",
        "200",
        True,
    )
    # Whether an incident is a major one is nobody's guess, and a total with an open row stays open.
    assert (
        first[3]["open"]
        and total[6]["open"]
        and total[7]["open"]
        and "2500" in total[6]["note"]
    )
    assert dict(section(form, "The entity")["rows"])["Legal Entity Identifier"] == {
        "open": True,
        "value": None,
        "note": None,
    }
    assert section(form, "Not listed")["text"] == [
        "1 entries: not confirmed by a second person"
    ]

    sheet = owner.get(f"{address}us-materiality/").json()
    question = dict(section(sheet, "The question")["rows"])
    assert question["Material"]["open"] and question["Material"]["value"] is None
    assert (
        dict(section(sheet, "The facts")["rows"])["Incident"]["value"] == "slow answers"
    )
    assert all(
        answer["open"] for _, answer in section(sheet, "Questions of quality")["rows"]
    )

    for name in ("eu-ict-costs", "us-materiality", "insurer", "board"):
        page = owner.get(f"{address}{name}/", {"output": "html"})
        text, document = page.content.decode(), owner.get(f"{address}{name}/").json()
        assert (
            page.status_code == 200
            and "<script>" not in text
            and "to be filled in by you" in text
        )
        assert (
            "Not legal advice, not a filing" in text
            and document["digest"] in text
            and document["open_fields"] > 0
        )
        assert "somebody else's loss" not in json.dumps(document)
        assert _client(people["other"]).get(f"{address}{name}/").status_code == 404
    assert owner.get(f"{address}another/").status_code == 404


def test_the_board_reads_the_line_the_change_and_the_largest_risks(deployment, people):
    analyst, admin = _client(people["analyst"]), _client(people["admin"])
    accept(deployment, people, "100000")
    first, _ = version(deployment, people["analyst"])
    second, _ = version(deployment, people["analyst"], before=first, unit="4")
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/"
    empty = analyst.get(f"{address}reports/board/").json()
    assert (
        empty["rests_on"] == []
        and "No approved scenario version"
        in section(empty, "Where we stand")["text"][0]
    )

    said = admin.post(
        f"{address}scenarios/{second.uuid}/reviews/",
        {"verdict": "approved", "note": "made up"},
        format="json",
    )
    assert said.status_code == 201, said.content
    document = analyst.get(f"{address}reports/board/").json()
    assert "over" in " ".join(
        label for label, _ in section(document, "Where we stand")["rows"]
    )
    changed = section(document, "What changed since")
    assert len(changed["text"]) == 3 and [
        row[0] for row in changed["table"]["rows"]
    ] == ["Changed prices and costs", "The rest", "Together"]
    assert (
        len(section(document, "The largest risks")["table"]["rows"]) == 1
        and len(document["rests_on"]) == 2
    )
    decision = dict(section(document, "The decision")["rows"])
    assert (
        decision["Decision"]["open"]
        and "over an accepted line" in decision["What the figures put to you"]["value"]
    )
    # Who may not start a run reads the page without the comparison.
    owner = _client(people["owner"]).get(f"{address}reports/board/").json()
    assert "Not shown" in section(owner, "What changed")["text"][0]
    insurer = analyst.get(f"{address}reports/insurer/").json()
    figures = dict(section(insurer, "The modelled range")["rows"])
    assert (
        Decimal(
            figures["average year, after insurance"]["value"]
            .split()[1]
            .replace(",", "")
        )
        > 0
    )


def test_what_looks_like_a_credential_is_marked_and_the_rest_stays():
    from assurance.economics.typed_text import MARK, without_credentials

    pasted = "to" + "ken: Bearer abcd1234efgh"
    said = without_credentials({"title": f"Refunds stuck, {pasted} seen", "rows": [["USD 1,200.00", "https://example.org/7", None, 3]]})
    assert said == {"title": f"Refunds stuck, {MARK} seen", "rows": [["USD 1,200.00", "https://example.org/7", None, 3]]}
