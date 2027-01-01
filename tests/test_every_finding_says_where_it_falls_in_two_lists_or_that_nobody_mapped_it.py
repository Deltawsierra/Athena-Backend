"""The tag of published lists on every finding (``assurance.standards``): with its edition and that
nobody checked it, for both engines alike; "fits none" and "not mapped yet" told apart; a finding
stored earlier read with no row rewritten; the mailed report; and never a page lost."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import bom_drift, standards, trace_findings
from assurance.models import Deployment, Finding
from assurance.records import trace_access

pytestmark = pytest.mark.django_db


@pytest.fixture
def served():
    ada, client = get_user_model().objects.create_user("ada", password=None, role="admin"), APIClient()
    client.force_authenticate(user=ada)
    dep = Deployment.objects.create(name="order desk", owner=ada)

    def of(*kinds):
        for kind in kinds:
            Finding.objects.get_or_create(deployment=dep, fingerprint=kind,
                                          defaults={"finding_type": kind, "title": kind, "severity": "low"})
        rows = client.get("/api/assurance/findings/").json()["results"]
        return {one["finding_type"]: one["standards"]["lists"] for one in rows}

    return of


def test_a_tag_carries_its_edition_and_a_gap_in_the_map_says_so(served, monkeypatch):
    llm, owasp, nist = served("prompt_injection")["prompt_injection"]
    assert (llm["edition"], llm["tags"][0]["label"], llm["tags"][0]["assigned"]) == ("2026", "LLM01 (2026)", standards.BY_A_RULE)
    assert (owasp["edition"], owasp["tags"][0]["id"], owasp["tags"][0]["title"]) == ("2026", "ASI01", "Agent Goal Hijack")
    assert nist["standing"] == "draft" and not owasp["tags"][0]["checked"]
    assert owasp["tags"][0]["assigned"] == "assigned by a rule, not checked by a person"
    unknown = served("a_type_nobody_mapped")["a_type_nobody_mapped"]
    assert [one["reads"] for one in unknown] == ["not mapped yet"] * 3 and all(one["why"] for one in unknown)

    def broken():
        raise ValueError("moved")

    monkeypatch.setattr(standards, "_maps", broken)
    assert [one["reads"] for one in served()["prompt_injection"]] == ["not known"] * 3


def test_a_core_whose_maps_cannot_tell_the_two_gaps_apart_says_that(monkeypatch):
    from mythos_core.standards_tags import shipped

    first = {held.edition.family: _Older(held) for held in shipped().maps if held.version == 1}
    monkeypatch.setattr(standards, "_maps", lambda: tuple(first[family] for family in standards.FAMILIES))
    assert standards.of_type("prompt_injection")["lists"][0]["reads"] == "mapped"
    assert {(one["reads"], one["why"]) for one in standards.of_type("xss")["lists"]} == {
        (standards.NOT_MAPPED_YET, standards.CANNOT_TELL)}


class _Older:
    """A map as the core before the second form gives it: with no word on a type it does not hold."""

    def __init__(self, held):
        self.edition, self.version, self.by_type, self.sha256 = held.edition, held.version, held.by_type, held.sha256


# ------------------------------------------------------------- these need the core's second maps


def test_findings_of_both_engines_are_tagged_alike_and_stored_ones_are_not_rewritten(served):
    served("achilles.goal_hijack", "prompt_injection", "xss", "achilles.jailbreak")
    stored = list(Finding.objects.order_by("pk").values())
    lists = served()
    assert list(Finding.objects.order_by("pk").values()) == stored
    assert [one["tags"][0]["id"] for one in (lists["achilles.goal_hijack"][1], lists["prompt_injection"][1])] == ["ASI01"] * 2
    assert lists["achilles.goal_hijack"][2]["tags"][0]["title"] == "Securing AI System Components (Secure)"
    assert (lists["xss"][1]["reads"], lists["achilles.jailbreak"][1]["reads"]) == ("fits none", "not mapped yet")


def test_every_type_this_backend_makes_itself_is_decided_on():
    ours = [value for name, value in vars(bom_drift).items()
            if isinstance(value, str) and value.startswith("bom_drift.") and name != "_FINDING_PREFIX"]
    ours += [trace_findings.FINDING + key for key, asked in trace_access.QUESTIONS.items() if asked.finding]
    assert len(ours) == 12
    undecided = {kind for kind in ours for one in standards.of_type(kind)["lists"]
                 if one["why"] in (standards.NOBODY_LOOKED, standards.CANNOT_TELL)}
    assert not undecided, "a type made here waits for a decision in Mythos-Core's maps"


def test_the_mailed_report_names_the_item_beside_the_finding():
    from pentest.models import PentestScan
    from pentest.utils import _render_scan_pdf_bytes_reportlab, render_scan_pdf_bytes
    from tests.pdf_text import read_pdf

    scan = PentestScan(target_url="https://shop.example", engine_response={"findings": [
        {"type": "prompt_injection", "severity": "high", "message": "The made-up desk followed a note."},
        {"type": "xss", "severity": "low", "message": "A made-up echo."}]})
    for made in (render_scan_pdf_bytes(scan), _render_scan_pdf_bytes_reportlab(scan)):
        text = " ".join(" ".join(" ".join(page) for page in read_pdf(made).shown).split())
        assert "LLM01 (2026) Prompt Injection (assigned by a rule, not checked by a person)" in text
        assert "ASI01 (2026) Agent Goal Hijack (assigned by a rule, not checked by a person)" in text
        assert "fits none of its items" in text


@pytest.mark.parametrize("many", [5, 8])
def test_the_designed_report_is_still_made_when_these_lines_reach_a_pages_end(many):
    """The plain report would hide it: a line that broke the designed one read as a report made."""
    pytest.importorskip("weasyprint")
    from pentest.models import PentestScan
    from pentest.report_mythos import render_scan_pdf_bytes_html
    from pentest.utils import _falls_lines

    kinds = ("prompt_injection", "xss", "idor", "vulnerable_component", "secret_leak", "rce", "csrf", "ssrf")
    scan = PentestScan(target_url="https://shop.example", engine_response={"findings": [
        {"type": kind, "severity": "high", "message": "A made-up weakness of the desk, told in one plain sentence."} for kind in kinds[:many]]})
    assert render_scan_pdf_bytes_html(scan, {"falls_lines": _falls_lines}).startswith(b"%PDF")
