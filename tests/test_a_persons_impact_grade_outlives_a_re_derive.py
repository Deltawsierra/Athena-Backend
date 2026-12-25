"""
A gap's impact grade that a person set stays theirs when the register is derived again.

The deriver wrote its own grade over the row on every ingest, so a grade an administrator
had set was gone by the next scan. The row says who set the grade now
(``impact_set_by_person``), keeps the machine's own beside it (``machine_impact``), and
the deriver writes the grade shown only where no person set it. A row from before either
was recorded says neither: null is "not recorded", never "no person set it".
"""

from __future__ import annotations

import pytest
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.test import Client, RequestFactory
from django.urls import reverse
from rest_framework.test import APIClient

from assurance import unknowns
from assurance.chain_registry import register_birth
from assurance.models import Deployment, Evidence, EvidenceClass, Finding, Unknown
from assurance.serializers import UnknownSerializer
from assurance.unknowns import derive_unknowns

pytestmark = pytest.mark.django_db

HIGH, MEDIUM, LOW = Unknown.Impact.HIGH, Unknown.Impact.MEDIUM, Unknown.Impact.LOW


@pytest.fixture
def deployment():
    deployment = Deployment.objects.create(name="payments-agent")
    finding = Finding.objects.create(
        deployment=deployment, fingerprint="fp1", finding_type="prompt_injection",
        title="Prompt injection may be possible", severity="high", status=Finding.Status.OPEN)
    Evidence.objects.create(finding=finding, classification=EvidenceClass.UNKNOWN, source="engine_scan")
    return deployment


@pytest.fixture
def boss():
    User = get_user_model()
    return User.objects.create_user("boss", password="x", role=User.Roles.ADMIN)


@pytest.fixture
def client(boss):
    client = APIClient()
    client.force_authenticate(boss)
    return client


def _gap(deployment):
    """The one gap the finding above leaves open."""
    derive_unknowns(deployment)
    return Unknown.objects.get(source=Unknown.Source.DERIVED)


def _patch(client, gap, **body):
    answer = client.patch(f"/api/assurance/unknowns/{gap.uuid}/", body, format="json")
    assert answer.status_code == 200, answer.content
    return answer.json()


def _grades(gap):
    gap.refresh_from_db()
    return gap.deployment_impact, gap.machine_impact, gap.impact_set_by_person


def test_a_grade_a_person_set_is_kept_across_a_re_derive_with_the_machines_beside_it(deployment, client):
    gap = _gap(deployment)
    assert _grades(gap) == (HIGH, HIGH, False)

    said = _patch(client, gap, deployment_impact="low")
    assert (said["deployment_impact"], said["machine_impact"], said["impact_set_by_person"]) == ("low", "high", True)

    derive_unknowns(deployment)
    assert _grades(gap) == (LOW, HIGH, True)


def test_the_machines_own_grade_keeps_moving_under_a_persons(deployment, client):
    gap = _gap(deployment)
    _patch(client, gap, deployment_impact="low")
    Finding.objects.update(severity="medium")

    [derived] = derive_unknowns(deployment)
    assert (derived.deployment_impact, derived.machine_impact) == (LOW, MEDIUM)
    assert _grades(gap) == (LOW, MEDIUM, True)


def test_a_grade_no_person_set_still_follows_the_machine(deployment, client):
    gap = _gap(deployment)
    said = _patch(client, gap, notes="asked the vendor")
    assert said["impact_set_by_person"] is False
    Finding.objects.update(severity="medium")

    [derived] = derive_unknowns(deployment)
    assert derived.deployment_impact == MEDIUM
    assert _grades(gap) == (MEDIUM, MEDIUM, False)


def test_naming_the_grade_it_already_has_makes_it_a_persons(deployment, client):
    gap = _gap(deployment)
    assert _patch(client, gap, deployment_impact="high")["impact_set_by_person"] is True
    Finding.objects.update(severity="low")
    derive_unknowns(deployment)
    assert _grades(gap)[0] == HIGH


def test_who_set_the_grade_and_the_machines_own_are_not_a_callers_to_write(deployment, client):
    gap = _gap(deployment)
    _patch(client, gap, impact_set_by_person=True, machine_impact="low")
    assert _grades(gap) == (HIGH, HIGH, False)


def test_a_gap_that_closes_and_comes_back_keeps_the_persons_grade(deployment, client):
    gap = _gap(deployment)
    _patch(client, gap, deployment_impact="low")
    Finding.objects.update(status=Finding.Status.CLOSED)
    derive_unknowns(deployment)
    gap.refresh_from_db()
    assert gap.status == Unknown.Status.RESOLVED and gap.auto_resolved

    Finding.objects.update(status=Finding.Status.OPEN)
    derive_unknowns(deployment)
    assert _grades(gap) == (LOW, HIGH, True)
    assert gap.status == Unknown.Status.OPEN


def test_an_old_row_says_neither_is_recorded_until_the_register_is_derived_again(deployment, client):
    gap = _gap(deployment)
    # As the migration leaves a row that was there before it.
    Unknown.objects.update(machine_impact=None, impact_set_by_person=None, deployment_impact=LOW)
    said = client.get(f"/api/assurance/unknowns/{gap.uuid}/").json()
    assert (said["deployment_impact"], said["machine_impact"], said["impact_set_by_person"]) == ("low", None, None)

    # Nothing says a person set it, so the machine's grade is taken, as it always was.
    derive_unknowns(deployment)
    assert _grades(gap) == (HIGH, HIGH, False)


def test_a_grade_set_while_the_register_is_being_derived_is_kept(deployment, monkeypatch):
    gap = _gap(deployment)
    Finding.objects.update(severity="medium")
    write = unknowns.in_short_writes

    def once_a_person_set_it(rows, *args, **kwargs):
        Unknown.objects.filter(pk=gap.pk).update(deployment_impact=LOW, impact_set_by_person=True)
        write(rows, *args, **kwargs)

    monkeypatch.setattr(unknowns, "in_short_writes", once_a_person_set_it)
    [derived] = derive_unknowns(deployment)
    assert (derived.deployment_impact, derived.impact_set_by_person) == (LOW, True)
    assert _grades(gap) == (LOW, MEDIUM, True)


def test_an_edit_of_something_else_does_not_put_back_the_grade_it_read(deployment):
    gap = _gap(deployment)
    stale = Unknown.objects.get(pk=gap.pk)
    Unknown.objects.filter(pk=gap.pk).update(deployment_impact=LOW, impact_set_by_person=True)

    edit = UnknownSerializer(stale, data={"notes": "asked the vendor"}, partial=True)
    edit.is_valid(raise_exception=True)
    edit.save()
    assert _grades(gap) == (LOW, HIGH, True)
    assert gap.notes == "asked the vendor"


def _saved_in_the_admin(site, gap, **changes):
    """The admin's own change page, sent back as a browser sends it."""
    url = reverse("admin:assurance_unknown_change", args=[gap.pk])
    form = site.get(url).context["adminform"].form
    sent = {}
    for name in form.fields:
        value = changes.get(name, form[name].value())
        if name in ("first_seen", "last_seen"):
            sent[f"{name}_0"], sent[f"{name}_1"] = f"{value:%Y-%m-%d}", f"{value:%H:%M:%S}"
        elif value not in (None, False):
            sent[name] = value
    answer = site.post(url, sent)
    assert answer.status_code == 302, answer.context["adminform"].form.errors


def test_a_grade_set_in_the_admin_is_a_persons_and_another_edit_there_is_not(deployment, client):
    gap = _gap(deployment)
    root = get_user_model().objects.create_superuser("root", password="x")
    site = Client()
    site.force_login(root)

    _saved_in_the_admin(site, gap, notes="asked the vendor")
    assert _grades(gap) == (HIGH, HIGH, False)
    assert gap.notes == "asked the vendor"

    _saved_in_the_admin(site, gap, deployment_impact="low")
    assert _grades(gap) == (LOW, HIGH, True)
    derive_unknowns(deployment)
    assert _grades(gap) == (LOW, HIGH, True)


def test_a_gap_a_person_raises_in_the_admin_has_a_persons_grade(deployment, boss):
    page = admin.site._registry[Unknown]
    request = RequestFactory().post("/")
    request.user = boss
    raised = Unknown(deployment=deployment, fingerprint="by-hand", question="Who owns the key?",
                     source=Unknown.Source.MANUAL)
    page.save_model(request, raised, page.get_form(request)(instance=raised), change=False)
    assert _grades(raised) == (MEDIUM, None, True)


def test_a_chain_born_again_twice_keeps_the_grade_a_person_gave_the_first(deployment, client):
    register_birth(deployment, chain="engine", birth_id="birth-1", born_at="2026-01-01T00:00:00Z")
    assert register_birth(deployment, chain="engine", birth_id="birth-2", born_at="2026-02-01T00:00:00Z")["status"] == "rebirth"
    gap = Unknown.objects.get(source=Unknown.Source.CHAIN)
    assert _grades(gap) == (HIGH, HIGH, False)
    _patch(client, gap, deployment_impact="low")
    register_birth(deployment, chain="engine", birth_id="birth-3", born_at="2026-03-01T00:00:00Z")
    assert _grades(gap) == (LOW, HIGH, True)


def test_the_bundle_says_whose_grade_it_carries(deployment, client):
    from assurance.bundle import _unknown_rows

    gap = _gap(deployment)
    _patch(client, gap, deployment_impact="low")
    [row] = _unknown_rows(deployment)
    assert (row["impact"], row["machine_impact"], row["impact_set_by_person"]) == ("low", "high", True)
