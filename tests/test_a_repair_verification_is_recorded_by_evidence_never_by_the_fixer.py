"""A repair verification is recorded by the engine's evidence, never by the fixer (owner, 1 Dec).

``POST /api/assurance/findings/<uuid>/repair-verifications/`` records one property of a
finding's repair (:func:`assurance.repair_states.record_verification`, which had no
route). The owner's rules, each held here:

- the engine's service records a verification from its retest evidence, through the
  credential the closure-evidence route already takes: the attack retest AND the
  legitimate-work control are both carried, and both checked;
- an admin records only ``not_applicable`` and ``compensating_control``, each with a
  reason, and never ``verified``: no retest result, no root fix;
- nobody verifies their own fix: the recorder is never the finding's assignee nor anyone
  the remediation trail records moving it to resolved; when that cannot be known, the
  route refuses;
- a finding's properties come from its repair contract: a property the current
  contract does not name is refused.

Every refusal has its own code and a plain sentence, and records nothing.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import repair_contract
from assurance import repair_states as rs
from assurance.models import Deployment, Finding, RemediationEvent, RepairVerification
from assurance.remediation import apply_transition, assign
from tests.repair_contracts import BEHAVIOURS, EFFECT, agree

pytestmark = pytest.mark.django_db

User = get_user_model()

SERVICE_CREDENTIAL = "closure-evidence-engine-service-test-only-0000"
SERVICE_ACCOUNT = "closure-engine"
PROPERTIES = ("confidentiality", "integrity")


@pytest.fixture(autouse=True)
def service(settings):
    settings.CLOSURE_EVIDENCE_SERVICE_TOKEN = SERVICE_CREDENTIAL
    settings.CLOSURE_EVIDENCE_SERVICE_USER = SERVICE_ACCOUNT
    account = User.objects.create_user(username=SERVICE_ACCOUNT, role=User.Roles.VIEWER)
    account.set_unusable_password()
    account.save()
    return account


def _user(role="admin"):
    return User.objects.create_user(username=f"{role}{User.objects.count()}", password="x", role=role)


def _finding(properties=PROPERTIES, contract=True):
    dep = Deployment.objects.create(name=f"d{Deployment.objects.count()}", owner=_user())
    finding = Finding.objects.create(
        deployment=dep, fingerprint=f"fp{Finding.objects.count()}", finding_type="sql_injection", title="SQLi",
        severity="critical", retest_required=False,
    )
    if contract:
        agree(finding, properties=properties)
    return finding


def _url(finding):
    return f"/api/assurance/findings/{finding.uuid}/repair-verifications/"


def _engine():
    client = APIClient()
    client.credentials(HTTP_X_CLOSURE_EVIDENCE_TOKEN=SERVICE_CREDENTIAL)
    return client


def _as(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _evidence(**overrides):
    body = {"property": "confidentiality", "kind": rs.ROOT_FIX, "attack_retest": rs.ATTACK_FAILED,
            "legitimate_control": rs.CONTROL_SUCCEEDED}
    body.update(overrides)
    return {k: v for k, v in body.items() if v is not None}


def _admin_body(**overrides):
    body = {"property": "integrity", "kind": rs.NOT_APPLICABLE, "reason": "the endpoint was removed"}
    body.update(overrides)
    return {k: v for k, v in body.items() if v is not None}


def _refused(answer, code, status):
    assert answer.status_code == status, answer.content
    body = answer.json()
    assert body["code"] == code
    assert isinstance(body["detail"], str) and body["detail"].endswith(".") and len(body["detail"]) > 20
    assert "!" not in body["detail"]
    assert body["recorded"] is False
    assert RepairVerification.objects.count() == 0
    return body


def _resolved_by(finding, actor):
    for state in ("triaged", "in_progress", "in_review", "resolved"):
        apply_transition(finding, state, actor=actor)


# --------------------------------------------------------------- the engine's evidence


def test_the_engine_records_a_root_fix_from_its_retest_and_the_finding_reads_verified(service):
    finding = _finding(properties=("confidentiality",))

    answer = _engine().post(_url(finding), _evidence(), format="json")

    assert answer.status_code == 201, answer.content
    row = RepairVerification.objects.get()
    assert (row.property, row.kind, row.attack_retest, row.legitimate_control) == (
        "confidentiality", rs.ROOT_FIX, rs.ATTACK_FAILED, rs.CONTROL_SUCCEEDED
    )
    assert row.recorded_by == service
    body = answer.json()
    assert body["recorded"] is True and body["ref"] == str(row.uuid)
    assert body["recorded_as"] == "engine_service"
    assert body["repair"]["state"] == rs.VERIFIED_WITHIN_SCOPE


@pytest.mark.parametrize(("attack", "control", "state"), [
    (rs.ATTACK_FAILED, rs.CONTROL_FAILED, rs.INCOMPLETE),
    (rs.ATTACK_SUCCEEDED, rs.CONTROL_SUCCEEDED, rs.INCOMPLETE),
    (rs.INCONCLUSIVE, rs.CONTROL_SUCCEEDED, rs.REPAIRED_PENDING_VERIFICATION),
])
def test_both_halves_are_read_a_failed_control_or_a_working_attack_is_not_verified(attack, control, state):
    finding = _finding(properties=("confidentiality",))

    answer = _engine().post(_url(finding), _evidence(attack_retest=attack, legitimate_control=control), format="json")

    assert answer.status_code == 201, answer.content
    assert answer.json()["repair"]["state"] == state


@pytest.mark.parametrize("overrides", [
    {"attack_retest": None},
    {"legitimate_control": None},
    {"attack_retest": rs.NOT_RUN},
    {"legitimate_control": rs.CONTROL_MISSING},
], ids=["no-attack-retest", "no-control", "attack-not-run", "control-missing"])
def test_the_engine_must_carry_both_the_attack_retest_and_the_control(overrides):
    finding = _finding()

    _refused(_engine().post(_url(finding), _evidence(**overrides), format="json"), "retest_not_carried", 400)


def test_a_result_neither_half_knows_is_refused_by_name():
    finding = _finding()

    body = _refused(_engine().post(_url(finding), _evidence(attack_retest="passed"), format="json"),
                    "invalid_field", 400)
    assert "attack_retest" in body["errors"]


def test_the_engine_does_not_record_not_applicable():
    finding = _finding()

    _refused(_engine().post(_url(finding), _evidence(kind=rs.NOT_APPLICABLE, attack_retest=rs.NOT_RUN,
                                                     legitimate_control=rs.CONTROL_MISSING, reason="r"),
                            format="json"), "engine_kind_not_allowed", 400)


def test_the_engine_names_a_finding_by_its_uuid_and_an_unknown_one_is_not_found():
    _finding()
    answer = _engine().post("/api/assurance/findings/00000000-0000-4000-8000-000000000000/repair-verifications/",
                            _evidence(), format="json")
    _refused(answer, "no_such_finding", 404)


# --------------------------------------------------------------- an admin's record


@pytest.mark.parametrize("kind", [rs.NOT_APPLICABLE, rs.COMPENSATING_CONTROL])
def test_an_admin_records_not_applicable_or_a_compensating_control_with_a_reason(kind):
    finding = _finding()
    admin = _user()

    answer = _as(admin).post(_url(finding), _admin_body(kind=kind), format="json")

    assert answer.status_code == 201, answer.content
    row = RepairVerification.objects.get()
    assert (row.kind, row.attack_retest, row.legitimate_control, row.recorded_by) == (
        kind, rs.NOT_RUN, rs.CONTROL_MISSING, admin
    )
    assert row.reason == "the endpoint was removed"
    assert answer.json()["recorded_as"] == "admin"


def test_an_admin_never_records_a_root_fix():
    finding = _finding()

    _refused(_as(_user()).post(_url(finding), _admin_body(kind=rs.ROOT_FIX), format="json"),
             "admin_cannot_verify", 403)


@pytest.mark.parametrize("field", ["attack_retest", "legitimate_control"])
def test_an_admin_never_types_in_a_retest_result(field):
    finding = _finding()
    value = rs.ATTACK_FAILED if field == "attack_retest" else rs.CONTROL_SUCCEEDED

    _refused(_as(_user()).post(_url(finding), _admin_body(kind=rs.COMPENSATING_CONTROL, **{field: value}),
                               format="json"), "admin_records_no_retest", 403)


@pytest.mark.parametrize("kind", [rs.NOT_APPLICABLE, rs.COMPENSATING_CONTROL])
@pytest.mark.parametrize("reason", [None, "", "   "], ids=["absent", "empty", "blank"])
def test_an_admin_s_record_needs_a_reason(kind, reason):
    finding = _finding()

    _refused(_as(_user()).post(_url(finding), _admin_body(kind=kind, reason=reason), format="json"),
             "reason_required", 400)


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_an_operator_who_is_not_an_admin_records_nothing(role):
    finding = _finding()

    _refused(_as(_user(role)).post(_url(finding), _admin_body(), format="json"), "not_permitted", 403)


def test_the_service_account_signed_in_as_itself_is_not_the_service(service):
    finding = _finding()

    _refused(_as(service).post(_url(finding), _evidence(), format="json"), "not_permitted", 403)


def test_no_credential_is_unauthenticated():
    finding = _finding()

    answer = APIClient().post(_url(finding), _evidence(), format="json")

    assert answer.status_code == 401
    assert RepairVerification.objects.count() == 0


# --------------------------------------------------------------- nobody verifies their own fix


def test_the_assignee_cannot_record_for_their_own_finding():
    finding = _finding()
    admin = _user()
    assign(finding, admin, actor=_user())

    _refused(_as(admin).post(_url(finding), _admin_body(), format="json"), "own_fix", 403)


def test_whoever_moved_it_to_resolved_cannot_record_even_after_it_moved_back():
    finding = _finding()
    resolver = _user()
    _resolved_by(finding, resolver)
    apply_transition(finding, "in_progress", actor=_user())

    _refused(_as(resolver).post(_url(finding), _admin_body(), format="json"), "own_fix", 403)


def test_someone_else_may_record_for_a_finding_another_person_fixed():
    finding = _finding()
    fixer = _user()
    assign(finding, fixer, actor=fixer)
    _resolved_by(finding, fixer)

    answer = _as(_user()).post(_url(finding), _admin_body(), format="json")

    assert answer.status_code == 201, answer.content


def test_the_engine_s_account_is_held_to_the_same_rule(service):
    finding = _finding()
    assign(finding, service, actor=_user())

    _refused(_engine().post(_url(finding), _evidence(), format="json"), "own_fix", 403)


def test_a_resolve_nobody_can_be_named_for_is_refused():
    finding = _finding()
    resolver = _user()
    _resolved_by(finding, resolver)
    resolver.delete()  # the trail keeps the move; its actor is no longer attributable

    _refused(_as(_user()).post(_url(finding), _admin_body(), format="json"), "fixer_unknown", 409)


def test_a_finding_that_reads_resolved_with_no_recorded_move_is_refused():
    finding = _finding()
    Finding.objects.filter(pk=finding.pk).update(remediation_state="resolved")
    assert not RemediationEvent.objects.filter(finding=finding).exists()

    _refused(_as(_user()).post(_url(finding), _admin_body(), format="json"), "fixer_unknown", 409)


def test_the_engine_records_where_no_recorded_move_names_who_resolved_it():
    """fixer_unknown refuses an admin's record only: the engine's service is no person and
    carries the retest itself, the independent evidence the rule protects."""
    finding = _finding(properties=("confidentiality",))
    Finding.objects.filter(pk=finding.pk).update(remediation_state="resolved")
    assert not RemediationEvent.objects.filter(finding=finding).exists()

    answer = _engine().post(_url(finding), _evidence(), format="json")

    assert answer.status_code == 201, answer.content
    assert answer.json()["repair"]["state"] == rs.VERIFIED_WITHIN_SCOPE


def test_the_engine_records_where_the_resolving_actor_is_no_longer_attributable():
    finding = _finding(properties=("confidentiality",))
    resolver = _user()
    _resolved_by(finding, resolver)
    resolver.delete()

    answer = _engine().post(_url(finding), _evidence(), format="json")

    assert answer.status_code == 201, answer.content
    assert answer.json()["repair"]["state"] == rs.VERIFIED_WITHIN_SCOPE
    assert RepairVerification.objects.get().recorded_by.username == SERVICE_ACCOUNT


# --------------------------------------------------------------- properties come from the contract


def test_a_finding_with_no_repair_contract_names_no_property():
    finding = _finding(contract=False)

    _refused(_engine().post(_url(finding), _evidence(), format="json"), "no_repair_contract", 409)


def test_a_contract_that_names_no_property_takes_no_verification():
    finding = _finding(properties=())

    _refused(_engine().post(_url(finding), _evidence(), format="json"), "contract_names_no_property", 409)


def test_a_property_the_current_contract_does_not_name_is_refused():
    finding = _finding(properties=("confidentiality", "availability"))
    agree(finding, properties=("integrity",))  # version 2 is current: confidentiality is no longer named

    _refused(_engine().post(_url(finding), _evidence(property="confidentiality"), format="json"),
             "property_not_in_contract", 409)
    _refused(_as(_user()).post(_url(finding), _admin_body(property="availability"), format="json"),
             "property_not_in_contract", 409)


def test_a_field_nobody_defined_is_refused_by_name():
    finding = _finding()

    body = _refused(_engine().post(_url(finding), _evidence(verified=True), format="json"), "unknown_field", 400)
    assert body["errors"] == {"verified": "unknown field"}


def test_a_body_that_is_not_an_object_is_refused():
    finding = _finding()

    _refused(_engine().post(_url(finding), [_evidence()], format="json"), "not_an_object", 400)


def test_every_refusal_code_is_distinct_and_has_a_sentence():
    codes = list(rs.REFUSALS)
    assert len(codes) == len(set(codes))
    for code, (status, sentence) in rs.REFUSALS.items():
        assert status in (400, 403, 404, 409), code
        assert sentence.endswith(".") and "!" not in sentence, code


# --------------------------------------------------------------- the contract names its properties


def test_a_contract_agreed_through_its_route_names_its_properties_and_serves_them():
    finding = _finding(contract=False)
    admin = _user()

    answer = _as(admin).post(
        f"/api/assurance/findings/{finding.uuid}/repair-contracts/",
        {"prohibited_effect": EFFECT, "preserved_behaviours": list(BEHAVIOURS), "properties": ["confidentiality"]},
        format="json",
    )

    assert answer.status_code == 201, answer.content
    assert answer.json()["properties"] == ["confidentiality"]
    assert _engine().post(_url(finding), _evidence(), format="json").status_code == 201


@pytest.mark.parametrize("properties", [["Confidentiality"], ["a b"], ["x", "x"], "confidentiality", [""]])
def test_a_contract_s_property_is_a_name_named_once(properties):
    with pytest.raises(repair_contract.ContractRefused) as refused:
        repair_contract.validate(EFFECT, list(BEHAVIOURS), properties)
    assert any(key.startswith("properties") for key in refused.value.errors)


def test_a_contract_that_names_no_property_keeps_the_digest_it_always_had():
    finding = _finding(contract=False)
    contract = agree(finding)

    from assurance.closure_evidence import canonical_digest

    assert contract.content_digest == canonical_digest({
        "finding_ref": str(finding.uuid), "version": 1, "prohibited_effect": EFFECT,
        "preserved_behaviours": list(BEHAVIOURS),
    })
    named = agree(finding, properties=("confidentiality",))
    assert named.content_digest == canonical_digest({
        "finding_ref": str(finding.uuid), "version": 2, "prohibited_effect": EFFECT,
        "preserved_behaviours": list(BEHAVIOURS), "properties": ["confidentiality"],
    })


def test_the_route_is_not_a_stop():
    from safety.stops import STOP_ROUTES

    assert "finding-repair-verifications" not in STOP_ROUTES
