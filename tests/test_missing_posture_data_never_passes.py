"""Posture data that is missing never reads as a pass.

A posture check passed on what it could not read: a list that was null, or absent beside
the flag that says a scan was run, was read as an empty one; a row that is not an object
was dropped; and a row without the field the check judges (a security group with no
ingress range, a bucket that does not say whether it is public) counted as one with
nothing wrong. Each now reads ``unknown`` and says how many rows were not judged; a gap
seen on another row stays a gap, with the same count beside it.

Every check of every domain is held here. Nothing is on the wire. SYNTHETIC.
"""

from __future__ import annotations

import copy

import pytest

from assurance.models import EvidenceClass
from assurance.posture.base import STATUS_GAP, STATUS_PASS, STATUS_UNKNOWN
from tests.test_a_posture_answer_that_is_part_of_the_whole_never_passes import DOMAINS, WHOLE, _Answer, _read
from tests.test_posture import CLOUD_FIXTURE, REPO_FIXTURE, SECRETS_FIXTURE, FixtureFetcher, _by_check

#: Each check that judges the rows of a list: the read it is of, the list, a row that is a
#: gap, and what makes the row that passes one the check cannot judge.
JUDGED = {
    "cloud_unrestricted_ingress": ("cloud", "network", "security_groups", {"ingress_cidr": "::/0"}, [
        {"ingress_cidr": ...}, {"ingress_cidr": None}, {"ingress_cidr": ["0.0.0.0/0"]}, {"ingress_cidr": "any"}]),
    "cloud_network_reachability": ("cloud", "network", "probes", {"measured": True, "reachable": True}, [
        {"reachable": ...}, {"reachable": None}, {"measured": ...}, {"measured": False}]),
    "cloud_iam_wildcard": ("cloud", "iam", "principals", {"wildcard_actions": True}, [
        {"wildcard_actions": ...}, {"wildcard_actions": None}, {"wildcard_actions": ""}]),
    "cloud_iam_admin_sprawl": ("cloud", "iam", "principals", {"admin": True}, [{"admin": ...}, {"admin": None}]),
    "cloud_storage_public": ("cloud", "storage", "buckets", {"public": True}, [{"public": ...}, {"public": None}]),
    "cloud_storage_encryption": ("cloud", "storage", "buckets", {"encrypted": False}, [
        {"encrypted": ...}, {"encrypted": None}, {"encrypted": "false"}]),
    "secrets_tls_validity": ("secrets", "tls", "certificates", {"measured": True, "valid": False}, [
        {"valid": ...}, {"valid": None}, {"measured": ...}]),
    "secrets_tls_expiry": ("secrets", "tls", "certificates", {"measured": True, "days_to_expiry": 5}, [
        {"days_to_expiry": ...}, {"days_to_expiry": None}, {"days_to_expiry": "5"}, {"measured": ...}]),
    "secrets_kms_rotation": ("secrets", "kms", "keys", {"rotation_enabled": False}, [
        {"rotation_enabled": ...}, {"rotation_enabled": None}, {"rotation_enabled": "off"}]),
    "secrets_store_hygiene": ("secrets", "secret_store", "secrets", {"last_rotated_days": 200}, [
        {"last_rotated_days": ...}, {"last_rotated_days": None}, {"last_rotated_days": "200"}, {"last_rotated_days": -1}]),
    "secrets_unmanaged_secrets": ("secrets", "secret_store", "secrets", {"managed": False}, [
        {"managed": ...}, {"managed": None}, {"managed": "no"}]),
    "secrets_encryption_at_rest": ("secrets", "encryption_at_rest", "stores", {"encrypted": False}, [
        {"encrypted": ...}, {"encrypted": None}, {"encrypted": 0}]),
    "repo_branch_protection": ("repo", "branch_protection", "branches", {"default": True, "protected": False}, [
        {"protected": ...}, {"protected": None}, {"default": ...}, {"default": None}]),
    "repo_required_reviews": ("repo", "branch_protection", "branches", {"default": True, "required_reviews": 0}, [
        {"required_reviews": ...}, {"required_reviews": None}, {"required_reviews": True}, {"default": ...}]),
    "repo_runner_exposure": ("repo", "cicd", "runners", {"self_hosted": True, "public_repo": True}, [
        {"self_hosted": ...}, {"self_hosted": True}, {"self_hosted": True, "public_repo": None}]),
    "repo_workflow_permissions": ("repo", "cicd", "workflows", {"token_permissions": "write-all"}, [
        {"token_permissions": ...}, {"token_permissions": None}, {"token_permissions": " "}]),
}
#: Each check for which a row in the list IS the gap: the read, the list, and the flag that
#: must say the list means something, where there is one.
LISTED = {
    "cloud_public_exposure": ("cloud", "public_exposure", "public_endpoints", None),
    "cloud_drift": ("cloud", "drift", "drifted_resources", "baseline_present"),
    "secrets_committed_indicators": ("secrets", "committed_secrets", "indicators", None),
    "repo_dependency_risk": ("repo", "dependencies", "vulnerable", "assessed"),
    "repo_iac_misconfig": ("repo", "iac", "misconfigurations", "assessed"),
    "repo_embedded_secrets": ("repo", "embedded_secrets", "indicators", None),
    "repo_drift": ("repo", "repo_drift", "drifted", "baseline_present"),
}
EVERY = {**{k: v[:3] for k, v in JUDGED.items()}, **{k: v[:3] for k, v in LISTED.items()}}
#: A row that is not an object.
NOT_ROWS = [None, "a name", 7, ["nested"], True]


def _answer(check, rows=..., **also):
    """The finding of ``check`` when its read answers with ``rows`` under its list; ``None``
    leaves the list out."""
    domain, resource, key = EVERY[check]
    body = {**copy.deepcopy(WHOLE[domain][resource]), "complete": True}
    body.update(also)
    if rows is None:
        del body[key]
    elif rows is not ...:
        body[key] = rows
    findings, _ = _read(domain, resource, _Answer(body))
    return findings[check]


def _good(check):
    """The row on which ``check`` passes."""
    domain, resource, key = EVERY[check]
    return copy.deepcopy(WHOLE[domain][resource][key][0])


def _with(row, change):
    """``row`` with the fields of ``change``; one that is ``...`` is left out."""
    return {k: v for k, v in {**row, **change}.items() if v is not ...}


def _unknown(finding, *said):
    assert finding["status"] == STATUS_UNKNOWN, finding["detail"]
    assert finding["evidence_class"] == EvidenceClass.NOT_DOCUMENTED.value
    for text in said:
        assert text in finding["detail"], finding["detail"]


def test_every_check_of_every_domain_is_held_here():
    checks = [check.key for build in DOMAINS.values() for check in build().CHECKS]
    assert sorted(checks) == sorted(EVERY) and len(checks) == 23
    for check in checks:
        assert _answer(check)["status"] == STATUS_PASS, check


# ------------------------------------------------------- a list that is not there


@pytest.mark.parametrize("check", EVERY)
def test_a_list_that_is_absent_null_or_no_list_is_unknown(check):
    _unknown(_answer(check, None))
    domain, resource, key = EVERY[check]
    findings, _ = _read(domain, resource, _Answer({**WHOLE[domain][resource], key: None}))
    _unknown(findings[check], "its list is null")
    for value in ("", 0, False, {}, "none", 3):
        _unknown(_answer(check, value), "its list is not a list")


@pytest.mark.parametrize("check", EVERY)
def test_a_later_page_without_the_list_is_unknown(check):
    """The list may be on the pages that were read whole and missing from one that was."""
    domain, resource, key = EVERY[check]
    whole = WHOLE[domain][resource]
    another = {**whole, key: [{**row, "name": "of the second page"} for row in whole[key]]}
    for page in ({k: v for k, v in whole.items() if k != key}, {**whole, key: None}):
        findings, _ = _read(domain, resource, _Answer({**whole, "NextToken": "t-2"}), _Answer(page))
        _unknown(findings[check], "1 of the pages read held no such list", "no gap was seen on the rest")
        findings, _ = _read(domain, resource, _Answer({**page, "NextToken": "t-2"}), _Answer(whole))
        _unknown(findings[check], "1 of the pages read held no such list")
    findings, _ = _read(domain, resource, _Answer({**whole, "NextToken": "t-2"}), _Answer(another))
    assert findings[check]["status"] == STATUS_PASS


# ------------------------------------------------------- a row that cannot be judged


@pytest.mark.parametrize("check", JUDGED)
def test_a_row_that_is_not_an_object_is_counted_and_never_passes(check):
    for row in NOT_ROWS:
        _unknown(_answer(check, [_good(check), row]), "1 of 2 rows could not be read; no gap was seen on the rest")
    _unknown(_answer(check, NOT_ROWS), "5 of 5 rows could not be read")


@pytest.mark.parametrize("check, change", [(check, change) for check, held in JUDGED.items() for change in held[4]])
def test_a_row_without_the_field_that_is_judged_is_counted_and_never_passes(check, change):
    blind = _with(_good(check), change)
    why = "carried no measured result" if "measured" in change else (
        "did not hold the field that is judged" if ... in change.values() or check == "repo_runner_exposure" and
        "public_repo" not in change else "could not be read")
    _unknown(_answer(check, [blind]), f"1 of 1 rows {why}")
    _unknown(_answer(check, [_good(check), blind, blind]), f"2 of 3 rows {why}; no gap was seen on the rest")


@pytest.mark.parametrize("check", JUDGED)
def test_a_gap_that_was_seen_stays_a_gap_and_says_what_was_not_judged(check):
    gap, blind = _with(_good(check), JUDGED[check][3]), _with(_good(check), JUDGED[check][4][0])
    seen = _answer(check, [gap])
    assert seen["status"] == STATUS_GAP and "could not be read" not in seen["detail"]
    beside = _answer(check, [gap, blind, None])
    assert (beside["status"], beside["evidence_class"]) == (STATUS_GAP, seen["evidence_class"])
    assert beside["detail"] == f"{seen['detail']}; 1 of 3 rows could not be read and 1 of 3 rows did not hold the field that is judged"


def test_rows_not_judged_for_two_reasons_are_counted_apart():
    good = _good("cloud_network_reachability")
    finding = _answer("cloud_network_reachability", [good, None, _with(good, {"measured": ...})])
    _unknown(finding, "1 of 3 rows carried no measured result and 1 of 3 rows could not be read; no gap was seen")


def test_the_security_group_that_does_not_say_what_it_lets_in_reads_unknown():
    groups = [{"name": "sg-1", "ingress_cidr": "10.0.0.0/8"}, {"name": "sg-2"}]
    _unknown(_answer("cloud_unrestricted_ingress", groups),
             "1 of 2 rows did not hold the field that is judged; no gap was seen on the rest")


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "0:0:0:0:0:0:0:0/0", "1.2.3.4/0"])
def test_a_range_of_every_address_is_open_however_it_is_spelled(value):
    assert _answer("cloud_unrestricted_ingress", [{"name": "sg-1", "ingress_cidr": value}])["status"] == STATUS_GAP


# ------------------------------------------------------- a list whose rows are the gap


@pytest.mark.parametrize("check", LISTED)
def test_a_listed_row_is_a_gap_whatever_is_in_it_and_an_unreadable_one_is_said(check):
    named = _answer(check, [{"name": "one"}])
    assert named["status"] == STATUS_GAP and "could not be read" not in named["detail"]
    both = _answer(check, [{"name": "one"}, None])
    assert both["status"] == STATUS_GAP and both["detail"].startswith("2 ")
    assert both["detail"].endswith("; 1 of 2 rows could not be read")


@pytest.mark.parametrize("check", [check for check, held in LISTED.items() if held[3]])
def test_a_flag_that_says_neither_yes_nor_no_never_lets_an_empty_list_pass(check):
    flag = LISTED[check][3]
    for value in ("perhaps", 2, {"ok": True}, [1]):
        _unknown(_answer(check, **{flag: value}), "the answer does not say whether")
    for value in ("perhaps", 2, {"ok": True}, [1], "false"):
        assert _answer(check, [{"name": "one"}], **{flag: value})["status"] == STATUS_GAP, "a gap that was listed is lost"
    for value in (False, None, "", 0, "false"):
        _unknown(_answer(check, **{flag: value}))
    assert _answer(check, **{flag: "true"})["status"] == STATUS_PASS


@pytest.mark.parametrize("check", [check for check, held in LISTED.items() if held[3]])
def test_a_list_that_its_flag_contradicts_is_a_gap_and_the_contradiction_is_said(check):
    """The list is the evidence. A scan said not to have run, beside the vulnerabilities it
    found, read unknown and showed none of them."""
    flag, plain = LISTED[check][3], _answer(check, [{"name": "one"}])
    for value in (False, "false"):
        finding = _answer(check, [{"name": "one"}], **{flag: value})
        assert (finding["status"], finding["evidence_class"]) == (STATUS_GAP, plain["evidence_class"]), finding["detail"]
        assert finding["detail"].startswith(f"{plain['detail']}; the same answer says that "), finding["detail"]
        _unknown(_answer(check, [], **{flag: value}))
    for value in (None, "", 0, "perhaps"):
        finding = _answer(check, [{"name": "one"}], **{flag: value})
        assert finding["status"] == STATUS_GAP
        assert finding["detail"].startswith(f"{plain['detail']}; the answer does not say whether "), finding["detail"]
    domain, resource, key = EVERY[check]
    findings, _ = _read(domain, resource, _Answer({key: [{"name": "one"}]}))
    assert findings[check]["status"] == STATUS_GAP and "the answer does not say whether " in findings[check]["detail"]
    findings, _ = _read(domain, resource, _Answer({key: []}))
    _unknown(findings[check])


def test_the_scan_that_says_it_did_not_run_and_lists_what_it_found():
    finding = _answer("repo_dependency_risk", [{"package": "p"}, None], assessed=False)
    assert finding["status"] == STATUS_GAP
    assert finding["detail"] == (
        "2 dependency/dependencies carry known vulnerabilities; 1 of 2 rows could not be read; the same answer says "
        "that dependencies have not been scanned for known vulnerabilities"
    )


# ------------------------------------------------------- what does not change


@pytest.mark.parametrize("check", LISTED)
def test_an_empty_list_that_was_read_still_passes(check):
    assert _answer(check, [])["status"] == STATUS_PASS


@pytest.mark.parametrize("domain, recorded, counts, beside", [
    ("cloud", CLOUD_FIXTURE, (2, 5, 1), {"cloud_iam_wildcard", "cloud_iam_admin_sprawl"}),
    ("secrets", SECRETS_FIXTURE, (1, 5, 1), set()),
    ("repo", REPO_FIXTURE, (2, 5, 1), set()),
])
def test_the_recorded_examples_keep_every_status(domain, recorded, counts, beside):
    """Two principals of the cloud example each leave out one of the two judged fields, and
    the gap seen on the other now says so."""
    report = DOMAINS[domain]().assess(fetcher=FixtureFetcher(recorded))
    summary = report["summary"]
    assert (summary["pass"], summary["gap"], summary["unknown"]) == counts
    said = {key for key, f in _by_check(report).items() if "did not hold the field that is judged" in f["detail"]}
    assert said == beside
