"""A posture answer that is only part of the whole never reads as a pass.

A list API answers a page at a time and marks the answer when there are more. The posture
read took the first page as the whole: one with no open security group and a next-page
mark on it read "no security group was observed open to any address". Now every page is
read where the answer says how to ask for the next (:mod:`assurance.posture.pages`), and an
answer that was not read to the end turns a pass into ``unknown``, saying how much was
read and why no more. A gap seen on the part that was read stays a gap.

Nothing here is on the wire: every answer is made up, in the shape each provider's public
documentation gives its marks. SYNTHETIC.
"""

from __future__ import annotations

import copy

import pytest
from requests.structures import CaseInsensitiveDict

from assurance.connectors.base import LOOK_MAX_PAGES
from assurance.models import EvidenceClass
from assurance.posture import CloudPosture, RepoPosture, SecretsPosture
from assurance.posture.base import STATUS_GAP, STATUS_PASS, STATUS_UNKNOWN
from tests.test_posture import (
    CLOUD_FIXTURE,
    REPO_FIXTURE,
    SECRETS_FIXTURE,
    FixtureFetcher,
    _by_check,
    _configured_cloud,
    _configured_repo,
    _configured_secrets,
)

#: Every resource a posture domain reads, with an answer on which each of its checks passes.
WHOLE = {
    "cloud": {
        "public_exposure": {"public_endpoints": []},
        "network": {
            "security_groups": [{"name": "sg-1", "ingress_cidr": "10.0.0.0/8"}],
            "probes": [{"target": "db:5432", "reachable": False, "measured": True}],
        },
        "iam": {"principals": [{"name": "svc", "wildcard_actions": False, "admin": False}]},
        "storage": {"buckets": [{"name": "assets", "public": False, "encrypted": True}]},
        "drift": {"baseline_present": True, "drifted_resources": []},
    },
    "secrets": {
        "tls": {"certificates": [{"host": "api", "valid": True, "days_to_expiry": 90, "measured": True}]},
        "kms": {"keys": [{"id": "k1", "rotation_enabled": True}]},
        "secret_store": {"secrets": [{"name": "db", "last_rotated_days": 3, "managed": True}]},
        "committed_secrets": {"indicators": []},
        "encryption_at_rest": {"stores": [{"name": "orders", "encrypted": True}]},
    },
    "repo": {
        "branch_protection": {
            "branches": [{"name": "main", "default": True, "protected": True, "required_reviews": 1}]
        },
        "cicd": {
            "runners": [{"name": "r1", "self_hosted": False}],
            "workflows": [{"name": "deploy", "token_permissions": "read"}],
        },
        "dependencies": {"assessed": True, "vulnerable": []},
        "iac": {"assessed": True, "misconfigurations": []},
        "embedded_secrets": {"indicators": []},
        "repo_drift": {"baseline_present": True, "drifted": []},
    },
}
#: Each says that this account may see the entries: an empty list passes on nothing less.
WHOLE = {
    domain: {resource: {"field_access": "readable", **answer} for resource, answer in reads.items()}
    for domain, reads in WHOLE.items()
}
DOMAINS = {"cloud": _configured_cloud, "secrets": _configured_secrets, "repo": _configured_repo}
EVERY_READ = [(domain, resource) for domain, reads in WHOLE.items() for resource in reads]

#: Each mark as its provider documents it: what is in the answer, in its headers, and what
#: the next request carries.
MARKS = {
    "EC2 NextToken": ({"nextToken": "t-2"}, {}, {"nextToken": "t-2"}),
    "Secrets Manager, ACM, CloudFormation NextToken": ({"NextToken": "t-2"}, {}, {"NextToken": "t-2"}),
    "IAM Marker": ({"IsTruncated": True, "Marker": "t-2"}, {}, {"Marker": "t-2"}),
    "RDS Marker": ({"Marker": "t-2"}, {}, {"Marker": "t-2"}),
    "KMS NextMarker": ({"Truncated": True, "NextMarker": "t-2"}, {}, {"Marker": "t-2"}),
    "Elastic Load Balancing NextMarker": ({"NextMarker": "t-2"}, {}, {"Marker": "t-2"}),
    "S3 ContinuationToken": ({"ContinuationToken": "t-2"}, {}, {"continuation-token": "t-2"}),
    "Google Cloud nextPageToken": ({"nextPageToken": "t-2"}, {}, {"pageToken": "t-2"}),
    "Azure nextLink": (
        {"nextLink": "https://management.example/nsg?api-version=2024-05-01&%24skiptoken=t-2"}, {},
        {"api-version": "2024-05-01", "$skiptoken": "t-2"}),
    "GitHub Link": (
        {}, {"link": '<https://scm.example/x?per_page=30&page=2>; rel="next", <https://scm.example/x?page=9>; rel="last"'},
        {"per_page": "30", "page": "2"}),
    "GitHub Link, by cursor": (
        {}, {"Link": '<https://scm.example/alerts?after=t-2&per_page=30>; rel="next"'}, {"after": "t-2", "per_page": "30"}),
    "GitLab X-Next-Page": ({}, {"X-Next-Page": "2"}, {"page": "2"}),
}


class _Answer:
    def __init__(self, body, headers=None, status_code=200):
        self._body, self.status_code = body, status_code
        self.headers = CaseInsensitiveDict(headers or {})

    def json(self):
        return copy.deepcopy(self._body)


class Pages:
    """Answers one resource with ``pages`` in turn and every other with its whole answer,
    and keeps every ``(resource, params)`` asked for."""

    def __init__(self, domain, resource, *pages, always=None):
        self.whole, self.resource, self.pages, self.always = WHOLE[domain], resource, list(pages), always
        self.asked = []

    def fetch(self, resource, *, params=None):
        self.asked.append((resource, params))
        if resource != self.resource:
            return _Answer({**self.whole[resource], "complete": True})
        if self.pages:
            answer = self.pages.pop(0)
        elif self.always is not None:
            answer = self.always(len(self.asked))
        else:
            raise AssertionError(f"no more pages were expected: {params}")
        if isinstance(answer, Exception):
            raise answer
        return answer


def _checks(domain, resource):
    return [check.key for check in DOMAINS[domain]().CHECKS if check.resource == resource]


def _read(domain, resource, *pages, always=None):
    """``(findings by check, the fetcher)`` of a read whose ``resource`` answers ``pages``."""
    fetcher = Pages(domain, resource, *pages, always=always)
    return _by_check(DOMAINS[domain]().assess(fetcher=fetcher)), fetcher


def test_every_resource_every_domain_reads_is_held_here():
    for domain, build in DOMAINS.items():
        assert set(build().resources()) == set(WHOLE[domain])
        report = build().assess(fetcher=FixtureFetcher(WHOLE[domain]))
        assert {f["status"] for f in report["findings"]} == {STATUS_PASS}, domain
    assert {type(build()) for build in DOMAINS.values()} == {CloudPosture, SecretsPosture, RepoPosture}


# ------------------------------------------------- a first page is not the whole


@pytest.mark.parametrize("mark", MARKS)
@pytest.mark.parametrize("domain, resource", EVERY_READ)
def test_a_first_page_with_no_gap_and_a_mark_is_unknown_when_the_next_cannot_be_read(domain, resource, mark):
    extra, headers, _ = MARKS[mark]
    first = _Answer({**WHOLE[domain][resource], **extra}, headers)
    findings, _ = _read(domain, resource, first, _Answer({}, status_code=503))
    for key in _checks(domain, resource):
        assert findings[key]["status"] == STATUS_UNKNOWN, (key, findings[key]["detail"])
        assert findings[key]["detail"].startswith("only the first page was read: ")
        assert findings[key]["evidence_class"] == EvidenceClass.NOT_DOCUMENTED.value
        assert "t-2" not in findings[key]["detail"], "a token's value is in the report"
    others = [f for key, f in findings.items() if key not in _checks(domain, resource)]
    assert {f["status"] for f in others} == {STATUS_PASS}, "a read that was whole changed its answer"


def test_the_security_groups_example_reads_unknown_and_says_only_the_first_page_was_read():
    first = {"security_groups": [{"name": "sg-1", "ingress_cidr": "10.0.0.0/8"}], "NextToken": "t-2"}
    findings, _ = _read("cloud", "network", _Answer(first), OSError("no route"))
    assert findings["cloud_unrestricted_ingress"]["status"] == STATUS_UNKNOWN
    assert findings["cloud_unrestricted_ingress"]["detail"] == (
        "only the first page was read: the answer says there is more, and the next page could not be read; no gap was "
        "seen on what was read"
    )


# ------------------------------------------------- pages are followed to the end


@pytest.mark.parametrize("mark", MARKS)
def test_the_next_page_is_asked_for_as_its_provider_documents_and_never_elsewhere(mark):
    extra, headers, carries = MARKS[mark]
    clean = {"security_groups": [{"name": "sg-1", "ingress_cidr": "10.0.0.0/8"}]}
    last = {"security_groups": [{"name": "sg-2", "ingress_cidr": "0.0.0.0/0"}]}
    findings, fetcher = _read("cloud", "network", _Answer({**clean, **extra}, headers), _Answer(last))
    assert [params for resource, params in fetcher.asked if resource == "network"] == [None, carries]
    # The gap is on the last page, and the read says no more than it saw.
    assert findings["cloud_unrestricted_ingress"]["status"] == STATUS_GAP
    assert findings["cloud_unrestricted_ingress"]["detail"] == "1 security group(s) allow ingress from any address"


def test_pages_read_to_the_end_with_no_gap_pass_as_one_answer():
    def page(n, **mark):
        return _Answer({"buckets": [{"name": f"b{n}", "public": False, "encrypted": True}], "requestId": f"r{n}", **mark})

    findings, fetcher = _read(
        "cloud", "storage", page(1, ContinuationToken="a"), page(2, ContinuationToken="b"), page(3))
    assert findings["cloud_storage_public"]["status"] == STATUS_PASS
    assert findings["cloud_storage_encryption"]["status"] == STATUS_PASS
    assert [p for r, p in fetcher.asked if r == "storage"] == [
        None, {"continuation-token": "a"}, {"continuation-token": "b"}]


# ------------------------------------------- a gap that was seen stays a gap


@pytest.mark.parametrize("rest", [_Answer({}, status_code=500), OSError("reset"), _Answer(["not", "an", "object"])])
def test_a_gap_seen_on_the_part_that_was_read_stays_a_gap_and_says_there_may_be_more(rest):
    first = {"buckets": [{"name": "b1", "public": True, "encrypted": True}], "ContinuationToken": "a"}
    findings, _ = _read("cloud", "storage", _Answer(first), rest)
    public = findings["cloud_storage_public"]
    assert public["status"] == STATUS_GAP and public["evidence_class"] == EvidenceClass.CONFIGURATION_VERIFIED.value
    assert public["detail"] == (
        "1 storage bucket(s) are publicly readable; only the first page was read: the answer says there is more, and "
        "the next page could not be read, so there may be more"
    )
    # The other check of the same read saw no gap, and does not pass.
    assert findings["cloud_storage_encryption"]["status"] == STATUS_UNKNOWN


# ---------------------------------- the answers that cannot be followed to the end


@pytest.mark.parametrize("body, headers, status, why", [
    ({"IsTruncated": True}, {}, 200, "not in a way this read can follow"),
    ({"Truncated": "true"}, {}, 200, "not in a way this read can follow"),
    ({"IsTruncated": "perhaps"}, {}, 200, "not in a way this read can follow"),
    ({"incomplete_results": True}, {}, 200, "not in a way this read can follow"),
    ({"complete": False}, {}, 200, "not in a way this read can follow"),
    ({"next_cursor": "c-2"}, {}, 200, "not in a way this read can follow"),
    ({"pageInfo": {"hasNextPage": True, "endCursor": "c-2"}}, {}, 200, "not in a way this read can follow"),
    ({"links": {"next": "https://source.example/pages/2"}}, {}, 200, "not in a way this read can follow"),
    ({"NextToken": {"part": 2}}, {}, 200, "not in a way this read can follow"),
    ({}, {}, 206, "not in a way this read can follow"),
    ({"total_count": 40}, {}, 200, "the answer says there are 40, and 1 were read"),
    ({}, {"X-Total": "40"}, 200, "the answer says there are 40, and 1 were read"),
    ({"per_page": 1}, {}, 200, "it holds a full page of 1, and the answer does not say whether there are more"),
])
def test_an_answer_that_says_it_was_cut_or_never_says_it_ended_does_not_pass(body, headers, status, why):
    findings, fetcher = _read("cloud", "iam", _Answer({**WHOLE["cloud"]["iam"], **body}, headers, status))
    for key in ("cloud_iam_wildcard", "cloud_iam_admin_sprawl"):
        assert findings[key]["status"] == STATUS_UNKNOWN, findings[key]["detail"]
        assert findings[key]["detail"].startswith("only the first page was read: ") and why in findings[key]["detail"]
    assert len([r for r, _ in fetcher.asked if r == "iam"]) == 1


def test_a_source_that_ignores_the_mark_is_not_read_as_whole():
    """A source that answers every request with its first page gives the same rows and the
    same next page each time: the read says so, and does not go round."""
    first = {"principals": [{"name": "svc"}], "Marker": "t-2"}
    findings, fetcher = _read("cloud", "iam", always=lambda _: _Answer(first))
    assert findings["cloud_iam_wildcard"]["status"] == STATUS_UNKNOWN
    assert findings["cloud_iam_wildcard"]["detail"].startswith(
        "only the first page was read: the next page holds the same rows as a page that was already read")
    assert len([r for r, _ in fetcher.asked if r == "iam"]) == 2


def test_pages_that_do_not_fit_together_are_not_read_as_whole():
    findings, _ = _read(
        "repo", "dependencies", _Answer({"assessed": True, "vulnerable": [], "NextToken": "a"}),
        _Answer({"assessed": False, "vulnerable": []}))
    assert findings["repo_dependency_risk"]["status"] == STATUS_UNKNOWN
    assert "the next page does not fit the ones before it" in findings["repo_dependency_risk"]["detail"]


def test_a_read_that_runs_out_of_pages_is_unknown_and_the_other_resources_are_still_read():
    """The pages after the first share the bound of a look for an issue; the first page of
    every resource is read whatever the others took."""
    def another(n):
        return _Answer({"public_endpoints": [], "NextToken": f"t-{n}"})

    findings, fetcher = _read("cloud", "public_exposure", always=another)
    assert findings["cloud_public_exposure"]["status"] == STATUS_UNKNOWN
    assert f"only the first {LOOK_MAX_PAGES} pages were read" in findings["cloud_public_exposure"]["detail"]
    assert "limit of pages or of time" in findings["cloud_public_exposure"]["detail"]
    asked = [resource for resource, _ in fetcher.asked]
    assert asked.count("public_exposure") == LOOK_MAX_PAGES
    assert asked[LOOK_MAX_PAGES:] == ["network", "iam", "storage", "drift"]
    assert findings["cloud_storage_public"]["status"] == STATUS_PASS


def test_a_read_that_runs_out_of_time_is_unknown():
    fetcher = Pages("cloud", "iam", always=lambda n: _Answer({"principals": [], "NextToken": f"t-{n}"}))
    fetcher.deadline = 1e-9
    findings = _by_check(_configured_cloud().assess(fetcher=fetcher))
    assert findings["cloud_iam_wildcard"]["status"] == STATUS_UNKNOWN
    assert "limit of pages or of time" in findings["cloud_iam_wildcard"]["detail"]
    assert [r for r, _ in fetcher.asked].count("iam") == 1


# ----------------------------------------------- an answer that is the whole


@pytest.mark.parametrize("body, headers", [
    ({"complete": True}, {}),
    ({"NextToken": None}, {}),
    ({"nextPageToken": ""}, {}),
    ({"IsTruncated": False}, {}),
    ({"IsTruncated": False, "Marker": "the request's own"}, {}),
    ({"Truncated": False, "Limit": 1}, {}),
    ({"total_count": 1}, {}),
    ({"per_page": 1, "total": 1}, {}),
    ({"nextLink": None}, {}),
    ({"pageInfo": {"hasNextPage": False, "endCursor": None}}, {}),
    ({"pageInfo": {"hasNextPage": False, "endCursor": "the last row's"}}, {}),
    ({}, {"Link": '<https://scm.example/x?page=1>; rel="prev", <https://scm.example/x?page=1>; rel="first"'}),
    ({}, {"X-Next-Page": "", "X-Total": "1"}),
])
def test_an_answer_that_says_it_ended_passes(body, headers):
    findings, fetcher = _read("cloud", "iam", _Answer({**WHOLE["cloud"]["iam"], **body}, headers))
    assert findings["cloud_iam_wildcard"]["status"] == STATUS_PASS, findings["cloud_iam_wildcard"]["detail"]
    assert findings["cloud_iam_wildcard"]["detail"] == "no principal was observed holding wildcard action permissions"
    assert len([r for r, _ in fetcher.asked if r == "iam"]) == 1


@pytest.mark.parametrize("domain, recorded", [
    ("cloud", CLOUD_FIXTURE), ("secrets", SECRETS_FIXTURE), ("repo", REPO_FIXTURE)])
def test_the_recorded_examples_carry_no_mark_and_each_resource_is_asked_for_once(domain, recorded):
    fetcher = FixtureFetcher(recorded)
    report = DOMAINS[domain]().assess(fetcher=fetcher)
    assert fetcher.calls == list(WHOLE[domain])
    assert not [f for f in report["findings"] if "page" in f["detail"]]
