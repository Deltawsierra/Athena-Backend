"""No stop waits on, or reads, what the assurance layer works out about a deployment.

A pause by the failsafe service token and by an operator, a scan's Stop, a demotion and
the removal of an operator, each with every function of the Unknowns register, the vendor
and training assessments, the executive summary, the posture reads, the connectors' calls
and the recovery gates made to fail: each is answered as before, and none reaches any of
them.
"""

from __future__ import annotations

import inspect

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import recovery_gates, roi, training_reuse, unknowns, vendor
from assurance.connectors.base import RequestsTransport
from assurance.models import Deployment, Evidence, Finding, Provider, ProviderAssertion
from assurance.posture import base as posture_base
from assurance.posture import pages
from pentest.models import PentestScan
from tests.test_the_backend_sign_in_emits_signed_identity_records import (
    SERVICE_TOKEN,
    _account,
    _admin,
    _deployment,
    _set_role,
)

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]

User = get_user_model()


def test_every_stop_is_served_with_all_of_them_failing(django_capture_on_commit_callbacks, monkeypatch, settings):
    dep = _deployment()
    with django_capture_on_commit_callbacks(execute=True):
        _operator, client = _admin("operator")
        service = _account("failsafe-svc", User.Roles.ADMIN)
        demoted, removed = _account("to-demote", User.Roles.ADMIN), _account("to-remove", User.Roles.ADMIN)
    finding = Finding.objects.create(
        deployment=dep, fingerprint="fp-stop", finding_type="sql_injection", title="SQLi", severity="critical")
    Evidence.objects.create(finding=finding, classification="contractually_stated")
    ProviderAssertion.objects.create(
        provider=Provider.objects.create(name="Vend"), field="region", value="eu", source="contract")
    scan = PentestScan.objects.create(
        user=_operator, target_url="https://offline.invalid/", consent=True, status=PentestScan.STATUS_PENDING)
    settings.FAILSAFE_SERVICE_TOKEN = SERVICE_TOKEN
    settings.FAILSAFE_SERVICE_USER = service.username
    reached = []

    def tripwire(*args, **kwargs):
        reached.append(args)
        raise AssertionError("a stop reached the register, a vendor, a posture or a gate")

    for module, some in (
        (unknowns, "derive_unknowns"), (vendor, "assess_vendors"), (training_reuse, "assess_training_reuse"),
        (pages, "said"), (recovery_gates, "gates_of"), (roi, "build_executive_summary"),
    ):
        functions = [n for n, v in vars(module).items() if inspect.isfunction(v) and v.__module__ == module.__name__]
        assert some in functions
        for name in functions:
            monkeypatch.setattr(module, name, tripwire)
    monkeypatch.setattr(posture_base.PostureAssessment, "assess", tripwire)
    monkeypatch.setattr(posture_base.RequestsFetcher, "fetch", tripwire)
    for read in ("get", "post"):
        monkeypatch.setattr(RequestsTransport, read, tripwire)
    monkeypatch.setattr(Finding, "standing_evidence_class", property(tripwire))

    pause = f"/api/assurance/deployments/{dep.uuid}/recompute/"
    by_token = APIClient()
    by_token.credentials(HTTP_X_FAILSAFE_SERVICE_TOKEN=SERVICE_TOKEN)
    with django_capture_on_commit_callbacks(execute=True):
        assert by_token.post(pause, {"paused": True}, format="json").status_code == 200
        assert client.post(pause, {"paused": True}, format="json").status_code == 200
        assert client.post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json").status_code == 202
        assert _set_role(client, demoted, "viewer").status_code == 200
        assert client.delete(f"/api/accounts/users/{removed.pk}/").status_code == 204
    assert reached == []
    dep.refresh_from_db()
    scan.refresh_from_db()
    assert dep.decision == Deployment.Decision.PAUSED and scan.stop_requested_at is not None
