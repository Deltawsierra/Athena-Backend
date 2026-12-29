"""3.4 Repository / SDLC — the source-control and delivery-pipeline posture.

The checks a repository/SDLC read would make once credentials are granted: whether
the default branch is protected and reviewed, whether CI/CD runners and workflow
token permissions are over-exposed, whether dependencies carry known
vulnerabilities, whether infrastructure-as-code is misconfigured, whether secrets
are embedded in the repository, and whether the pipeline configuration has drifted.
Evaluated against fetched (or fixture) posture data — never a live scan here.

Honesty, per the framework: a check with no data reads ``unknown``, never
``pass``. Repository/SDLC posture is read from configuration and scan output — an
observed fact about *config*, not a measured runtime behaviour — so every finding
here is ``configuration_verified`` when observed and ``unknown`` /
``not_documented`` when the datum is absent. This domain deliberately never claims
``technically_verified``: it did not execute anything to verify behaviour. As with
the secrets domain, an embedded-secret indicator is surfaced as a count and
type/location fact only — never the credential value.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings

from ..capability import RISK_ELEVATED, RISK_HIGH
from .base import (
    PostureAssessment,
    PostureCheck,
    PostureConfig,
    config_gap,
    config_pass,
    gap_when_off,
    judge_after,
    judge_presence,
    judge_rows,
    kinds_of,
    unread,
)


@dataclass(frozen=True)
class RepoPostureConfig(PostureConfig):
    """What a live repository/SDLC read needs: which organisation/project to read,
    the base URL of the SCM/CI posture source, and a token. From settings/env only;
    no source default, so an unconfigured environment is inert."""

    organization: str | None = None
    base_url: str | None = None
    token: str | None = None

    def is_configured(self) -> bool:
        return bool(self.organization and self.base_url and self.token)


# ---------------------------------------------------------------------------
# Evaluators
# ---------------------------------------------------------------------------


_NO_DEFAULT = "no default branch was identified in the read scope"


def _of_default(branch: dict, judge) -> "bool | str | None":
    """``judge`` of a default branch; None for one that says it is not. A branch that does
    not say may be one, so it is not passed over."""
    default = branch.get("default")
    return judge(branch) if default else None if default is False else unread(branch, "default")


def _names(branches: list) -> str:
    return ", ".join(str(b.get("name", "?")) for b in branches)


def _eval_branch_protection(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "branches", "no branch-protection configuration was read",
        lambda b: _of_default(b, lambda d: gap_when_off(d, "protected")),
        lambda gaps: config_gap(f"the default branch ({_names(gaps)}) has no branch protection"),
        config_pass("the default branch has branch protection enabled"), none=_NO_DEFAULT,
    )


def _unreviewed(branch: dict) -> "bool | str":
    count = branch.get("required_reviews")
    if not isinstance(count, int) or count is True:
        return unread(branch, "required_reviews")
    return count < 1


def _eval_required_reviews(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "branches", "no branch-protection configuration was read", lambda b: _of_default(b, _unreviewed),
        lambda gaps: config_gap(f"the default branch ({_names(gaps)}) requires no pull-request review"),
        config_pass("the default branch requires at least one pull-request review"),
        none="no default branch with a required-review count was identified in the read scope",
    )


def _exposed(runner: dict) -> "bool | str":
    """A self-hosted runner on a public repository. A runner that states it is not one, or
    not on one, is not exposed whatever else it leaves out."""
    hosted, public = runner.get("self_hosted"), runner.get("public_repo")
    return True if hosted and public else False if hosted is False or public is False else unread(runner, "self_hosted" if hosted is None else "public_repo")


def _eval_runner_exposure(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "runners", "no CI/CD runner inventory was read", _exposed,
        lambda gaps: config_gap(f"{len(gaps)} self-hosted runner(s) are attached to public repositories"),
        config_pass("no self-hosted runner is exposed to a public repository"),
    )


def _write_all(workflow: dict) -> "bool | str":
    """Whether a workflow's token may write everywhere. One that states no permissions has
    the repository's default, which this read does not show."""
    granted = workflow.get("token_permissions")
    if isinstance(granted, dict) or (isinstance(granted, str) and granted.strip()):
        return granted == "write-all"
    return unread(workflow, "token_permissions")


def _eval_workflow_permissions(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "workflows", "no CI/CD workflow configuration was read", _write_all,
        lambda gaps: config_gap(f"{len(gaps)} workflow(s) grant the pipeline token write-all permissions"),
        config_pass("no workflow grants the pipeline token write-all permissions"),
    )


def _eval_dependency_risk(data) -> "tuple[str, str, str]":
    return judge_after(
        data, "assessed", "no dependency scan was read",
        "dependencies have not been scanned for known vulnerabilities",
        "the answer does not say whether dependencies were scanned for known vulnerabilities",
        lambda: judge_presence(
            data, "vulnerable", "no dependency scan result was read",
            lambda rows: config_gap(f"{len(rows)} dependency/dependencies carry known vulnerabilities"),
            config_pass("the dependency scan reported no known-vulnerable dependencies"),
        ),
    )


def _eval_iac_misconfig(data) -> "tuple[str, str, str]":
    return judge_after(
        data, "assessed", "no infrastructure-as-code scan was read",
        "infrastructure-as-code has not been scanned for misconfiguration",
        "the answer does not say whether infrastructure-as-code was scanned for misconfiguration",
        lambda: judge_presence(
            data, "misconfigurations", "no infrastructure-as-code scan result was read",
            lambda rows: config_gap(f"{len(rows)} infrastructure-as-code misconfiguration(s) were found"),
            config_pass("the infrastructure-as-code scan reported no misconfiguration"),
        ),
    )


def _eval_embedded_secrets(data) -> "tuple[str, str, str]":
    # Count and kind only — never the secret value.
    return judge_presence(
        data, "indicators", "no source scan for embedded-secret indicators was read",
        lambda rows: config_gap(
            f"{len(rows)} embedded-secret indicator(s) present in the repository (kinds: {kinds_of(rows)})"),
        config_pass("no embedded-secret indicator was found in the read scope"),
    )


def _eval_repo_drift(data) -> "tuple[str, str, str]":
    return judge_after(
        data, "baseline_present", "no pipeline-configuration baseline was available to compare against",
        "no declared baseline exists for the pipeline configuration",
        "the answer does not say whether a declared baseline exists for the pipeline configuration",
        lambda: judge_presence(
            data, "drifted", "no comparison with the declared pipeline baseline was read",
            lambda rows: config_gap(f"{len(rows)} pipeline setting(s) have drifted from the declared baseline"),
            config_pass("no drift from the declared pipeline baseline was observed"),
        ),
    )


# ---------------------------------------------------------------------------
# The domain
# ---------------------------------------------------------------------------


class RepoPosture(PostureAssessment):
    """3.4 Repository / SDLC posture over source control and the delivery pipeline."""

    name = "repo"
    label = "Repository / SDLC"
    config_class = RepoPostureConfig
    secret_field = "token"
    settings_fields = ("organization", "base_url")

    CHECKS = (
        PostureCheck(
            key="repo_branch_protection",
            title="Default-branch protection",
            severity=RISK_HIGH,
            resource="branch_protection",
            category="source_control",
            field="branches",
            description="Whether the default branch has branch protection enabled.",
            evaluate=_eval_branch_protection,
        ),
        PostureCheck(
            key="repo_required_reviews",
            title="Required pull-request review",
            severity=RISK_ELEVATED,
            resource="branch_protection",
            category="source_control",
            field="branches",
            description="Whether the default branch requires at least one review.",
            evaluate=_eval_required_reviews,
        ),
        PostureCheck(
            key="repo_runner_exposure",
            title="CI/CD runner exposure",
            severity=RISK_HIGH,
            resource="cicd",
            category="pipeline",
            field="runners",
            description="Self-hosted runners attached to public repositories.",
            evaluate=_eval_runner_exposure,
        ),
        PostureCheck(
            key="repo_workflow_permissions",
            title="Pipeline token permissions",
            severity=RISK_ELEVATED,
            resource="cicd",
            category="pipeline",
            field="workflows",
            description="Workflows granting the pipeline token write-all permissions.",
            evaluate=_eval_workflow_permissions,
        ),
        PostureCheck(
            key="repo_dependency_risk",
            title="Dependency vulnerability risk",
            severity=RISK_HIGH,
            resource="dependencies",
            category="supply_chain",
            field="vulnerable",
            description="Dependencies with known vulnerabilities.",
            evaluate=_eval_dependency_risk,
        ),
        PostureCheck(
            key="repo_iac_misconfig",
            title="Infrastructure-as-code misconfiguration",
            severity=RISK_ELEVATED,
            resource="iac",
            category="supply_chain",
            field="misconfigurations",
            description="Misconfigurations found in infrastructure-as-code.",
            evaluate=_eval_iac_misconfig,
        ),
        PostureCheck(
            key="repo_embedded_secrets",
            title="Embedded repository secrets",
            severity=RISK_HIGH,
            resource="embedded_secrets",
            category="secrets",
            field="indicators",
            description="Indicators of secrets embedded in the repository (presence only).",
            evaluate=_eval_embedded_secrets,
        ),
        PostureCheck(
            key="repo_drift",
            title="Pipeline configuration drift",
            severity=RISK_ELEVATED,
            resource="repo_drift",
            category="drift",
            field="drifted",
            description="Pipeline settings that have drifted from the declared baseline.",
            evaluate=_eval_repo_drift,
        ),
    )

    @classmethod
    def config_from_settings(cls) -> RepoPostureConfig:
        return RepoPostureConfig(
            organization=getattr(settings, "POSTURE_REPO_ORG", None),
            base_url=getattr(settings, "POSTURE_REPO_URL", None),
            token=getattr(settings, "POSTURE_REPO_TOKEN", None),
        )
