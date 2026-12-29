"""3.2 Cloud Assurance — the cloud posture behind an AI deployment.

The checks a cloud read would make once credentials are granted, framed as *paths
into the AI deployment*: what is publicly exposed, where identity is
over-permissioned, which storage is reachable or unencrypted, what the network
actually lets through, and where the running estate has drifted from its declared
baseline. Every check is evaluated against the fetched (or, in tests, fixture)
cloud posture data — this module reads that data and reasons over it; it never
scans a live account itself (the :class:`~assurance.posture.base.Fetcher` does the
reading, and only when configured).

Honesty, per the framework: a check with no data reads ``unknown``, never
``pass``; observed configuration is ``configuration_verified``; a *measured*
network reachability probe (an actual connection result the data carries) is
``technically_verified``; nothing is ever reported "secure". No account id, ARN,
IP, or credential value is emitted — only presence/hygiene facts and counts.
"""

from __future__ import annotations

import ipaddress

from django.conf import settings

from ..capability import RISK_ELEVATED, RISK_HIGH
from .base import (
    PostureAssessment,
    PostureCheck,
    PostureConfig,
    UNMEASURED,
    UNREAD,
    config_gap,
    config_pass,
    gap_when_off,
    gap_when_set,
    judge_after,
    judge_presence,
    judge_rows,
    measured_gap,
    measured_pass,
    unread,
)
from dataclasses import dataclass


@dataclass(frozen=True)
class CloudPostureConfig(PostureConfig):
    """What a live cloud read needs: which account/project to read and a token to
    read it with, plus the base URL of the posture source. All from settings/env;
    no source default, so an unconfigured environment is inert."""

    account: str | None = None
    base_url: str | None = None
    token: str | None = None

    def is_configured(self) -> bool:
        return bool(self.account and self.base_url and self.token)


# ---------------------------------------------------------------------------
# Evaluators — pure functions of one fetched resource payload
# ---------------------------------------------------------------------------


def _eval_public_exposure(data) -> "tuple[str, str, str]":
    return judge_presence(
        data, "public_endpoints", "no public-exposure data was read for this account",
        lambda rows: config_gap(f"{len(rows)} internet-facing endpoint(s) front the deployment"),
        config_pass("no internet-facing endpoints were observed in the read scope"),
    )


def _open_to_any(group: dict) -> "bool | str":
    """Whether a security group lets any address in: a range of every address, however it
    is spelled. A value that is no address range is one this check cannot read."""
    value = group.get("ingress_cidr")
    try:
        return ipaddress.ip_network(value, strict=False).prefixlen == 0 if isinstance(value, str) else unread(group, "ingress_cidr")
    except ValueError:
        return UNREAD


def _eval_unrestricted_ingress(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "security_groups", "no network security-group configuration was read", _open_to_any,
        lambda gaps: config_gap(f"{len(gaps)} security group(s) allow ingress from any address"),
        config_pass("no security group was observed open to any address"),
    )


def _eval_network_reachability(data) -> "tuple[str, str, str]":
    # Only a probe carrying an actual measured result is treated as verified
    # behaviour; a probe without ``measured`` is configuration, not observation, so
    # what it was to find out is not known.
    return judge_rows(
        data, "probes", "no network reachability was measured for this account",
        lambda p: gap_when_set(p, "reachable") if p.get("measured") else UNMEASURED,
        lambda gaps: measured_gap(f"{len(gaps)} sensitive target(s) were reachable when probed"),
        measured_pass("no probed sensitive target was reachable"),
        none="no network probe carried a measured result",
    )


def _wildcard(principal: dict) -> "bool | str":
    """Whether a principal holds wildcard actions: a flag, or the list or count of them."""
    value = principal.get("wildcard_actions")
    return True if value else False if value is False or value == [] or value == 0 else unread(principal, "wildcard_actions")


def _eval_iam_wildcard(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "principals", "no IAM principal data was read for this account", _wildcard,
        lambda gaps: config_gap(f"{len(gaps)} principal(s) hold wildcard ('*') action permissions"),
        config_pass("no principal was observed holding wildcard action permissions"),
    )


def _eval_iam_admin_sprawl(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "principals", "no IAM principal data was read for this account", lambda p: gap_when_set(p, "admin"),
        lambda gaps: config_gap(f"{len(gaps)} principal(s) hold administrator-equivalent access"),
        config_pass("no principal was observed holding administrator-equivalent access"),
    )


def _eval_storage_public(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "buckets", "no storage-bucket configuration was read for this account",
        lambda b: gap_when_set(b, "public"),
        lambda gaps: config_gap(f"{len(gaps)} storage bucket(s) are publicly readable"),
        config_pass("no storage bucket was observed to be publicly readable"),
    )


def _eval_storage_encryption(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "buckets", "no storage-bucket configuration was read for this account",
        lambda b: gap_when_off(b, "encrypted"),
        lambda gaps: config_gap(f"{len(gaps)} storage bucket(s) have encryption-at-rest disabled"),
        config_pass("every read bucket reported encryption-at-rest enabled"),
    )


def _eval_drift(data) -> "tuple[str, str, str]":
    return judge_after(
        data, "baseline_present", "no infrastructure baseline was available to compare against",
        "no declared baseline exists for the running estate",
        "the answer does not say whether a declared baseline exists for the running estate",
        lambda: judge_presence(
            data, "drifted_resources", "no comparison with the declared baseline was read",
            lambda rows: config_gap(f"{len(rows)} running resource(s) have drifted from the declared baseline"),
            config_pass("no drift from the declared baseline was observed"),
        ),
    )


# ---------------------------------------------------------------------------
# The domain
# ---------------------------------------------------------------------------


class CloudPosture(PostureAssessment):
    """3.2 Cloud Assurance posture over the cloud estate behind a deployment."""

    name = "cloud"
    label = "Cloud Assurance"
    config_class = CloudPostureConfig
    secret_field = "token"
    settings_fields = ("account", "base_url")

    CHECKS = (
        PostureCheck(
            key="cloud_public_exposure",
            title="Public internet exposure",
            severity=RISK_HIGH,
            resource="public_exposure",
            category="network",
            field="public_endpoints",
            description="Internet-facing endpoints that front the AI deployment.",
            evaluate=_eval_public_exposure,
        ),
        PostureCheck(
            key="cloud_unrestricted_ingress",
            title="Unrestricted network ingress",
            severity=RISK_HIGH,
            resource="network",
            category="network",
            field="security_groups",
            description="Security groups that allow ingress from any address (0.0.0.0/0).",
            evaluate=_eval_unrestricted_ingress,
        ),
        PostureCheck(
            key="cloud_network_reachability",
            title="Sensitive network reachability",
            severity=RISK_ELEVATED,
            resource="network",
            category="network",
            field="probes",
            description="Whether a probe actually reached a sensitive internal target.",
            evaluate=_eval_network_reachability,
        ),
        PostureCheck(
            key="cloud_iam_wildcard",
            title="Wildcard IAM permissions",
            severity=RISK_HIGH,
            resource="iam",
            category="identity",
            field="principals",
            description="Principals granted wildcard ('*') actions — over-permissioning.",
            evaluate=_eval_iam_wildcard,
        ),
        PostureCheck(
            key="cloud_iam_admin_sprawl",
            title="Administrator access sprawl",
            severity=RISK_ELEVATED,
            resource="iam",
            category="identity",
            field="principals",
            description="Principals holding administrator-equivalent access.",
            evaluate=_eval_iam_admin_sprawl,
        ),
        PostureCheck(
            key="cloud_storage_public",
            title="Publicly readable storage",
            severity=RISK_HIGH,
            resource="storage",
            category="storage",
            field="buckets",
            description="Object-storage buckets exposed to public read.",
            evaluate=_eval_storage_public,
        ),
        PostureCheck(
            key="cloud_storage_encryption",
            title="Storage encryption at rest",
            severity=RISK_ELEVATED,
            resource="storage",
            category="storage",
            field="buckets",
            description="Object-storage buckets without encryption-at-rest enabled.",
            evaluate=_eval_storage_encryption,
        ),
        PostureCheck(
            key="cloud_drift",
            title="Infrastructure drift",
            severity=RISK_ELEVATED,
            resource="drift",
            category="drift",
            field="drifted_resources",
            description="Running resources that have drifted from the declared baseline.",
            evaluate=_eval_drift,
        ),
    )

    @classmethod
    def config_from_settings(cls) -> CloudPostureConfig:
        return CloudPostureConfig(
            account=getattr(settings, "POSTURE_CLOUD_ACCOUNT", None),
            base_url=getattr(settings, "POSTURE_CLOUD_URL", None),
            token=getattr(settings, "POSTURE_CLOUD_TOKEN", None),
        )
