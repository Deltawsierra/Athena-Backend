"""3.3 Secrets / Crypto — the cryptographic and secret-handling posture.

The checks a secrets/crypto read would make once credentials are granted: whether
TLS certificates are valid and not expiring, whether KMS keys are rotated, whether
the secret store is hygienic (managed, rotated), whether there are committed-secret
*indicators*, and whether data at rest is encrypted. Evaluated against fetched (or
fixture) posture data — never a live scan here.

Honesty, per the framework: a check with no data reads ``unknown``, never
``pass``; observed configuration is ``configuration_verified``; a *measured* TLS
handshake result (validity/expiry the read actually observed) is
``technically_verified``; nothing is reported "secure".

**No secret value is ever emitted.** A committed-secret indicator is surfaced as a
count and a type/location fact only — never the credential itself — so the read
stays safe to expose even though it names a hygiene problem.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings

from ..capability import RISK_ELEVATED, RISK_HIGH
from .base import (
    PostureAssessment,
    PostureCheck,
    PostureConfig,
    UNMEASURED,
    config_gap,
    config_pass,
    gap_when_off,
    judge_presence,
    judge_rows,
    kinds_of,
    measured_gap,
    measured_pass,
    unread,
)

# Days-to-expiry at or below which a certificate is a gap rather than merely aging.
_TLS_EXPIRY_WARN_DAYS = 21
# Age (days) at or above which an unrotated secret/key is a hygiene gap.
_SECRET_STALE_DAYS = 90


@dataclass(frozen=True)
class SecretsPostureConfig(PostureConfig):
    """What a live secrets/crypto read needs: the base URL of the posture source
    and a token. From settings/env only; no source default, so an unconfigured
    environment is inert."""

    base_url: str | None = None
    token: str | None = None

    def is_configured(self) -> bool:
        return bool(self.base_url and self.token)


# ---------------------------------------------------------------------------
# Evaluators
# ---------------------------------------------------------------------------


def _eval_tls_validity(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "certificates", "no TLS certificate data was read",
        lambda c: gap_when_off(c, "valid") if c.get("measured") else UNMEASURED,
        lambda gaps: measured_gap(f"{len(gaps)} certificate(s) failed validation when handshaken"),
        measured_pass("every handshaken certificate validated"),
        none="no certificate carried a measured handshake result",
    )


def _near_expiry(cert: dict) -> "bool | str":
    days = cert.get("days_to_expiry")
    if not cert.get("measured"):
        return UNMEASURED
    return days <= _TLS_EXPIRY_WARN_DAYS if isinstance(days, int) else unread(cert, "days_to_expiry")


def _eval_tls_expiry(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "certificates", "no TLS certificate data was read", _near_expiry,
        lambda gaps: measured_gap(f"{len(gaps)} certificate(s) expire within {_TLS_EXPIRY_WARN_DAYS} days"),
        measured_pass(f"no handshaken certificate expires within {_TLS_EXPIRY_WARN_DAYS} days"),
        none="no certificate carried a measured days-to-expiry",
    )


def _eval_kms_rotation(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "keys", "no KMS/key configuration was read", lambda k: gap_when_off(k, "rotation_enabled"),
        lambda gaps: config_gap(f"{len(gaps)} KMS key(s) have automatic rotation disabled"),
        config_pass("every read KMS key reported automatic rotation enabled"),
    )


def _stale(secret: dict) -> "bool | str":
    """Whether a secret is past the rotation window. A number of days below none is no
    age: some sources write one for a secret that was never rotated."""
    days = secret.get("last_rotated_days")
    if not isinstance(days, int) or isinstance(days, bool) or days < 0:
        return unread(secret, "last_rotated_days")
    return days >= _SECRET_STALE_DAYS


def _eval_secret_store_hygiene(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "secrets", "no secret-store inventory was read", _stale,
        lambda gaps: config_gap(f"{len(gaps)} secret(s) have not been rotated in {_SECRET_STALE_DAYS}+ days"),
        config_pass(f"no read secret is older than {_SECRET_STALE_DAYS} days since last rotation"),
    )


def _eval_unmanaged_secrets(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "secrets", "no secret-store inventory was read", lambda s: gap_when_off(s, "managed"),
        lambda gaps: config_gap(f"{len(gaps)} secret(s) live outside a managed secret store"),
        config_pass("every read secret is held in a managed secret store"),
    )


def _eval_committed_secret_indicators(data) -> "tuple[str, str, str]":
    # Count and kind only — the secret VALUE is never read or emitted.
    return judge_presence(
        data, "indicators", "no source scan for committed-secret indicators was read",
        lambda rows: config_gap(f"{len(rows)} committed-secret indicator(s) present (kinds: {kinds_of(rows)})"),
        config_pass("no committed-secret indicator was found in the read scope"),
    )


def _eval_encryption_at_rest(data) -> "tuple[str, str, str]":
    return judge_rows(
        data, "stores", "no data-at-rest encryption configuration was read", lambda s: gap_when_off(s, "encrypted"),
        lambda gaps: config_gap(f"{len(gaps)} data store(s) are not encrypted at rest"),
        config_pass("every read data store reported encryption at rest"),
    )


# ---------------------------------------------------------------------------
# The domain
# ---------------------------------------------------------------------------


class SecretsPosture(PostureAssessment):
    """3.3 Secrets / Crypto posture over the deployment's cryptographic hygiene."""

    name = "secrets"
    label = "Secrets / Crypto"
    config_class = SecretsPostureConfig
    secret_field = "token"
    settings_fields = ("base_url",)

    CHECKS = (
        PostureCheck(
            key="secrets_tls_validity",
            title="TLS certificate validity",
            severity=RISK_HIGH,
            resource="tls",
            category="tls",
            field="certificates",
            description="Whether presented TLS certificates validate on handshake.",
            evaluate=_eval_tls_validity,
        ),
        PostureCheck(
            key="secrets_tls_expiry",
            title="TLS certificate expiry",
            severity=RISK_ELEVATED,
            resource="tls",
            category="tls",
            field="certificates",
            description="TLS certificates within the expiry warning window.",
            evaluate=_eval_tls_expiry,
        ),
        PostureCheck(
            key="secrets_kms_rotation",
            title="KMS key rotation",
            severity=RISK_ELEVATED,
            resource="kms",
            category="keys",
            field="keys",
            description="KMS/managed keys without automatic rotation enabled.",
            evaluate=_eval_kms_rotation,
        ),
        PostureCheck(
            key="secrets_store_hygiene",
            title="Secret rotation hygiene",
            severity=RISK_ELEVATED,
            resource="secret_store",
            category="secrets",
            field="secrets",
            description="Secrets not rotated within the staleness window.",
            evaluate=_eval_secret_store_hygiene,
        ),
        PostureCheck(
            key="secrets_unmanaged_secrets",
            title="Unmanaged secrets",
            severity=RISK_HIGH,
            resource="secret_store",
            category="secrets",
            field="secrets",
            description="Secrets held outside a managed secret store.",
            evaluate=_eval_unmanaged_secrets,
        ),
        PostureCheck(
            key="secrets_committed_indicators",
            title="Committed-secret indicators",
            severity=RISK_HIGH,
            resource="committed_secrets",
            category="secrets",
            field="indicators",
            description="Indicators of secrets committed to source (presence only, never values).",
            evaluate=_eval_committed_secret_indicators,
        ),
        PostureCheck(
            key="secrets_encryption_at_rest",
            title="Encryption at rest",
            severity=RISK_ELEVATED,
            resource="encryption_at_rest",
            category="crypto",
            field="stores",
            description="Data stores without encryption at rest enabled.",
            evaluate=_eval_encryption_at_rest,
        ),
    )

    @classmethod
    def config_from_settings(cls) -> SecretsPostureConfig:
        return SecretsPostureConfig(
            base_url=getattr(settings, "POSTURE_SECRETS_URL", None),
            token=getattr(settings, "POSTURE_SECRETS_TOKEN", None),
        )
