"""Credential-gated posture assessments — the shared, read-oriented framework.

Phase 3 grows the assurance layer past the signals a deployment already declares
into the **credential-gated posture assessments** (3.2 Cloud Assurance, 3.3
Secrets / Crypto, 3.4 Repository / SDLC): checks that would, once live, read a
customer's cloud account, secret store, or source-control / CI system through
credentials the customer grants. This package is the framework the three domains
share. It combines two patterns already proven in this codebase:

- **The inert-by-default adapter pattern** (:mod:`assurance.connectors`). The one
  thing that ever touches the network — here a *read-only* :class:`Fetcher`, a
  ``fetch(resource, *, params)`` call — is **injected**: a real HTTP fetcher in
  production, a recording fake in tests. No domain imports an HTTP client, nothing
  reaches the network at import, and a :class:`PostureConfig` read from
  settings/env (with **no source default and no committed secret or URL**) answers
  one question — :meth:`~PostureConfig.is_configured`. When a domain is not
  configured it is **inert**: :meth:`PostureAssessment.assess` returns an honest
  ``{"connected": false, ...}`` report and **makes no fetch at all**, exactly like
  a connector returns ``"<name> not configured"``.
- **The computed-assessment pattern** (:mod:`assurance.compliance`,
  :mod:`assurance.capability`, :mod:`assurance.boundary`). A report is a pure,
  deterministic function of its input — here the fetched (or, in tests, fixture)
  posture data — with no new model, no migration, and no timestamp in its
  identity. It reuses the risk-band vocabulary (:data:`RISK_HIGH` /
  :data:`RISK_ELEVATED` / :data:`RISK_BASELINE`) and the
  :class:`~assurance.models.EvidenceClass` taxonomy rather than inventing its own.

The honesty discipline the assurance layer holds everywhere is enforced here:

- **A check with no data reads ``unknown`` — never ``pass``.** A ``pass`` is only
  ever the *observed* absence of a gap; missing data is a gap to close, surfaced as
  ``unknown``, and nothing is ever reported "secure" or "compliant".
- **An answer that is only part of the whole is never a pass.** Pages are followed to
  the end where the answer says how (:mod:`.pages`), within the one bound a look for an
  issue has (:class:`~assurance.connectors.base.PageBound`), shared by the domain's
  reads, and each fetch ends at one deadline over all its pages. An answer that says there is more and was not read to the end, for whatever
  reason, turns a pass into ``unknown``, saying how much was read and why no more; a
  gap seen on the part that was read stays a gap, and says that there may be more.
- **What could not be judged is counted, and never a pass.** A list that is null or
  absent, a row that is not an object, and a row without a readable value where the
  check looks for one each turn a pass into ``unknown`` ("2 of 9 rows could not be
  read"); a gap seen on another row stays a gap, with the same count beside it
  (:func:`judge_rows`, :func:`judge_presence`, :func:`judge_after`).
- **Evidence honesty.** Every finding carries the
  :class:`~assurance.models.EvidenceClass` that reflects *how it was actually
  determined*. Observed configuration is ``configuration_verified``; a measured
  behaviour (a probe/handshake result the data carries) is
  ``technically_verified``; data nobody supplied is ``unknown`` /
  ``not_documented``. A domain never claims ``technically_verified`` for data it
  did not observe.
- **Inert when unconfigured.** No credentials → no fetch → ``connected: false`` and
  the catalog of checks it *would* run, never a fabricated "all clear".

**Live wiring is now in place**: a per-tenant
:class:`~assurance.models.PostureBinding` binds a real read-only :class:`Fetcher`
to a resource URL and a read-credential encrypted at rest, and a configured domain
then fetches and evaluates against it. A domain with no binding and no key stays
inert, exactly as before — ``connected: false`` and the catalog only.
"""

from __future__ import annotations

from abc import ABC
from dataclasses import dataclass, field as dataclass_field
import copy
import time
from collections import Counter
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

# Reuse — never redefine — the risk-band vocabulary and the evidence taxonomy.
from ..capability import RISK_BASELINE, RISK_ELEVATED, RISK_HIGH, _RISK_ORDER, _max_risk
from ..connectors.base import DEFAULT_DEADLINE_SECONDS, DeadlineExceeded, PageBound, RequestsTransport
from ..models import EvidenceClass, evidence_strength
from . import pages
from .reading import (
    CANNOT_FOLLOW,
    EMPTY_UNSHOWN,
    ENDED,
    ERROR,
    FIELD_WORDS,
    NOT_ASKED,
    NOT_READABLE,
    NOT_SAID,
    NOT_THERE,
    OUR_LIMIT,
    PAGE_REPEATED,
    READ,
    READABLE,
    SOURCE_SAID,
    Reading,
    access,
    field_word,
    standing,
)

# ---------------------------------------------------------------------------
# Status vocabulary — the honest verdict of a single check
# ---------------------------------------------------------------------------

#: The check observed data that shows no gap for it. NOT "secure" — only the
#: observed absence of the specific gap this check looks for.
STATUS_PASS = "pass"
#: The check observed data that shows a gap — the finding to act on.
STATUS_GAP = "gap"
#: The check had no data to judge (nothing was fetched for it, or the datum was
#: absent). An honest not-known — never silently a pass.
STATUS_UNKNOWN = "unknown"

# gap first (act on it), then unknown (close the gap in knowledge), then pass.
_STATUS_ORDER = {STATUS_GAP: 0, STATUS_UNKNOWN: 1, STATUS_PASS: 2}


# ---------------------------------------------------------------------------
# The read-only transport seam — the only thing that ever touches the network
# ---------------------------------------------------------------------------


@runtime_checkable
class Response(Protocol):
    """The minimal response shape a domain reads back from a fetch: a status code
    and a JSON body. ``requests.Response`` satisfies it, and so does the tiny fake
    the tests inject — the domains depend on this protocol, never on a concrete
    HTTP library. ``headers``, where the response has them, are read for a mark that
    there are more pages (:mod:`.pages`)."""

    status_code: int

    def json(self) -> Any: ...


@runtime_checkable
class Fetcher(Protocol):
    """The single **read-only** I/O primitive a domain is given. One ``fetch``
    call, naming the resource to read and optional query params. The real one wraps
    an HTTP client; the test one records the call and returns a canned
    :class:`Response`. Injecting it is what keeps the domains free of any hardcoded
    network access — and lets a test prove an inert domain fetched nothing at all."""

    def fetch(self, resource: str, *, params: dict | None = None) -> Response: ...


class RequestsFetcher:
    """The production :class:`Fetcher`: a thin, read-only wrapper over
    ``requests.get``.

    It is **never constructed at import** and **never invoked unless a caller both
    builds it and passes it to a *configured* domain** — an unconfigured domain
    short-circuits in :meth:`PostureAssessment.assess` before any fetcher is
    touched. It carries a (connect, read) timeout so a hung upstream cannot pin a
    worker, mirroring the connector transport, and the transport's own total limit
    (``ASSURANCE_CONNECTOR_DEADLINE_SECONDS``): one fetch, over all its pages
    (:meth:`until`), ends there, name resolution included, however slowly the source
    answers. No base URL lives here: the URL is always the one a domain formats from
    its injected config.

    A per-tenant :class:`~assurance.models.PostureBinding` supplies the base URL and
    the read-credential (as an ``Authorization`` header) for a configured domain;
    with no binding and no key, no domain is configured, so this class is never
    exercised against a live service.
    """

    def __init__(self, base_url: str | None = None, headers: dict | None = None,
                 timeout: tuple[float, float] = (3.05, 10.0), deadline: float | None = None) -> None:
        self.base_url = base_url
        self.headers = headers or {}
        self.timeout = timeout
        if deadline is None:
            from ..dispatch import connector_deadline

            deadline = connector_deadline()
        self.deadline = deadline
        self.ends: float | None = None

    def until(self, ends: float) -> RequestsFetcher:
        """This fetcher for one fetch: every page of it is answered by ``ends``, on the
        monotonic clock, or not at all."""
        one = copy.copy(self)
        one.ends = ends
        return one

    def fetch(self, resource: str, *, params: dict | None = None) -> Response:
        # Imported lazily so merely importing this package pulls in no HTTP client
        # and nothing here can be mistaken for a call site. safety.outbound follows
        # no redirect (a read of the source the binding names, whose token went to
        # wherever Location pointed), and reads no .netrc or proxy from the
        # environment: a .netrc login replaced the binding's own Authorization.
        from safety import outbound

        base = (self.base_url or "").rstrip("/")
        url = f"{base}/{resource.lstrip('/')}" if base else resource
        left = self.deadline if self.ends is None else self.ends - time.monotonic()
        if left <= 0:
            raise DeadlineExceeded("no time was left for this page")
        # The connectors' transport stops waiting at the limit wherever the call is, a name
        # that does not resolve included; ``total=`` shuts the call's sockets down at it.
        return RequestsTransport(self.timeout, left).within_deadline(
            outbound.get, url, headers=self.headers, params=params, timeout=self.timeout, total=left,
            limit=outbound.ANSWER_LIMIT)


# ---------------------------------------------------------------------------
# Config — read from settings/env, never from source defaults
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PostureConfig:
    """Base for a domain's configuration. A concrete config names the fields a
    domain needs to reach its source (an account/base URL and a token) and answers
    one question: :meth:`is_configured`. It is built from settings/env by the
    domain's ``config_from_settings`` classmethod — **no field carries a source
    default**, so an unconfigured environment yields a config that reports
    not-configured rather than a plausible-looking live target. The base is
    conservative: never configured, so a subclass must state its own requirement
    explicitly and can never accidentally look ready."""

    def is_configured(self) -> bool:
        return False


# ---------------------------------------------------------------------------
# A check — one curated posture question, and a finding — its honest answer
# ---------------------------------------------------------------------------


# An evaluator reads the resource payload a domain fetched (a dict, or ``None`` when
# nothing was fetched for the resource) and returns ``(status, evidence_class,
# detail)``. It is a pure function of its input: deterministic, side-effect-free,
# and honest — it returns ``unknown`` when the datum it needs is absent, and it
# only ever claims ``technically_verified`` when the payload carries a measured
# behaviour (a probe/handshake result), never for plain configuration.
Evaluator = Callable[[Any], "tuple[str, str, str]"]


@dataclass(frozen=True)
class PostureCheck:
    """One curated posture check — a code constant. ``key`` is its stable id,
    ``severity`` the risk band a *gap* on it carries (reusing the capability
    vocabulary), ``resource`` the read it is evaluated against, ``category`` its
    grouping, ``description`` what it looks for, and ``evaluate`` the pure
    evaluator that turns the fetched datum into ``(status, evidence_class,
    detail)``."""

    key: str
    title: str
    severity: str
    resource: str
    category: str
    description: str
    #: The list of the resource the check reads.
    field: str = ""
    evaluate: Evaluator = dataclass_field(compare=False, repr=False, default=lambda _data: (
        STATUS_UNKNOWN, EvidenceClass.NOT_DOCUMENTED.value, "no evaluator"))

    def catalog_dict(self) -> dict:
        """The check as it appears in a catalog (what a domain *would* assess) —
        no result, so it is safe to surface even when the domain is inert."""
        return {
            "check": self.key,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "resource": self.resource,
            "description": self.description,
        }


@dataclass(frozen=True)
class PostureFinding:
    """The honest answer to one check over observed data: its ``status``
    (``pass`` / ``gap`` / ``unknown``), the ``severity`` band it carries, the
    :class:`~assurance.models.EvidenceClass` that reflects *how it was determined*,
    a human-readable ``detail`` free of any secret value, and the ``resource`` and
    ``category`` it belongs to."""

    check: str
    title: str
    status: str
    severity: str
    evidence_class: str
    detail: str
    resource: str
    category: str
    #: The list the check read, and what is known of it (:data:`.reading.FIELD_WORDS`).
    field: str = ""
    field_state: str = NOT_ASKED

    def as_dict(self) -> dict:
        try:
            evidence_label = EvidenceClass(self.evidence_class).label
        except ValueError:
            evidence_label = self.evidence_class
        return {
            "check": self.check,
            "title": self.title,
            "status": self.status,
            "severity": self.severity,
            "evidence_class": self.evidence_class,
            "evidence_class_label": evidence_label,
            "detail": self.detail,
            "resource": self.resource,
            "category": self.category,
            "field": self.field,
            "field_state": self.field_state,
            "field_state_words": FIELD_WORDS[self.field_state],
        }


# ---------------------------------------------------------------------------
# Evaluator helpers — the shared honesty of turning a datum into a verdict
# ---------------------------------------------------------------------------


def unknown(detail: str) -> "tuple[str, str, str]":
    """A check with no data to judge: ``unknown``, at the weakest evidence class
    (``not_documented``). The single honest answer when a resource was not fetched
    or the datum it needs is absent — never a pass."""
    return STATUS_UNKNOWN, EvidenceClass.NOT_DOCUMENTED.value, detail


def config_pass(detail: str) -> "tuple[str, str, str]":
    """Observed configuration shows no gap for this check: ``pass`` at
    ``configuration_verified``. A pass is the observed absence of *this* gap, not a
    claim the system is secure."""
    return STATUS_PASS, EvidenceClass.CONFIGURATION_VERIFIED.value, detail


def config_gap(detail: str) -> "tuple[str, str, str]":
    """Observed configuration shows a gap: ``gap`` at ``configuration_verified`` —
    we saw the misconfiguration in the data we read."""
    return STATUS_GAP, EvidenceClass.CONFIGURATION_VERIFIED.value, detail


def measured_pass(detail: str) -> "tuple[str, str, str]":
    """A measured behaviour shows no gap: ``pass`` at ``technically_verified`` —
    reserved for a payload that carries an actual probe/handshake result, not mere
    configuration."""
    return STATUS_PASS, EvidenceClass.TECHNICALLY_VERIFIED.value, detail


def measured_gap(detail: str) -> "tuple[str, str, str]":
    """A measured behaviour shows a gap: ``gap`` at ``technically_verified`` — the
    behaviour was actually observed to fail, not merely configured badly."""
    return STATUS_GAP, EvidenceClass.TECHNICALLY_VERIFIED.value, detail


# -- the rows of a list -------------------------------------------------------------
#
# A check over a list passes only when every row of it was judged. A list that is null,
# absent or no list, a row that is not an object, and a row without the field the check
# judges, or with a value it cannot read there, were each taken as "nothing wrong here".
# Each is missing data now: counted, said, and never a pass. A gap seen on another row
# stays a gap, and says beside it how many rows were not judged.

#: Why a row was not judged, as the report says it.
UNREAD = "could not be read"
UNMEASURED = "carried no measured result"
#: The same for a row that lacks the field the check judges: three reasons, kept apart.
ROW_WORDS = {
    NOT_THERE: "did not hold the field that is judged",
    NOT_READABLE: "held a field this account may not read",
    NOT_ASKED: "held a field that was not asked for",
}

#: What a check says of one row: True, a gap; False, no gap; None, a row the check is not
#: about; or why it could not be judged (:data:`UNREAD`, :data:`UNMEASURED`, :data:`ROW_WORDS`).
RowJudge = Callable[[dict], "bool | str | None"]


def unread(row: dict, field_name: str) -> str:
    """Why ``field_name`` of ``row`` gives no answer: what the row says of it itself, that
    it is not there, or a value this check cannot read."""
    said = access(row, field_name)
    if said in (NOT_READABLE, NOT_ASKED):
        return ROW_WORDS[said]
    return UNREAD if field_name in row else ROW_WORDS[NOT_THERE]


def gap_when_set(row: dict, field_name: str) -> "bool | str":
    """A row whose ``field_name`` is a gap when it is set. Only a stated ``false`` is none."""
    value = row.get(field_name)
    return True if value else False if value is False else unread(row, field_name)


def gap_when_off(row: dict, field_name: str) -> "bool | str":
    """A row whose ``field_name`` is a gap when it is off. Only a stated ``true`` is none."""
    value = row.get(field_name)
    return True if value is False else False if value is True else unread(row, field_name)


def _listed(data: Any, key: str, absent: str) -> "tuple[list, None] | tuple[None, tuple[str, str, str]]":
    """``(the list under key, None)``, or ``(None, unknown)`` when the answer has none."""
    if not isinstance(data, dict) or key not in data:
        return None, unknown(absent)
    rows = data[key]
    if isinstance(rows, list):
        return rows, None
    return None, unknown(f"{absent}: its list is {'null' if rows is None else 'not a list'}")


def _not_judged(rows: list, skipped: Counter) -> str:
    """How many of ``rows``, and of the pages they came on, were not judged; blank for none."""
    said = [f"{n} of {len(rows)} rows {why}" for why, n in sorted(skipped.items())]
    without = getattr(rows, "without", 0)
    if without:
        said.append(f"{without} of the pages read held no such list")
    return " and ".join(said)


def _verdict(gap: "tuple[str, str, str] | None", clear: "tuple[str, str, str]", aside: str) -> "tuple[str, str, str]":
    """A gap with what was not judged beside it; a pass only when nothing is."""
    if gap is not None:
        return (gap[0], gap[1], f"{gap[2]}; {aside}") if aside else gap
    return unknown(f"{aside}; no gap was seen on the rest") if aside else clear


def judge_rows(
    data: Any, key: str, absent: str, judge: RowJudge,
    gap: "Callable[[list[dict]], tuple[str, str, str]]", clear: "tuple[str, str, str]", *, none: str = "",
) -> "tuple[str, str, str]":
    """A check of each row of the list under ``key``. ``gap`` is given the rows that are
    one; ``clear`` is the answer when every row was judged and none is. ``none``: what is
    said, as ``unknown``, where the check needs a row to judge and had not one."""
    rows, missing = _listed(data, key, absent)
    if rows is None:
        return missing
    gaps, judged, skipped = [], 0, Counter()
    for row in rows:
        said = judge(row) if isinstance(row, dict) else UNREAD
        if isinstance(said, str):
            skipped[said] += 1
        elif said is not None:
            judged += 1
            if said:
                gaps.append(row)
    aside = _not_judged(rows, skipped)
    if none and not judged:
        return unknown(f"{none}; {aside}" if aside else none)
    return _verdict(gap(gaps) if gaps else None, clear, aside)


def judge_presence(
    data: Any, key: str, absent: str, gap: "Callable[[list], tuple[str, str, str]]", clear: "tuple[str, str, str]",
) -> "tuple[str, str, str]":
    """A check of a list whose every row IS the gap, whatever is in it: one that is not an
    object is still counted as one, and said to be unreadable."""
    rows, missing = _listed(data, key, absent)
    if rows is None:
        return missing
    aside = _not_judged(rows, Counter(UNREAD for row in rows if not isinstance(row, dict)))
    return _verdict(gap(rows) if rows else None, clear, aside)


def judge_after(
    data: Any, flag_name: str, absent: str, not_done: str, unsaid: str, judge: "Callable[[], tuple[str, str, str]]",
) -> "tuple[str, str, str]":
    """A check that passes only once ``flag_name`` says so (a scan was run, a baseline
    exists). The list is the evidence: what it holds is a gap whatever the flag says, and
    a flag that contradicts it, or says neither yes nor no, is said beside it."""
    if not isinstance(data, dict):
        return unknown(absent)
    status, evidence_class, detail = judge()
    said = pages.flag(data.get(flag_name))
    if said is True:
        return status, evidence_class, detail
    if status == STATUS_GAP:
        beside = f"the same answer says that {not_done}" if said is False else unsaid
        return status, evidence_class, f"{detail}; {beside}"
    return unknown(absent if flag_name not in data else not_done if said is False else unsaid)


def kinds_of(rows: list) -> str:
    """The kinds a list of indicators names, never a value."""
    return ", ".join(sorted({str(row.get("type", "unknown")) for row in rows if isinstance(row, dict)})) or "unknown"


# ---------------------------------------------------------------------------
# The assessment interface
# ---------------------------------------------------------------------------


class PostureAssessment(ABC):
    """The stable, read-oriented posture interface for one domain. A concrete
    domain declares a curated list of :class:`PostureCheck` constants and evaluates
    them against the data an injected :class:`Fetcher` reads.

    The inert-by-default contract lives in :meth:`assess` so every domain gets it
    for free: when :attr:`config` is not configured, :meth:`assess` returns the
    ``connected: false`` report — the catalog of checks it *would* run, no findings
    fabricated — and the fetcher is **never touched**, so no fetch is made.
    Subclasses provide :attr:`CHECKS` (and may override :meth:`_resource_params`);
    they never re-implement the guard."""

    #: The stable registry name for this domain (e.g. ``"cloud"``).
    name: str = "posture"
    #: A human-readable label for the domain.
    label: str = "Posture"
    #: The concrete config dataclass this domain reads.
    config_class: type[PostureConfig] = PostureConfig
    #: The curated posture checks this domain runs. A subclass sets this.
    CHECKS: tuple[PostureCheck, ...] = ()

    #: The config field that carries the secret read-credential. A per-tenant
    #: binding stores this one field encrypted at rest, the rest in the clear.
    secret_field: str = "token"

    #: The non-secret config fields a per-tenant binding stores in the clear (the
    #: account/URL/scoping fields). The secret field is deliberately NOT listed.
    settings_fields: tuple[str, ...] = ()

    def __init__(self, config: PostureConfig) -> None:
        self.config = config

    @property
    def configured(self) -> bool:
        return self.config.is_configured()

    @classmethod
    def config_from_settings(cls) -> PostureConfig:
        """Build this domain's config from Django settings/env. Subclasses override
        to read their own keys; the base returns a never-configured config so a
        domain with no override is inert rather than crashing."""
        return cls.config_class()

    @classmethod
    def config_from_binding(
        cls, settings_values: dict, secret: str | None
    ) -> PostureConfig:
        """Build this domain's frozen config from a per-tenant binding: the
        non-secret ``settings_values`` (account/URL/scoping) plus the decrypted
        ``secret`` (or ``None`` when the binding has no usable read-credential —
        the config then reports not-configured, so the domain stays inert). No
        secret ever appears in ``settings_values``; it arrives only here, in
        memory, at build time."""
        kwargs = {
            field: settings_values.get(field)
            for field in cls.settings_fields
            if settings_values.get(field) not in (None, "")
        }
        if secret:
            kwargs[cls.secret_field] = secret
        return cls.config_class(**kwargs)

    # -- resources ---------------------------------------------------------

    def resources(self) -> tuple[str, ...]:
        """The distinct resources this domain reads — one fetch each — derived from
        its checks, in stable first-seen order."""
        seen: dict[str, None] = {}
        for check in self.CHECKS:
            seen.setdefault(check.resource, None)
        return tuple(seen)

    def _resource_params(self, resource: str) -> dict | None:
        """Optional query params for a resource fetch. The base sends none; a
        domain overrides if a read needs scoping."""
        return None

    # -- the inert-by-default guard ---------------------------------------

    def assess(self, *, fetcher: Fetcher | None = None, kept: Callable[[dict[str, Reading]], dict] | None = None) -> dict:
        """Assess this domain and return a computed, JSON-safe report.

        The inert-by-default guard lives here: an **unconfigured** domain returns
        :meth:`_not_connected_report` immediately and **never touches** the
        fetcher — no read is made. When configured, the injected fetcher (a real
        one supplied by the caller, or, if the caller passed none, a
        :class:`RequestsFetcher` built lazily) reads each resource, to its last page
        where the answer has more than one, and the checks are evaluated against what
        came back. A fetch that fails is treated as *no data* — the checks over it read
        ``unknown``, never a crash — and one that was not read to the end is never a
        pass (:meth:`_fetch_all`). ``kept``, where the caller has a record of this
        domain's reads, is given how each resource was read and answers with the record
        after it, so the report says what must be read anew and since when.
        """
        if not self.configured:
            return self._not_connected_report()
        if fetcher is None:
            # Only reached for a *configured* domain when the caller passed no
            # fetcher. The view always injects one (built from the per-tenant
            # binding), so this default is the fallback path, not the norm.
            fetcher = RequestsFetcher()
        data, readings = self._fetch_all(fetcher)
        return self._connected_report(data, readings, kept(readings) if kept is not None else {})

    # -- reports -----------------------------------------------------------

    def _not_connected_report(self) -> dict:
        """The honest inert report: not connected, no findings fabricated, and the
        catalog of checks this domain *would* run once credentials are supplied."""
        catalog = sorted(
            (c.catalog_dict() for c in self.CHECKS),
            key=lambda c: (_RISK_ORDER.index(c["severity"]), c["check"]),
        )
        return {
            "domain": self.name,
            "domain_label": self.label,
            "connected": False,
            "detail": f"{self.name} posture source not configured",
            "checks": catalog,
            "findings": [],
            "reading": [],
            "summary": {
                "connected": False,
                "planned": len(catalog),
                "total": 0,
                "pass": 0,
                "gap": 0,
                "unknown": 0,
                "gaps_by_severity": {RISK_HIGH: 0, RISK_ELEVATED: 0, RISK_BASELINE: 0},
                "max_risk": RISK_BASELINE,
            },
        }

    def _fetch_all(self, fetcher: Fetcher) -> tuple[dict[str, Any], dict[str, Reading]]:
        """``(data, readings)``: what was read of every resource, and how each read ended.
        A failed or non-2xx read yields ``None`` for that resource, so its checks read
        ``unknown`` rather than crashing.

        The first page of every resource is read whatever the others took; the pages
        after it share one :class:`~assurance.connectors.base.PageBound`. Each resource's
        fetch ends at its own deadline of the bound's seconds, so the whole read takes at
        most that for each resource."""
        bound = PageBound(float(getattr(fetcher, "deadline", DEFAULT_DEADLINE_SECONDS) or DEFAULT_DEADLINE_SECONDS))
        data: dict[str, Any] = {}
        readings: dict[str, Reading] = {}
        for resource in self.resources():
            data[resource], readings[resource] = self._fetch_one(fetcher, resource, bound)
        return data, readings

    def _fetch_page(self, fetcher: Fetcher, resource: str, params: dict | None) -> tuple[Any, pages.Said] | Reading:
        """One page of ``resource`` and what it says of the rest, or how the read ended when
        the page could not be read."""
        from safety.outbound import AnswerTooLarge

        try:
            response = fetcher.fetch(resource, params=params)
        except AnswerTooLarge as exc:
            return Reading(OUR_LIMIT, why=str(exc))
        except Exception:  # noqa: BLE001 — a read failure is missing data, not a crash
            return Reading(ERROR)
        try:
            status = int(response.status_code)
            if not (200 <= status < 300):
                return Reading(ERROR, refused=status in (401, 403))
            body = response.json()
            if not isinstance(body, dict):
                return Reading(ERROR)
            return body, pages.said(body, getattr(response, "headers", None), status)
        except Exception:  # noqa: BLE001 — an unreadable body is missing data
            return Reading(ERROR)

    def _fetch_one(self, fetcher: Fetcher, resource: str, bound: PageBound) -> tuple[Any, Reading]:
        """``(body, reading)``: every page of ``resource`` that was read, as one answer, and
        how the read ended. All its pages are one fetch with one deadline, the bound's
        seconds from here."""
        ends = time.monotonic() + bound.seconds
        until = getattr(fetcher, "until", None)
        fetcher = until(ends) if callable(until) else fetcher
        first = self._resource_params(resource)
        read = self._fetch_page(fetcher, resource, first)
        bound.pages += 1
        if isinstance(read, Reading):
            if not read.why and time.monotonic() >= ends:
                return None, Reading(OUR_LIMIT, why=(
                    f"the read stopped at its limit of time ({bound.seconds:g} seconds) before the first page was answered"))
            return None, read
        body, last = pages.opened(read[0]), read[1]
        asked, seen, total, count = [first or {}], [pages.lists(read[0])], last.total, 1

        def part(ended: str, why: str) -> tuple[dict, Reading]:
            much = "only the first page was read" if count == 1 else f"only the first {count} pages were read"
            return body, Reading(ended, count, f"{much}: {why}")

        stopped = (f"the read stopped at its limit of pages or of time ({bound.seconds:g} seconds), "
                   "and the answer says there is more")
        while last.more:
            if last.follow is None:
                return part(CANNOT_FOLLOW, "the answer says there is more, and not in a way this read can follow")
            params = {**(first or {}), **last.follow}
            if params in asked:
                return part(PAGE_REPEATED, "the answer names a page that was already read as the next one")
            if bound.reached() or time.monotonic() >= ends:
                return part(OUR_LIMIT, stopped)
            asked.append(params)
            read = self._fetch_page(fetcher, resource, params)
            bound.pages += 1
            if isinstance(read, Reading):
                if read.why:
                    return part(OUR_LIMIT, f"the answer says there is more, and {read.why}")
                if time.monotonic() >= ends:
                    return part(OUR_LIMIT, stopped)
                return part(ERROR, "the answer says there is more, and the next page could not be read")
            if pages.lists(read[0]) and pages.lists(read[0]) in seen:
                return part(PAGE_REPEATED, "the next page holds the same rows as a page that was already read")
            seen.append(pages.lists(read[0]))
            if not pages.join(body, read[0], count):
                return part(ERROR, "the next page does not fit the ones before it")
            count, last = count + 1, read[1]
            total = max((n for n in (total, last.total) if n is not None), default=None)
        why = pages.short_of(body, last, total, followed=count > 1)
        if why:
            return part(CANNOT_FOLLOW, why)
        if last.ended or count > 1 or pages.reached(body, total):
            return body, Reading(SOURCE_SAID, count)
        return body, Reading(NOT_SAID, count)

    def _judge(self, check: PostureCheck, payload: Any, reading: Reading) -> tuple[str, str, str, str]:
        """``(status, evidence class, detail, the word for its list)`` of one check. A pass
        needs a list that ended by the source's own word and, where the list is empty, an
        account that is shown to see entries. A gap that was seen stays a gap."""
        status, evidence_class, detail = check.evaluate(payload)
        word = field_word(payload, check.field, reading)
        if word in (NOT_READABLE, NOT_ASKED) and status == STATUS_UNKNOWN:
            detail = f"{detail}: {FIELD_WORDS[word]}"
        if reading.why and status == STATUS_GAP:
            detail = f"{detail}; {reading.why}, so there may be more"
        elif reading.why:
            seen = "no gap was seen on what was read" if status == STATUS_PASS else detail
            status, evidence_class, detail = unknown(f"{reading.why}; {seen}")
        elif status == STATUS_PASS:
            short = "" if reading.whole else ENDED[reading.ended]
            if not payload.get(check.field) and access(payload, check.field) != READABLE:
                empty = FIELD_WORDS[word] if word != READ else EMPTY_UNSHOWN
                short = f"{short}; {empty}" if short else empty
            if short:
                status, evidence_class, detail = unknown(f"{short}; no gap was seen on what was read")
        return status, evidence_class, detail, word

    def _connected_report(self, data: dict[str, Any], readings: dict[str, Reading], kept: dict) -> dict:
        """Evaluate every check against the fetched data into an honest report, with how
        much was read of each resource beside the findings (:meth:`_judge`)."""
        findings: list[PostureFinding] = []
        for check in self.CHECKS:
            status, evidence_class, detail, word = self._judge(
                check, data.get(check.resource), readings[check.resource])
            findings.append(
                PostureFinding(
                    check=check.key,
                    title=check.title,
                    status=status,
                    severity=check.severity,
                    evidence_class=evidence_class,
                    detail=detail,
                    resource=check.resource,
                    category=check.category,
                    field=check.field,
                    field_state=word,
                )
            )
        # Most actionable first: gap, then unknown, then pass; within a status, the
        # more concerning severity band first; then the check key for stability.
        findings.sort(
            key=lambda f: (_STATUS_ORDER.get(f.status, 3), _RISK_ORDER.index(f.severity), f.check)
        )

        gaps_by_severity = {RISK_HIGH: 0, RISK_ELEVATED: 0, RISK_BASELINE: 0}
        max_risk = RISK_BASELINE
        for f in findings:
            if f.status == STATUS_GAP:
                gaps_by_severity[f.severity] = gaps_by_severity.get(f.severity, 0) + 1
                max_risk = _max_risk(max_risk, f.severity)

        summary = {
            "connected": True,
            "planned": len(self.CHECKS),
            "total": len(findings),
            "pass": sum(1 for f in findings if f.status == STATUS_PASS),
            "gap": sum(1 for f in findings if f.status == STATUS_GAP),
            "unknown": sum(1 for f in findings if f.status == STATUS_UNKNOWN),
            "gaps_by_severity": gaps_by_severity,
            "max_risk": max_risk,
            # The weakest evidence behind any finding — the honest confidence floor,
            # in the same spirit as the evidence taxonomy elsewhere.
            "weakest_evidence": _weakest_evidence(findings),
        }
        return {
            "domain": self.name,
            "domain_label": self.label,
            "connected": True,
            "checks": sorted(
                (c.catalog_dict() for c in self.CHECKS),
                key=lambda c: (_RISK_ORDER.index(c["severity"]), c["check"]),
            ),
            "findings": [f.as_dict() for f in findings],
            "reading": [
                {
                    "resource": resource,
                    **reading.as_dict(),
                    **standing(kept.get(resource) or {"ended": reading.ended}),
                }
                for resource, reading in readings.items()
            ],
            "summary": summary,
        }


def _weakest_evidence(findings: list[PostureFinding]) -> str | None:
    """The weakest evidence class among findings — the honest floor. ``None`` when
    there are no findings."""
    if not findings:
        return None
    return max((f.evidence_class for f in findings), key=evidence_strength)
