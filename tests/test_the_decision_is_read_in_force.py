"""The decision is read in force, and never off the bare column.

``Deployment.decision`` is one half of what is in force. The other is the head of the
deployment's transition log: a row written back beneath its log holds the decision from
before the log's last move (``assurance.revision``). A pause can stand in the log alone, and
so can its lift. Two readers took the column by itself, with nothing holding the row to its
log first:

- the background run of the dispatch a blocking decision owes. A pause owes one. With the
  pause in the log and READY in the row, the run read that nothing blocked, and settled the
  dispatch the pause owed as withdrawn: nothing was pushed, and nothing said so. And its
  check before every push read a decision that had been lifted as one that still asked;
- the decision shown beside an Economic Exposure ROI.

Each now reads what is in force through ``assurance.revision``, in the one statement it
already made. The code is read for the rest: a new read of the bare column fails here until
it goes through there too, or is named with why its instance is reconciled first.
"""

from __future__ import annotations

import ast
from types import SimpleNamespace

import pytest
from django.db import DatabaseError

from assurance import dispatch
from assurance.decision import recompute_decision
from assurance.models import AssuranceClaim, DecisionDispatchDue, DecisionTransition, Deployment, DispatchAttempt
from tests.test_a_pause_waits_for_no_open_insert import _sources
from tests.test_no_dispatch_holds_back_a_stop import HeldConnector, _admin, _findings, _opted_in, _scanned, with_key

pytestmark = pytest.mark.django_db

D = Deployment.Decision


def _row(dep):
    return Deployment.objects.values_list("decision", "decision_revision").get(pk=dep.pk)


def _moved_in_the_log_alone(dep, to_decision):
    """``dep``'s decision moved to ``to_decision`` in its log, its row left where it was."""
    decision, revision = _row(dep)
    DecisionTransition.objects.create(
        deployment=dep, revision=revision + 1, from_decision=decision, to_decision=to_decision
    )
    return decision


def _connector():
    connector = HeldConnector()
    connector.release.set()
    return connector


def _ready_with_a_dispatch_to_make():
    """A deployment read as READY that would push one finding under a blocking decision."""
    dep = _scanned(_admin())
    _findings(dep, count=1)
    _opted_in(dep)
    assert _row(dep)[0] == D.READY
    return dep


# ------------------------------------------------------------- the check before a push


@with_key
def test_the_dispatch_a_pause_owes_is_made_when_the_pause_is_in_the_log_alone():
    dep = _ready_with_a_dispatch_to_make()
    _moved_in_the_log_alone(dep, D.PAUSED)
    connector = _connector()
    outcome = dispatch.run_blocking_decision_dispatch(dep.pk, transport_factory=connector.factory)
    assert (outcome, connector.finished) == (dispatch.SETTLED, 1)
    assert DispatchAttempt.objects.get(deployment=dep).policy_epoch == D.PAUSED


@with_key
@pytest.mark.parametrize(
    ("row", "log", "pushes"),
    [(D.READY, D.PAUSED, True), (D.NOT_RECOMMENDED, D.READY, False), (D.NOT_RECOMMENDED, None, True)],
    ids=["a pause in the log alone", "lifted in the log alone", "the row level with its log"],
)
def test_the_check_before_every_push_reads_what_is_in_force(row, log, pushes):
    dep = _ready_with_a_dispatch_to_make()
    Deployment.objects.filter(pk=dep.pk).update(decision=row)
    DecisionDispatchDue.objects.create(deployment=dep, owed_since=dep.created_at, requests=1)
    if log is not None:
        _moved_in_the_log_alone(dep, log)
    claim = dispatch._claim(Deployment.objects.get(pk=dep.pk), "this-run")
    assert claim() is pushes
    assert claim.halted == (None if pushes else dispatch._Claim.WITHDRAWN)
    if pushes:
        # And the push is recorded under the authority it is made under.
        assert dispatch.policy_epoch(claim.deployment) == (log or row)


@with_key
@pytest.mark.parametrize("when", ["as the run starts", "before the push"])
def test_nothing_is_pushed_when_what_is_in_force_cannot_be_read(monkeypatch, when):
    dep = _ready_with_a_dispatch_to_make()
    recompute_decision(Deployment.objects.get(pk=dep.pk), paused=True)
    DecisionDispatchDue.objects.create(deployment=dep, owed_since=dep.created_at, requests=1)
    connector = _connector()

    def unreadable(*args, **kwargs):
        raise DatabaseError("the log cannot be read")

    if when == "as the run starts":
        monkeypatch.setattr(dispatch, "deployment_in_force", unreadable)
        with pytest.raises(DatabaseError):  # its background job logs it, and runs it again
            dispatch.run_blocking_decision_dispatch(dep.pk, transport_factory=connector.factory)
    else:
        monkeypatch.setattr(dispatch, "in_force_of", unreadable)
        outcome = dispatch.run_blocking_decision_dispatch(dep.pk, transport_factory=connector.factory)
        assert outcome == dispatch.OWED
        assert "DatabaseError" in DecisionDispatchDue.objects.get(deployment=dep).last_error
    monkeypatch.undo()
    assert connector.started == 0 and not DispatchAttempt.objects.filter(deployment=dep).exists()
    # Nor is it dropped: it is owed, and the next run makes it.
    assert DecisionDispatchDue.objects.filter(deployment=dep).exists()
    outcome = dispatch.run_blocking_decision_dispatch(dep.pk, transport_factory=connector.factory)
    assert (outcome, connector.finished) == (dispatch.SETTLED, 1)


# ------------------------------------------------------------------- the other readers


def test_the_decision_beside_an_roi_is_the_one_in_force():
    from assurance.economics.remediation_service import deployment_decision

    dep = _scanned(_admin())
    _moved_in_the_log_alone(dep, D.PAUSED)
    shown = deployment_decision(SimpleNamespace(deployment_id=dep.pk))
    assert (shown["decision"], shown["blocking"]) == (D.PAUSED, True)


def test_a_claim_records_the_decision_in_force_as_it_is_derived():
    """As it did: the plan builds the receipt first, which reconciles the same instance."""
    from assurance.claims import derive_claims

    dep = _scanned(_admin())
    _moved_in_the_log_alone(dep, D.PAUSED)
    derive_claims(Deployment.objects.get(pk=dep.pk))
    said = set(AssuranceClaim.objects.filter(deployment=dep).current().values_list("assessment", flat=True))
    assert said == {D.PAUSED}


# ------------------------------------------------------------------- the code is read

#: Where the two halves are put together. These read the column because they are what
#: every other reader reads it through.
IN_FORCE = {"assurance/decision.py", "assurance/revision.py"}

#: Every other read of the column, by where it is, and why it is what is in force.
NAMED = {
    ("assurance/admin.py", "DeploymentAdmin"): "a filter, a sort and the read-only fields of the admin's list, over the "
    "stored column, as its comment says; the decision shown beside them is decision_in_force",
    ("assurance/admin.py", "DeploymentAdmin._in_force"): "given to in_force_of with the head of the log",
    ("assurance/admin.py", "DeploymentAdmin.get_fields"): "names the stored column to leave it out of the form",
    **{
        ("assurance/claims.py", deriver): "the plan's own instance, reconciled by the receipt it builds before any "
        "claim is derived (assurance.claims._plan_derive)"
        for deriver in ("_derive_ai_bom", "_derive_data_boundary", "_derive_effective_access")
    },
    ("assurance/dispatch.py", "_Claim.__call__"): "read with the head of the log and given to in_force_of; the instance "
    "it is compared with is set from that",
    ("assurance/dispatch.py", "_blocking_decision_policy"): "its callers' instance is from deployment_in_force, or was "
    "just recomputed",
    ("assurance/dispatch.py", "policy_epoch"): "the finding's deployment, which _dispatch_one reconciles before it asks "
    "(current_decision), and the check before a push again",
    ("assurance/incident.py", "<module>"): "a key of the pack's JSON schema",
    ("assurance/incident.py", "_decision"): "the label of the instance it reconciled the line above (current_decision)",
    ("assurance/management/commands/recompute_chain_decisions.py", "Command.handle"): "what each row held, to count the "
    "rows its recompute moved",
    ("assurance/signals.py", "recompute_decisions_computed_under_another_rule"): "whether a decision was ever stored, for "
    "the upgrade that recomputes each one that was",
    ("assurance/operational.py", "assess_operational"): "DeploymentViewSet.operational_assurance, its one caller, reconciles "
    "the instance it hands over (current_decision)",
    ("assurance/receipt.py", "build_assurance_receipt"): "reconciles the instance itself before it reads it (current_decision)",
    ("assurance/roi.py", "build_executive_summary"): "DeploymentViewSet.executive_summary, its one caller, reconciles the "
    "instance it hands over (current_decision)",
    ("assurance/serializers.py", "DeploymentSerializer.Meta"): "a field of the answer; to_representation reconciles the "
    "instance first (current_decision)",
    ("assurance/views.py", "DeploymentViewSet.recompute"): "the instance recompute_decision just brought level",
    ("assurance/models.py", "<module>"): "DECISION_OWNED_FIELDS, the names a save never writes",
    ("assurance/records/workflow_packages.py", "<module>"): "a field of what a customer posts when they decide on a package, "
    "and no column",
    ("assurance/watching/last_hours.py", "last_hours"): "a sort that puts first what is paused in the row or in the head of "
    "its log; the state it shows is current_decision's",
    ("assurance/watching/waits.py", "<module>"): "the name of the page a person goes to, and no column",
}

#: Not a deployment's column, though it is called the same.
ANOTHERS = {
    "composition": "a Composition's, computed (assurance.composition)",
}

#: Calls that take a column by its name, and calls that take one as a keyword.
_BY_NAME = {"values", "values_list", "only", "defer", "order_by", "distinct", "F", "OuterRef", "getattr", "attrgetter"}
_BY_KEYWORD = {"filter", "exclude", "get", "get_or_create", "Q", "When"}


def _names_the_column(text) -> bool:
    """``decision``, sorted either way, reached through a relation, or looked up on."""
    return isinstance(text, str) and "decision" in text.lstrip("-").split("__")


def _bare_reads(sources) -> dict:
    """Each read of a ``decision`` column in ``sources``, by ``(path, function)``: an
    attribute read, a look-up or a sort that names it, and a list of columns that does.
    ``{where: [lines]}``."""
    found: dict = {}
    for path, text in sources.items():
        if path in IN_FORCE:
            continue
        tree, parents = ast.parse(text), {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
        for node in ast.walk(tree):
            hit = False
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                named = node.attr in ("decision", "get_decision_display")
                hit = named and getattr(node.value, "id", None) not in ANOTHERS
                # `from .decision import`, `assurance.decision`: the module, not a column.
                hit = hit and not (isinstance(node.value, ast.Name) and node.value.id == "assurance")
            elif isinstance(node, ast.Call):
                called = getattr(node.func, "attr", getattr(node.func, "id", None))
                hit = (
                    called in _BY_NAME
                    and any(isinstance(arg, ast.Constant) and _names_the_column(arg.value) for arg in node.args)
                ) or (called in _BY_KEYWORD and any(_names_the_column(keyword.arg) for keyword in node.keywords))
            elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
                hit = any(isinstance(item, ast.Constant) and item.value == "decision" for item in node.elts)
            if hit:
                names, at = [], node
                while at is not None:
                    if isinstance(at, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        names.append(at.name)
                    at = parents.get(at)
                found.setdefault((path, ".".join(reversed(names)) or "<module>"), []).append(node.lineno)
    return found


def test_the_bare_column_is_read_only_where_it_is_named():
    found = _bare_reads(_sources())
    unnamed = {f"{path} ({function})": lines for (path, function), lines in found.items() if (path, function) not in NAMED}
    assert unnamed == {}, (
        "the bare decision column misses a pause that stands in the log alone. Read what is in force "
        "(assurance.revision: published_decision, deployment_in_force; assurance.decision: current_decision), or name "
        f"the place with why its instance is reconciled first: {unnamed}"
    )
    assert set(NAMED) - set(found) == set(), "named, and no longer there"


@pytest.mark.parametrize(
    ("source", "reads"),
    [
        ("dep.decision", True),
        ("finding.deployment.decision", True),
        ("dep.get_decision_display()", True),
        ("getattr(dep, 'decision', None)", True),
        ("Deployment.objects.values_list('decision', flat=True)", True),
        ("rows.values_list('pk', 'deployment__decision')", True),
        ("Deployment.objects.filter(decision='ready')", True),
        ("rows.exclude(deployment__decision__in=['ready'])", True),
        ("rows.order_by('-decision')", True),
        ("Case(When(decision='paused', then=0))", True),
        ("F('decision')", True),
        ("list_filter = ('environment', 'decision')", True),
        ("composition.decision", False),
        ("dep.decision_revision", False),
        ("dep.decision = in_force", False),
        ("Deployment.objects.filter(decision_revision=1)", False),
        ("body = {'decision': held}", False),
        ("body.get('decision')", False),
        ("Log.objects.values_list('to_decision')", False),
        ("published_decision(dep.pk)", False),
    ],
)
def test_the_reader_reads_each_way_the_column_is_read(source, reads):
    assert bool(_bare_reads({"a.py": f"def f():\n    {source}\n"})) is reads
