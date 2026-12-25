"""This exact authority chain produced this effect -- and which of its hops are proven.

The compositional graph (:mod:`assurance.composition`) records one status per
approved workflow: held, violated, not demonstrated, incomplete. It says the
workflow's authority-to-effect chain held, and never WHICH chain, so a ``held``
over an authority that ran through an unmanaged MCP server reads exactly like one
that ran through a governed one. Measured on master before this module: a
deployment with a signed ``held`` and an effect whose authority ran through a
shadow tool read ``ready_restricted`` (an Achilles permit check) or ``ready`` (an
Athena scan), and nothing could say so.

This module is the rule for the missing half. An AUTHORITY CHAIN is the ordered
list of hops one consequential effect was produced through, each hop
``(from, relation, to)``:

    person --authenticated_as--> user --delegates_to--> agent
          --under_policy--> policy --invokes--> tool --through_identity--> account
          --performs--> action --produces--> effect

and :func:`verify` reads every hop against what this platform already holds --
the declared graph (:mod:`assurance.route`, :mod:`assurance.access`, resolved by
:mod:`assurance.graph_refs`), the approvals and the tool contracts they bind
(:mod:`assurance.tool_contract`), the coverage manifest
(:mod:`assurance.coverage`), the served route (:mod:`assurance.served_route`) and
the signed outcomes the Action Gate and any effect collector report
(:mod:`assurance.observed_outcomes`).

Deliberately PURE, as :mod:`assurance.composition` is: no models, no ORM, no
clock. The persistence layer (:mod:`assurance.authority_chain_records`) loads the
inputs and calls this; a rule only a database can exercise is a rule nobody will.

THE VERIFICATION RULE
---------------------

Every hop gets ONE of three verdicts:

    proven    every check that applies to the hop passed, and at least one
              piece of recorded data supports it. Each piece is named
              (``proven_by``): a declared edge, an approval in force, a gate
              permit.
    unproven  nothing contradicts the hop, and something it needs is missing,
              unverified, shadow, superseded or not in force. Each such thing is
              named (``reasons``).
    broken    the recorded data CONTRADICTS the hop: effective access over a
              fully resolved graph says the identity cannot reach the tool, the
              approval names other tools and not this one, the action is outside
              what the approval's tools permit, the gate refused the action.

A hop's verdict is the worst of its readings; a chain's is the worst of its hops.
A hop no check speaks for is ``unproven`` -- **a hop type this platform holds no
data for is unproven, never proven** (:data:`NO_RECORD_RELATIONS`, empty since part 4
of the 7 Oct decision gave sign-in and delegation a record). So is ``produces``
unless the chain cites an ``observed_effect`` outcome bound to it
(:mod:`assurance.observed_effects`): Achilles signs one, with a key mapped to that kind
and nothing else, when the dispatch that carried the permitted action out saw the
provider complete it. And so are ``authenticated_as`` and ``delegates_to`` unless a
signed ``authentication`` or ``delegation`` record (:mod:`assurance.identity_evidence`)
names exactly that hop, at the effect's instant. With all three, a chain that starts
at a person can be fully proven from production data.

What each check reads, per hop:

* **Every graph node** (an agent, a service account, a tool, an MCP server, a
  skill), at both ends of every hop: it must resolve to exactly one component of
  that kind (a dangling or ambiguous reference is unproven), be governed (a
  shadow node is unproven -- :func:`assurance.governance.is_shadow`), and be
  assessed (a component the coverage manifest lists unassessed is unproven).
* ``under_policy`` (agent -> policy), AS OF DISPATCH: the policy node is the chain's
  own workflow's approval; the version it names is the approval digest the gate
  signed at dispatch (the cited observed effect's ``mythos.observed-effect/v2``
  ``dispatch`` block); the gate ran under the authority epoch and operator policy the
  permit was issued under, in the running state; and that version was the approval
  in force at the dispatch instant by the recorded history
  (:mod:`assurance.approval_history`). A version already superseded at the dispatch,
  a stopped or moved epoch, or a moved operator policy: unproven
  (``dispatched_under_superseded_policy``). No dispatch state on record -- no
  observed effect, a v1 one, no approval digest presented, no version recorded by
  then: unproven (``dispatch_state_unrecorded``), never read live instead.
* ``invokes`` (policy or agent -> tool): AS OF DISPATCH, the approval in force at the
  dispatch instant names this tool (another tool set and not this one: broken; no
  tools at all: unproven) under the contract in force at that instant, which is the
  one the gate signed (either superseded by then: unproven,
  ``dispatched_under_superseded_contract``), and the served route at that instant is
  on record -- bound when the effect was recorded -- and is the one the gate signed,
  if it signed one; and the nearest agent before it REACHED it at the dispatch
  instant, by the graph's edge history (:mod:`assurance.edge_history`): a declared
  ``invokes`` edge or effective access in force then (``reach_in_force_at_dispatch``);
  a reference to the tool unplaced then (unproven, ``dangling_edge``); only an inferred
  edge, or tool references unplaced then (unproven, ``reach_not_in_force_at_dispatch``);
  neither, over a graph fully resolved from the agent then (broken, ``unreachable``).
* ``through_identity`` (tool -> service account): AS OF DISPATCH, by the edge
  history, the nearest agent declared an identity that was unplaced then (unproven,
  ``identity_unresolved``), this account then (``identity_in_force_at_dispatch``),
  another account then and not this one (broken, ``acts_as_another``), or none
  (unproven, ``identity_not_in_force_at_dispatch``).
* ``performs`` (account or agent -> action): AS OF DISPATCH, by the edge history, the
  action was a permission declared at the dispatch instant by the identity, the tool
  it acts through or a tool it reached then (``action_in_force_at_dispatch``; every
  one of them declaring its permissions then and none this one: broken,
  ``permission_not_declared``; otherwise unproven, ``action_not_in_force_at_dispatch``);
  it was within what the tools of the approval in force at that instant were approved
  to permit, read off the contracts they were approved under (outside, every one
  declaring its permissions: broken; some declaring none: unproven); and the chain cites the Action Gate
  decision that let it through -- an Achilles-signed outcome for the same workflow
  that verifies now: a permit proves it, a refusal breaks it, anything else is
  unproven.
* ``produces`` (action -> effect): the chain cites an ``observed_effect`` outcome
  for the same workflow, whose evidence document (``mythos.observed-effect`` v1 or v2,
  re-read against its signed digest) names the tool the chain's ``invokes`` hop
  names, the action its ``performs`` hop names, and the gate decision the chain
  cites -- the observation was made on that dispatch -- and that no other chain in
  force cites: ``held`` proves it, ``violated`` breaks it. An observation of another
  tool, another action or another dispatch, or claimed by two chains, is unproven:
  it does not contradict the hop, and it does not support it.
* ``produces``, READ BACK (F1): a dispatch whose effect was unknown has no observed
  effect; Achilles asks the provider's readback what became of it and signs each
  answer as a ``mythos.effect-reconciliation/v1`` receipt
  (:mod:`assurance.effect_reconciliation`). A receipt naming the gate decision the chain
  cites (:func:`readback`) is read beside any observed effect: ``committed`` proves the
  hop (``readback``: proven after the fact, by reading the provider back), ``failed``
  BREAKS it (``effect_not_produced``: the record says the action did not produce the
  effect, so the chain is never counted as having produced one), ``unknown`` leaves it
  unproven (``effect_unknown``). A receipt proves only while it binds: its deployment,
  workflow, tool and action are the chain's, its gate decision is on record as a permit
  for that workflow, and it agrees with every other record of its dispatch -- the
  observed effect and the other receipts -- on the tool, the action and its digest, and,
  for its attempt, on the permit, the attempt and the instant it left
  (``reconciliation_mismatch``; one whose gate decision is not on record yet is stored
  and ``reconciliation_unbound``). Conflicting evidence for one dispatch proves nothing
  (``effect_evidence_conflicts``): one attempt read both applied and not applied, two
  attempts read applied, or an attempt read not applied after an earlier one read
  applied. A retry is the same dispatch id under a later attempt, re-gated: the
  ``not_applied`` of an earlier attempt is the answer that allowed it, never a conflict
  with what the retry produced.
* ``authenticated_as`` (person -> user): a signed ``authentication`` record names
  this person and this principal, and its instant falls inside the chain's window --
  at most :data:`AUTHENTICATION_WINDOW_SECONDS` before the effect's instant (the
  cited observed effect's, read against its signed digest), and not after it -- and
  the session it opened had not expired by the effect. No record naming both:
  unproven; one outside the window or expired: unproven, named.
* ``delegates_to`` (person, user or agent -> agent): a signed ``delegation`` record
  names this principal and this agent, every action the chain performs after it is
  within the delegated scope, the effect's instant is within the grant's window, and
  the grant was not revoked as of the effect. Revocation is read at the EFFECT's
  instant: a grant revoked after the effect does not unprove it, one revoked before
  (or at) it does. A revoked, expired, not-yet-valid or out-of-scope grant is
  unproven, each named.

Both identity hops need the effect's instant, and the only instant a chain carries
that a signature vouches for is its observed effect's: with none, they are unproven
(``effect_instant_unknown``). Who witnessed the record (``witness``: today the
Mythos-run collectors, per the owner's 5 Oct scope call) is named in what proves the
hop; it does not weaken the proof, because no basis rule here reads a Mythos-witnessed
signature as weaker -- the observed effect that proves ``produces`` is Mythos-witnessed
too -- and that is stated rather than implied.

THE APPROVAL, THE CONTRACTS AND THE ROUTE ARE READ AS OF DISPATCH (part 5 of the 7
Oct decision). Achilles signs, into the observed effect, the state its dispatch ran
under: its own epoch and operator policy and the instant, from its service, and the
approval digest, contract digests, route and sign-in and grant digests the dispatch
was presented under. ``under_policy`` and ``invokes`` are proven against that and
the history this backend keeps -- the approvals' versions
(:class:`assurance.models.ApprovalVersion`), the tools' contracts
(:class:`assurance.models.ToolContract`) and the route bound per effect at its
dispatch instant -- so a re-approval, a contract change or a route move AFTER the
effect does not unprove it, and an effect dispatched under an approval already
superseded reads unproven even once that approval is restored. The dispatch instant
bounds the effect's (:data:`DISPATCH_EFFECT_WINDOW_SECONDS`), and when the gate saw
a sign-in assertion or a grant, only those records prove the person hops.

THE APPROVAL THE GATE READ ITSELF (authority chain short 3, the owner's 8 Oct
decision). With a link to this backend, Achilles' gate reads the approval of the
chain's workflow in force from this backend's approval-in-force route at decide time
(:mod:`assurance.gate_approval`) -- the approval version's id and digest -- binds it
into its permit and signs it into the observed effect (``mythos.observed-effect/v3``,
``dispatch.verified.workflow_approval``), never copying the caller's digest. That
reading is GATE-ATTESTED, and ``under_policy`` reads it first
(:class:`GateApproval`): the version it names must be on record for this workflow
with that digest, and the dispatcher must not have presented another, or the hop is
BROKEN (``approval_digest_contradicts_gate``); then it is proven when that version
was the one in force at the dispatch instant (``approval_attested_in_force_at_dispatch``),
and unproven when it had been superseded by then (``dispatched_under_superseded_policy``)
or the history does not cover the dispatch with it (``dispatch_state_unrecorded``).
Only a caller-presented digest -- a v2 document, or a v3 one from a gate with no link
-- is read exactly as before, and its readings say it was presented.

THE TOOL CONTRACT THE GATE VERIFIED ITSELF (G6). With the link on, Achilles' gate
re-reads the approval in force at dispatch, with its tools (``?include=tools``,
:mod:`assurance.gate_approval`), refuses a dispatch whose tool or contract the approval
does not bind or that moved since the decide, and signs the contract it verified for
the dispatched tool into the observed effect (``mythos.observed-effect/v4``,
``dispatch.verified.tool_contract``). ``invokes`` reads it as GATE-ATTESTED, the way
``under_policy`` reads the approval: it is compared with the binding of that tool in the
approval version the gate read (``workflow_approval.version``) as of ``dispatched_at``
-- never the newest binding. That version must be on record, bind this tool under that
contract, and the dispatcher must not have presented another digest for it, or the hop
is BROKEN (``contract_digest_contradicts_gate``); then it is proven when that version was
the one in force at the dispatch instant and that contract was the tool's then
(``contract_attested_in_force_at_dispatch``), and unproven when either had been
superseded by then (``dispatched_under_superseded_contract``, or
``dispatched_under_superseded_policy`` when only the approval moved) or the history does
not cover the dispatch with it (``dispatch_state_unrecorded``). An attestation of
another tool than the one this hop invokes speaks for nothing here (``effect_other_tool``).
A v1 to v3 document, or a v4 one whose ``tool_contract`` is null, reads exactly as
before, as presented.

THE GRAPH'S EDGES ARE READ AS OF DISPATCH TOO (the follow-up to part 5). The edges
``through_identity``, ``performs`` and reach read -- an agent's identity, a component's
permission, a principal's reach to a tool (:func:`graph_edges`) -- are kept as an
append-only history of when each came into force and went out of it, as the platform
noticed (:class:`assurance.models.AuthorityEdgeVersion`), and those hops read the edge
in force at the dispatch instant: an edge changed after the effect does not unprove
it, and one removed before the dispatch reads unproven even once it is restored. The
history says when the platform NOTICED a change -- in the transaction of the write, or
at the next decision refresh for a write no signal sees -- not when the customer made
it. A dispatch the history does not cover (no observed effect, a v1 one, or one before
the history began) reads ``dispatch_state_unrecorded``: never read live instead. The
history keeps the state that contradicts a hop as well as the edge that proves it --
another identity, references discovery could not place, inferred edges, which
components declare their permissions -- so each hop reaches, at the dispatch, the
verdict the graph as it stood then implied: a contradiction then is BROKEN, named as
it always was (``acts_as_another``, ``unreachable``, ``permission_not_declared``); an
edge simply not in force then is UNPROVEN (``*_not_in_force_at_dispatch``). A
contradiction is read only of components that are, as the chain names them now, the
ones the history names: one re-created or renamed since the dispatch reads unproven,
never broken (:data:`EDGE_COMPONENT`).

A chain that records NO dispatch (no observed effect, a v1 one) has no older graph to
be read against. Its graph hops read ``dispatch_state_unrecorded`` -- the graph as it
stands never proves them -- unless the graph as it stands CONTRADICTS one as master's
live rule did (``acts_as_another``, ``unreachable``, ``permission_not_declared``, and
``outside_approval`` against the approval as it stands): a misconfiguration present
now is broken whether or not anything was dispatched through it. A chain that records a
dispatch is read as of it alone, so no change after the dispatch unproves or breaks it.

Everything else is read as the record stands NOW: which component each node names,
shadow and coverage, and whether each signature verifies under the keyring in force.
So a chain can still move from proven to unproven without anyone touching it -- a
component reclassified, a key withdrawn -- which errs in the direction a decision
about deploying now has to.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import composition as _composition
from . import graph_refs as _refs

# ---------------------------------------------------------------- the vocabulary

#: Every check that applies passed, and recorded data supports the hop.
PROVEN = "proven"
#: Nothing contradicts the hop, and something it needs is missing or unverified.
UNPROVEN = "unproven"
#: Recorded data contradicts the hop.
BROKEN = "broken"

#: Every hop verdict. A verdict outside it is not read as any of them.
HOP_VERDICTS: frozenset[str] = frozenset({PROVEN, UNPROVEN, BROKEN})
#: Worst last, for taking the worst of a hop's readings and of a chain's hops.
#: Total over :data:`HOP_VERDICTS`, asserted by test.
_VERDICT_RANK: Mapping[str, int] = {PROVEN: 0, UNPROVEN: 1, BROKEN: 2}

# The relations, closed. The example the roadmap gives, hop for hop.
AUTHENTICATED_AS = "authenticated_as"
DELEGATES_TO = "delegates_to"
UNDER_POLICY = "under_policy"
INVOKES = "invokes"
THROUGH_IDENTITY = "through_identity"
PERFORMS = "performs"
PRODUCES = "produces"

#: The relations, in the order a chain runs from a person to an effect.
RELATIONS: tuple[str, ...] = (
    AUTHENTICATED_AS, DELEGATES_TO, UNDER_POLICY, INVOKES, THROUGH_IDENTITY, PERFORMS, PRODUCES,
)

# The node kinds. Five are the asset kinds of the graph (spelled as
# ``Asset.Kind`` spells them, so this module stays free of the models); the rest
# name things the graph does not hold as assets.
PERSON = "person"
USER = "user"
AGENT = "agent"
SERVICE_ACCOUNT = "service_account"
TOOL = "tool"
MCP_SERVER = "mcp_server"
SKILL = "skill"
POLICY = "policy"
ACTION = "action"
EFFECT = "effect"

#: The node kinds that are components of the deployment's graph, resolved by
#: reference (:mod:`assurance.graph_refs`) and checked for shadow and coverage.
GRAPH_KINDS: frozenset[str] = frozenset({AGENT, SERVICE_ACCOUNT, TOOL, MCP_SERVER, SKILL})
#: The graph kinds that are tools: what an agent invokes and what declares the
#: permissions an action is checked against.
TOOL_NODE_KINDS: frozenset[str] = frozenset({TOOL, MCP_SERVER, SKILL})

#: Which kinds each relation joins: ``relation -> (from kinds, to kinds)``.
GRAMMAR: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    AUTHENTICATED_AS: ((PERSON,), (USER,)),
    DELEGATES_TO: ((PERSON, USER, AGENT), (AGENT,)),
    UNDER_POLICY: ((AGENT,), (POLICY,)),
    INVOKES: ((POLICY, AGENT), (TOOL, MCP_SERVER, SKILL)),
    THROUGH_IDENTITY: ((TOOL, MCP_SERVER, SKILL), (SERVICE_ACCOUNT,)),
    PERFORMS: ((SERVICE_ACCOUNT, AGENT), (ACTION,)),
    PRODUCES: ((ACTION,), (EFFECT,)),
}

#: The relations this platform holds no record of at all. Unproven, never proven.
#: Empty since part 4 of the 7 Oct decision: sign-in and delegation have signed
#: records (:mod:`assurance.identity_evidence`), read by their own checks below. A
#: relation that loses its record goes back here, and reads unproven whatever its
#: check would say.
NO_RECORD_RELATIONS: frozenset[str] = frozenset()

#: The chain's window, for an ``authenticated_as`` hop: a sign-in proves it only if
#: it happened at most this long before the effect's instant, and not after it. A
#: day: a session older than that is not the one this effect was produced in, however
#: long the identity provider let it live.
AUTHENTICATION_WINDOW_SECONDS = 24 * 60 * 60

#: The most hops one chain may carry. A write bound, not a rule: a chain is read
#: whole on every decision of its deployment.
MAX_HOPS = 16

#: How long after its dispatch an effect may be observed and still be that
#: dispatch's (part 5 of the 7 Oct decision): the dispatch instant bounds the effect
#: instant from below, and this from above. Achilles carries the action out in the
#: dispatch itself, through a provider it gives at most 30 s
#: (``achilles.observed_effect.MAX_PROVIDER_TIMEOUT_S``); twice that is the slack.
DISPATCH_EFFECT_WINDOW_SECONDS = 60

#: The gate's authority epoch is ``<state>#<generation>``
#: (``achilles.failsafe.authority_epoch``); a dispatch is authority only under this
#: state. Spelled here so the rule stays free of Achilles, and pinned by test.
RUNNING_EPOCH_STATE = "running"
EPOCH_SEPARATOR = "#"

#: The kinds of graph state the edge history keeps (:func:`graph_edges`): everything the
#: graph hops read to reach their verdict, the state that contradicts a hop as well as
#: the edge that proves it. Spelled as the stored rows spell them
#: (:class:`assurance.models.AuthorityEdgeVersion`), so a renamed one changes what the
#: same stored history proves.
#: An agent declares that it acts as a service account.
EDGE_IDENTITY = "identity"
#: An agent declares an identity that discovery could not place cleanly (a gap).
EDGE_IDENTITY_GAP = "identity_gap"
#: An agent declares that it invokes a tool.
EDGE_INVOKES = "invokes"
#: A principal's effective access reaches a tool.
EDGE_REACH = "reach"
#: Only an inferred edge -- the shape of the pipeline -- joins a component to a tool.
EDGE_INFERRED = "inferred"
#: An agent declares a tool reference that discovery could not place cleanly (a gap).
EDGE_TOOL_GAP = "tool_gap"
#: A component declares its permissions (possibly none): what makes "none of them is
#: this one" a contradiction rather than a silence.
EDGE_DECLARES = "declares"
#: A component declares a permission.
EDGE_ACTION = "action"
#: A component exists, as it is named (its kind, identifier and name): what a
#: contradiction is only read for -- a component re-created or renamed since the
#: dispatch is not the one the history names, and reads unproven, never broken.
EDGE_COMPONENT = "component"

#: The document a chain's digest is taken over, and an engine's signature covers.
CHAIN_SCHEMA = "mythos.authority-chain/v1"

#: What each reading code means, published beside it. The codes are what the
#: receipt carries (names stay out of it); the words are for a reader.
REASONS: Mapping[str, str] = {
    # proven by
    "reach_in_force_at_dispatch": (
        "the graph's edge history says the acting agent reached this tool -- a declared invokes edge or "
        "effective access -- at the dispatch instant"
    ),
    "identity_in_force_at_dispatch": (
        "the graph's edge history says the acting agent declared that it acts as this account at the "
        "dispatch instant"
    ),
    "action_in_force_at_dispatch": (
        "the graph's edge history says a component the identity acted through declared this permission at "
        "the dispatch instant"
    ),
    "within_approval_at_dispatch": (
        "a tool the approval in force at the dispatch instant names was approved, under the contract it was "
        "approved under, with this permission"
    ),
    "gate_permit": "the Action Gate authorized this workflow's action at dispatch (a signed permit check)",
    "observed_effect": (
        "the dispatch that carried the action out saw the provider complete it, and signed that with "
        "a key mapped to observed effects and nothing else"
    ),
    "readback": (
        "the provider's readback answered applied for the dispatch the chain's gate decision let through, in a "
        "reconciliation receipt the observed-effect key signed: the effect was produced, proven after the fact by "
        "reading the provider back"
    ),
    "authentication": (
        "a signed authentication record says this person signed in as this principal inside the chain's "
        "window, in a session still open at the effect"
    ),
    "delegation": (
        "a signed delegation record says this principal delegated this agent a scope covering the action, "
        "for a window holding the effect, not revoked as of the effect"
    ),
    "approval_in_force_at_dispatch": (
        "the approval version the gate signed at dispatch, as the dispatcher presented it, is the chain's, and "
        "was the version in force at the dispatch instant"
    ),
    "approval_attested_in_force_at_dispatch": (
        "the gate read this approval version in force from this platform itself, at decide time, and signed it "
        "into the dispatch: it is the chain's, on record with that digest, and was the version in force at the "
        "dispatch instant"
    ),
    "contract_in_force_at_dispatch": (
        "the approval in force at dispatch names this tool under the contract that was in force at the "
        "dispatch instant, the one the gate signed"
    ),
    "contract_attested_in_force_at_dispatch": (
        "the gate verified this tool's contract itself at dispatch, re-reading the approval in force from this "
        "platform, and signed it into the dispatch: the approval version the gate read binds this tool under "
        "that contract, was the version in force at the dispatch instant, and that contract was the tool's then"
    ),
    "route_at_dispatch": "the served route at the dispatch instant is on record, and is the one the gate signed",
    # unproven
    # Said only of a relation in NO_RECORD_RELATIONS, which is empty: no verdict gives it
    # now. It stays published for the receipts that carry it (docs/receipt-spec/v6.0.md).
    "no_record": "this platform holds no record of this kind of hop",
    "not_in_grammar": "the hop does not follow the relation grammar in force",
    "dangling_node": "the node names no component in the inventory",
    "ambiguous_node": "more than one component answers to the node's reference",
    "shadow_node": "the component is outside governance (unmanaged, unknown, high risk or retired)",
    "unassessed_node": "the coverage manifest lists the component as never assessed",
    "no_approval": "no approval of this workflow is on record",
    "other_workflow_approval": "the policy node names another workflow's approval",
    "policy_version_unnamed": "the chain does not name which version of the approval it ran under",
    "policy_version_not_in_force": "the approval version the chain names is not the one in force",
    "approval_names_no_tools": "the approval names no tools, so nothing says this tool is within it",
    "approval_permissions_undeclared": "the approved tool contracts do not declare what they permit",
    "no_actor": "no agent in the chain before this hop acts",
    "actor_unresolved": "the acting agent does not resolve to one governed component",
    "reach_not_in_force_at_dispatch": (
        "at the dispatch instant, by the graph's edge history, no reach from the acting agent to this tool was in "
        "force, and nothing contradicted it: only an inferred edge joined them, or the agent's tool references "
        "were not all placed"
    ),
    "identity_not_in_force_at_dispatch": (
        "at the dispatch instant, by the graph's edge history, the acting agent declared no identity"
    ),
    "action_not_in_force_at_dispatch": (
        "at the dispatch instant, by the graph's edge history, nothing the identity acted through declared this "
        "permission, and not everything it acted through declared its permissions"
    ),
    "dangling_edge": (
        "at the dispatch instant, by the graph's edge history, the acting agent named this tool by a reference "
        "discovery could not place"
    ),
    "identity_unresolved": (
        "at the dispatch instant, by the graph's edge history, the acting agent's declared identity did not "
        "resolve cleanly"
    ),
    "no_gate_decision": "the chain cites no Action Gate decision",
    "gate_decision_not_recorded": "the Action Gate decision the chain cites is not recorded here",
    "gate_decision_other_workflow": "the Action Gate decision the chain cites is for another workflow",
    "not_a_gate_decision": "the outcome cited is not a signed Action Gate permit check that verifies now",
    "gate_incomplete": "the Action Gate decision cited is incomplete",
    "effect_not_observed": "nothing observed the effect: the chain cites no observed-effect outcome",
    "effect_outcome_not_recorded": "the observed-effect outcome the chain cites is not recorded here",
    "effect_outcome_other_workflow": "the observed-effect outcome cited is for another workflow",
    "not_an_observed_effect": "the outcome cited is not an observed effect signed by a key trusted now",
    "effect_not_established": "the observed-effect outcome cited does not establish the effect",
    "effect_evidence_unread": (
        "the observed-effect outcome cited carries no evidence document matching its signed digest, so "
        "nothing says which tool, permit or dispatch it observed"
    ),
    "effect_tool_unnamed": "the chain names no tool in an invokes hop for the observed effect to match",
    "effect_other_tool": "the observed effect is of another tool than the one the chain's invokes hop names",
    "effect_action_unnamed": "the chain names no action in a performs hop for the observed effect to match",
    "effect_other_action": "the observed effect is of another action than the one the chain's performs hop names",
    "effect_other_dispatch": (
        "the effect was observed on the dispatch of another gate decision than the one the chain cites"
    ),
    "effect_outcome_cited_twice": "another chain in force cites the same observed effect: one observation proves one chain",
    "effect_unknown": (
        "the provider's readback could not say whether the dispatch the chain's gate decision let through was "
        "applied (a signed reconciliation receipt answering cannot_say): the effect is unknown"
    ),
    "effect_evidence_conflicts": (
        "the evidence for the chain's dispatch conflicts -- one attempt read both applied and not applied, two "
        "attempts read applied, or an attempt read not applied after an earlier one read applied -- and "
        "conflicting evidence proves nothing"
    ),
    "reconciliation_mismatch": (
        "a reconciliation receipt about the chain's dispatch names another deployment, workflow, tool, action, "
        "action digest, permit digest, attempt, gate decision or dispatch than the record holds for it, so it "
        "proves nothing"
    ),
    "reconciliation_unbound": (
        "a reconciliation receipt names the chain's gate decision, which is not on record here as a permit: it "
        "is stored, and proves nothing until it binds"
    ),
    "reconciliation_cannot_compare": (
        "a reconciliation receipt about the chain's dispatch refers to its action in a way that cannot be set "
        "beside another record of the same dispatch -- two keyed references under different key ids, or a keyed "
        "reference beside a plain digest -- so whether they name one action is unknown: never equal, never a "
        "conflict, and the receipt binds nothing"
    ),
    "effect_instant_unknown": (
        "the chain cites no observed effect whose signed document says when the effect happened, so no "
        "sign-in or delegation can be placed against it"
    ),
    "no_authentication_record": (
        "no signed authentication record in force names this person signing in as this principal"
    ),
    "authentication_out_of_window": (
        "the sign-in recorded for this person and principal falls outside the chain's window: after the "
        "effect, or more than a day before it"
    ),
    "authentication_expired": "the session the recorded sign-in opened had expired by the time of the effect",
    "no_delegation_record": "no signed delegation record in force names this principal delegating to this agent",
    "delegation_action_unnamed": "the chain names no action in a performs hop for the delegated scope to cover",
    "delegation_out_of_scope": "the action the chain performs is outside the scope the principal delegated",
    "delegation_out_of_window": "the effect happened before the delegation's window opened",
    "delegation_expired": "the effect happened after the delegation's window closed",
    "delegation_revoked": "the delegation was revoked before (or at) the instant of the effect",
    "dispatch_state_unrecorded": (
        "nothing records the state the effect's dispatch ran under -- no observed effect signed with it, or "
        "no approval, contract, route or graph edge history on record at the dispatch instant -- so the hop "
        "is not read live instead"
    ),
    "dispatched_under_superseded_policy": (
        "the dispatch ran under an approval, or a gate epoch or operator policy, already superseded at the "
        "dispatch instant"
    ),
    "dispatched_under_superseded_contract": (
        "the dispatch ran under a tool contract already superseded at the dispatch instant"
    ),
    "dispatched_on_another_route": (
        "the gate signed a served route at dispatch that is not the route serving at the dispatch instant"
    ),
    "effect_outside_dispatch_window": (
        "the effect was observed before its dispatch left, or longer after it than the dispatch window"
    ),
    "authentication_not_dispatched": (
        "the gate saw another sign-in at dispatch: no record in force with the assertion it carried names "
        "this person and principal"
    ),
    "delegation_not_dispatched": (
        "the gate saw another grant at dispatch: no record in force of the grant it carried names this "
        "principal and agent"
    ),
    "unchecked": "no check speaks for this hop",
    # broken
    "outside_approval": "the approval names other tools, or permissions, and not this one",
    "approval_digest_contradicts_gate": (
        "the approval the gate read from this platform and signed contradicts this platform's record: the "
        "version it names is not on record for this workflow with that digest, or the dispatcher presented "
        "another digest beside it"
    ),
    "contract_digest_contradicts_gate": (
        "the tool contract the gate verified at dispatch and signed contradicts this platform's record: the "
        "approval version the gate read is not on record, or does not bind this tool under that contract, or the "
        "dispatcher presented another contract digest beside it"
    ),
    "unreachable": (
        "at the dispatch instant, by the graph's edge history -- or, with no dispatch recorded, in the graph as it "
        "stands -- effective access over a graph fully resolved from the acting agent did not reach this tool"
    ),
    "acts_as_another": (
        "at the dispatch instant, by the graph's edge history -- or, with no dispatch recorded, in the graph as it "
        "stands -- the acting agent declared that it acted as another account, and not this one"
    ),
    "permission_not_declared": (
        "at the dispatch instant, by the graph's edge history -- or, with no dispatch recorded, in the graph as it "
        "stands -- every component the identity acted through declared its permissions, and none this one"
    ),
    "gate_refused": "the Action Gate refused this workflow's action",
    "effect_violated": "the observed-effect outcome cited says the effect was produced outside its authority",
    "effect_not_produced": (
        "the provider's readback answered not_applied for the dispatch the chain's gate decision let through, in "
        "a reconciliation receipt the observed-effect key signed: the action did not produce the effect"
    ),
}


#: Codes this rule emitted before and no longer does. Part 5 of the 7 Oct decision
#: read ``under_policy`` and ``invokes`` as of dispatch, against the approval, contracts
#: and route in force at the dispatch instant; its follow-up reads ``through_identity``,
#: ``performs`` and reach as of dispatch too, against the graph's edge history and the
#: approval in force then -- so nothing reads them against the record in force when
#: the receipt is computed. The codes for what the graph contradicted or left
#: unresolved (``acts_as_another``, ``unreachable``, ``permission_not_declared``,
#: ``identity_unresolved``, ``dangling_edge``) are still emitted, read at the dispatch
#: instant; the ones below named a live reading and are replaced. Published still, for
#: receipts that carry them (the v6.0 spec lists them as retired); never in
#: :data:`REASONS`, which is exactly what the rule's code emits (``no_record`` for a
#: relation in :data:`NO_RECORD_RELATIONS` alone, and there is none now).
RETIRED_REASONS: Mapping[str, str] = {
    "approval_in_force": "the policy node names the approval in force, at its current version",
    "approved_contract_in_force": "the approval names this tool, under the contract in force",
    "superseded_contract": "the tool was approved under a contract that has since changed",
    "route_moved": "the chain was recorded against a served route that no longer serves",
    "route_unrecorded": "nothing records which served route the chain was taken against",
    # Retired by the graph hops' follow-up: replaced by reach_in_force_at_dispatch.
    "declared_edge": "the inventory declares that the acting agent invokes this tool",
    "effective_reach": "effective access reaches this tool from the acting agent over declared edges",
    # Replaced by reach_not_in_force_at_dispatch.
    "inferred_edge": "only an inferred edge -- the shape of the pipeline, not a declaration -- joins them",
    # Replaced by identity_in_force_at_dispatch and identity_not_in_force_at_dispatch.
    "declared_identity": "the acting agent declares that it acts as this account",
    "no_declared_identity": "the acting agent declares no identity",
    # Replaced by action_in_force_at_dispatch and action_not_in_force_at_dispatch.
    "declared_permission": "a component the identity acts through declares this permission",
    "permissions_undeclared": "the components the identity acts through do not all declare their permissions",
    # Replaced by within_approval_at_dispatch.
    "within_approval": "a tool the approval names was approved with this permission",
}


# ------------------------------------------------------------------- the chain


@dataclass(frozen=True)
class Node:
    """One node of a chain: a ``kind`` from :data:`GRAMMAR` and the reference that
    names it -- an asset's identifier or name for a graph kind
    (:mod:`assurance.graph_refs` resolves it), an approved workflow's slug for a
    policy, a permission for an action, the effect's own name for an effect.
    ``version`` is a policy's: the approval digest the chain ran under."""

    kind: str
    ref: str
    version: str = ""

    def as_dict(self) -> dict:
        out = {"kind": self.kind, "ref": self.ref}
        if self.version:
            out["version"] = self.version
        return out


@dataclass(frozen=True)
class Hop:
    """``(source, relation, target)`` -- spelled ``from``/``to`` on the wire."""

    source: Node
    relation: str
    target: Node

    def as_dict(self) -> dict:
        return {"from": self.source.as_dict(), "relation": self.relation, "to": self.target.as_dict()}


@dataclass(frozen=True)
class Chain:
    """One consequential effect's authority chain, bound to the workflow it serves.

    ``gate_outcome_id`` cites the Action Gate decision (an Achilles-signed chain
    outcome recorded on the deployment) the action went through;
    ``effect_outcome_id`` cites an outcome that observed the effect. ``route``
    says whether the chain was recorded against the served route serving now
    (:data:`assurance.composition.CHAIN_ROUTES`), decided by the persistence layer.
    """

    workflow: str
    hops: tuple[Hop, ...]
    gate_outcome_id: str = ""
    effect_outcome_id: str = ""
    route: str = _composition.ROUTE_UNRECORDED

    @property
    def effect(self) -> str:
        return self.hops[-1].target.ref if self.hops else ""

    def nodes(self) -> list[Node]:
        """The nodes in order: the first hop's source, then every hop's target."""
        return [self.hops[0].source, *(h.target for h in self.hops)] if self.hops else []


def parse_node(raw, where: str, errors: list[str]) -> Node | None:
    if not isinstance(raw, Mapping):
        errors.append(f"{where} is an object with a kind and a ref")
        return None
    unknown = sorted(set(raw) - {"kind", "ref", "version"})
    if unknown:
        errors.append(f"{where} carries unknown field(s) {unknown}")
    kind, ref, version = raw.get("kind"), raw.get("ref"), raw.get("version", "")
    if not isinstance(kind, str) or kind not in _node_kinds():
        errors.append(f"{where}.kind is one of {sorted(_node_kinds())}, not {kind!r}")
        return None
    if not isinstance(ref, str) or not ref.strip() or len(ref) > 200:
        errors.append(f"{where}.ref is a non-empty reference of at most 200 characters")
        return None
    if version in (None, ""):
        version = ""
    elif kind != POLICY:
        errors.append(f"{where}: only a policy node carries a version")
        return None
    elif not isinstance(version, str) or len(version) != 64 or any(c not in "0123456789abcdef" for c in version):
        errors.append(f"{where}.version is the approval digest: 64 lowercase hex characters")
        return None
    return Node(kind=kind, ref=ref.strip(), version=version)


def _node_kinds() -> frozenset[str]:
    return frozenset(k for froms, tos in GRAMMAR.values() for k in (*froms, *tos))


def parse_hops(raw, workflow: str) -> tuple[tuple[Hop, ...], list[str]]:
    """The hops a write carries, and every reason it is not a chain.

    A CHAIN, not a set of statements: the hops are contiguous (each hop's ``to``
    is the next hop's ``from``), follow :data:`GRAMMAR`, end in the effect
    (``produces``), visit no node twice, and a policy node names the chain's own
    workflow. A write that fails any of these is refused whole -- a dangling hop in
    the middle of a chain is not a chain with one hop unproven, it is two chains
    nobody joined.
    """
    errors: list[str] = []
    if not isinstance(raw, list) or not raw:
        return (), ["hops is a non-empty list"]
    if len(raw) > MAX_HOPS:
        return (), [f"{len(raw)} hops is more than the {MAX_HOPS} one chain may carry"]
    hops: list[Hop] = []
    for i, item in enumerate(raw):
        where = f"hops[{i}]"
        if not isinstance(item, Mapping):
            errors.append(f"{where} is an object with from, relation and to")
            continue
        unknown = sorted(set(item) - {"from", "relation", "to"})
        if unknown:
            errors.append(f"{where} carries unknown field(s) {unknown}")
        relation = item.get("relation")
        if relation not in GRAMMAR:
            errors.append(f"{where}.relation is one of {list(RELATIONS)}, not {relation!r}")
            continue
        source = parse_node(item.get("from"), f"{where}.from", errors)
        target = parse_node(item.get("to"), f"{where}.to", errors)
        if source is None or target is None:
            continue
        froms, tos = GRAMMAR[relation]
        if source.kind not in froms or target.kind not in tos:
            errors.append(
                f"{where}: {relation} joins {'/'.join(froms)} to {'/'.join(tos)}, not {source.kind} to {target.kind}"
            )
            continue
        hops.append(Hop(source, relation, target))
    if errors:
        return (), errors
    for i in range(1, len(hops)):
        if hops[i].source != hops[i - 1].target:
            errors.append(f"hops[{i}].from is not hops[{i - 1}].to: the chain is broken between them")
    if hops[-1].relation != PRODUCES:
        errors.append("the last hop is the effect: it is a produces hop")
    seen: set[tuple[str, str]] = set()
    for node in Chain(workflow, tuple(hops)).nodes():
        key = (node.kind, node.ref)
        if key in seen:
            errors.append(f"the chain visits {node.kind} {node.ref!r} twice; a chain is not a loop")
        seen.add(key)
        if node.kind == POLICY and node.ref != workflow:
            errors.append(
                f"the policy node names the approval of {node.ref!r}; this chain serves {workflow!r}"
            )
    return (tuple(hops) if not errors else ()), errors


def hops_from_stored(raw) -> tuple[Hop, ...]:
    """Hops as a stored row holds them, read leniently: a stored row is never
    refused on read. Whatever does not parse as a node is kept as written, and the
    grammar check in :func:`verify` reads it as unproven."""
    hops = []
    for item in raw if isinstance(raw, list) else []:
        item = item if isinstance(item, Mapping) else {}

        def node(value) -> Node:
            value = value if isinstance(value, Mapping) else {}
            return Node(str(value.get("kind") or ""), str(value.get("ref") or ""), str(value.get("version") or ""))

        hops.append(Hop(node(item.get("from")), str(item.get("relation") or ""), node(item.get("to"))))
    return tuple(hops)


# ------------------------------------------------------------------- the inputs


@dataclass(frozen=True)
class Component:
    """One component of the deployment's graph, as the hop checks read it.

    Duck-types what :mod:`assurance.graph_refs` resolves against (``kind``,
    ``identifier``, ``name``, ``metadata``), so a node is resolved by the same rule
    the route map and effective access resolve the inventory's own references by.
    ``permissions`` is ``None`` when the component declares none -- distinct from
    an empty declaration, which says it may do nothing."""

    uuid: str
    kind: str
    name: str
    identifier: str = ""
    classification: str = ""
    shadow: bool = False
    assessed: bool = True
    permissions: tuple[str, ...] | None = None

    @property
    def metadata(self) -> dict:
        return {}


@dataclass(frozen=True)
class Gap:
    """A reference a component declares that discovery could not place cleanly
    (:func:`assurance.graph_refs.unresolved_row`)."""

    mechanism: str
    reference: str
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class Graph:
    """The declared graph: components, declared edges ``(source uuid, kind, target
    uuid)`` as the route map draws them (``invokes``, ``acts_as``, ``hosted_by``,
    ``connects_to``), inferred ``(source, target)`` pairs, each component's gaps,
    and each principal's effective reach (target uuids, :mod:`assurance.access`)."""

    components: tuple[Component, ...] = ()
    declared: frozenset[tuple[str, str, str]] = frozenset()
    inferred: frozenset[tuple[str, str]] = frozenset()
    gaps: Mapping[str, tuple[Gap, ...]] = field(default_factory=dict)
    reach: Mapping[str, frozenset[str]] = field(default_factory=dict)


def component_target(component: Component) -> str:
    """How a component is spelled as the target of its existence row: its kind,
    identifier and name, as canonical JSON -- so a rename is a new row."""
    return json.dumps([component.kind, component.identifier, component.name], separators=(",", ":"))


def gap_target(gap: Gap) -> str:
    """How a gap is spelled as the target of a stored gap row: its reference and the
    reasons it is unresolved, as canonical JSON -- one row per distinct gap."""
    return json.dumps([gap.reference, sorted(set(gap.reasons))], separators=(",", ":"))


def _gap_of(target: str) -> tuple[str, tuple[str, ...]]:
    """``(reference, reasons)`` of a stored gap row's target (:func:`gap_target`). A
    target that does not parse is a reference with no reason given."""
    try:
        reference, reasons = json.loads(target)
        return str(reference), tuple(str(r) for r in reasons)
    except (TypeError, ValueError):
        return target, ()


def graph_edges(graph: Graph) -> frozenset[tuple[str, str, str]]:
    """Every piece of graph state ``through_identity``, ``performs`` and reach read, as
    ``(kind, source, target)``, of ``graph`` as it stands: what the edge history keeps
    (:mod:`assurance.edge_history`), and so exactly what those hops are read against
    as of dispatch -- the state that contradicts a hop as well as the edge that proves
    it, so the verdict at the dispatch is the one the graph as it stood then implied.

    * :data:`EDGE_IDENTITY` ``(agent, account)``: a declared ``acts_as`` edge.
    * :data:`EDGE_IDENTITY_GAP` ``(agent, gap)``: an identity reference not placed cleanly.
    * :data:`EDGE_INVOKES` ``(agent, tool)``: a declared ``invokes`` edge.
    * :data:`EDGE_REACH` ``(principal, tool)``: a tool in the principal's effective reach.
    * :data:`EDGE_INFERRED` ``(component, tool)``: an inferred edge to a tool.
    * :data:`EDGE_TOOL_GAP` ``(agent, gap)``: a tool reference not placed cleanly.
    * :data:`EDGE_DECLARES` ``(component, "")``: the component declares its permissions.
    * :data:`EDGE_ACTION` ``(component, permission)``: a permission it declares.
    * :data:`EDGE_COMPONENT` ``(component, naming)``: the component exists, as named
      (:func:`component_target`).

    Sources and targets are component uuids, but a gap's target (:func:`gap_target`)
    and a permission. Edges to tools are kept to the tool node kinds
    (:data:`TOOL_NODE_KINDS`), the one thing a reach is read for."""
    kinds = {c.uuid: c.kind for c in graph.components}
    edges: set[tuple[str, str, str]] = set()
    for source, kind, target in graph.declared:
        if kind == "acts_as":
            edges.add((EDGE_IDENTITY, source, target))
        elif kind == "invokes" and kinds.get(target) in TOOL_NODE_KINDS:
            edges.add((EDGE_INVOKES, source, target))
    for principal, targets in graph.reach.items():
        edges.update((EDGE_REACH, principal, t) for t in targets if kinds.get(t) in TOOL_NODE_KINDS)
    edges.update((EDGE_INFERRED, s, t) for s, t in graph.inferred if kinds.get(t) in TOOL_NODE_KINDS)
    for uuid, gaps in graph.gaps.items():
        for gap in gaps:
            if gap.mechanism == _refs.MECHANISM_IDENTITY:
                edges.add((EDGE_IDENTITY_GAP, uuid, gap_target(gap)))
            elif gap.mechanism == _refs.MECHANISM_TOOLS:
                edges.add((EDGE_TOOL_GAP, uuid, gap_target(gap)))
    for component in graph.components:
        edges.add((EDGE_COMPONENT, component.uuid, component_target(component)))
        if component.permissions is not None:
            edges.add((EDGE_DECLARES, component.uuid, ""))
            edges.update((EDGE_ACTION, component.uuid, p) for p in component.permissions)
    return frozenset(edges)


@dataclass(frozen=True)
class GateApproval:
    """The approval of the chain's workflow in force as the GATE read it from this
    backend at decide time (``mythos.observed-effect/v3``'s
    ``dispatch.verified.workflow_approval``, :mod:`assurance.gate_approval`), signed by
    Achilles' observed-effect key with the rest of the document -- never the caller's
    word: ``version`` is the :class:`ApprovalVersion` row the route answered with
    (:attr:`ApprovalVersion.record`), ``digest`` its digest, ``read_at`` when the gate
    read it, on Achilles' clock."""

    deployment: str
    workflow: str
    version: str
    digest: str
    read_at: datetime


@dataclass(frozen=True)
class DispatchState:
    """The state an effect's dispatch ran under, as the gate signed it into the observed
    effect (``mythos.observed-effect/v2``'s ``dispatch`` block), read against its signed
    digest -- and the served route at that instant, as this backend bound it when it
    recorded the effect.

    From Achilles' service: ``dispatched_at``, the authority ``epoch`` at the spend and
    the ``permit_epoch`` the permit was issued under, the operator ``policy_digest`` at
    the spend and the ``permit_policy_digest`` the permit was decided under. As the
    dispatch was presented (Achilles signs it and cannot judge it): ``approval_digest``,
    ``contracts`` (``(kind, identifier) -> digest``), ``route_fingerprint``,
    ``assertion_digest`` and ``grant_digest`` -- ``None`` (empty) for none. And
    ``route_at_dispatch``: this backend's own record of the route serving at
    ``dispatched_at`` (blank: the record cannot say)."""

    dispatched_at: datetime
    epoch: str = ""
    permit_epoch: str = ""
    policy_id: str = ""
    policy_digest: str = ""
    permit_policy_digest: str = ""
    approval_digest: str | None = None
    contracts: Mapping[tuple[str, str], str] = field(default_factory=dict)
    route_fingerprint: str | None = None
    assertion_digest: str | None = None
    grant_digest: str | None = None
    route_at_dispatch: str = ""
    #: What the gate read itself (v3), or None: a v2 document, or a gate with no link.
    gate_approval: GateApproval | None = None
    #: The contract the gate verified ITSELF for the dispatched tool, from its dispatch
    #: re-read of the approval in force (v4's ``dispatch.verified.tool_contract``), as
    #: ``(kind, identifier, contract digest)``; None for v1 to v3, and for a v4 document
    #: from a gate with no link or a permit naming no chain.
    tool_contract: tuple[str, str, str] | None = None


@dataclass(frozen=True)
class ApprovalVersion:
    """One recorded version of a workflow's approval (:mod:`assurance.approval_history`):
    its digest (blank once withdrawn), the tools it bound as ``(kind, identifier,
    contract digest)``, when the platform noted it in force, and the history row that
    records it (``record``: the row's id, which a gate-attested reading names)."""

    in_force_from: datetime
    digest: str
    tools: tuple[tuple[str, str, str], ...] = ()
    record: str = ""


@dataclass(frozen=True)
class ContractVersion:
    """One recorded contract of a tool (:class:`assurance.models.ToolContract`): its
    digest, and when it was recorded -- in force from then until the next one -- and
    the permissions it declared (``None``: it declared none), which is what an approval
    of the tool under this digest approved it to permit."""

    recorded_at: datetime
    digest: str
    permissions: tuple[str, ...] | None = None


@dataclass(frozen=True)
class EdgeVersion:
    """One recorded change of one graph edge (:class:`assurance.models.AuthorityEdgeVersion`):
    whether the edge came into force (``True``) or went out of it, when the platform
    noticed, and the history row that records it (``record``), which a hop proven by it
    cites. In force from ``noticed_at`` until the edge's next change."""

    noticed_at: datetime
    in_force: bool
    record: str = ""


@dataclass(frozen=True)
class ObservedEffect:
    """What an observed-effect outcome's evidence document says it observed, as far
    as the rule reads it: the tool, and the dispatch it was observed on -- that
    dispatch's gate decision, its id and the permit's digest -- and, for a v2
    document, the state that dispatch ran under (``dispatch``; ``None`` for v1)."""

    tool_kind: str
    tool_identifier: str
    gate_outcome_id: str
    dispatch_id: str = ""
    permit_digest: str = ""
    #: The permitted action the dispatch carried out, as its permit named it.
    action: str = ""
    #: When the effect was observed: the document's own instant, which the signed
    #: outcome repeats. The one instant of a chain a signature vouches for, and so
    #: the one sign-in and delegation are placed against.
    observed_at: datetime | None = None
    dispatch: DispatchState | None = None
    #: The digest the permit covers of the canonical action: what a reconciliation
    #: receipt of the same dispatch must name too. A v1 to v4 document's; ``""`` for a
    #: v5 one, which holds no plain digest of its action.
    action_digest: str = ""
    #: A v5 document's keyed reference to its action and the key it is keyed under, as
    #: ``(chain, chain_key)``: the id of the engine's chain key, which this backend does
    #: not hold. ``""`` and ``None`` for v1 to v4. Two references are compared only by
    #: the core (:func:`_same_action`).
    action_ref: str = ""
    keyed_under: tuple[str, str] | None = None


#: A reconciliation receipt's conclusion: the one status vocabulary's words
#: (``mythos_core.status``), exactly as Achilles signs them -- ``applied`` concludes
#: ``committed``, ``not_applied`` ``failed``, ``cannot_say`` ``unknown``.
RECONCILED_COMMITTED = "committed"
RECONCILED_FAILED = "failed"
RECONCILED_UNKNOWN = "unknown"


@dataclass(frozen=True)
class Reconciliation:
    """A ``mythos.effect-reconciliation`` receipt (version 1 or 2) IN FORCE -- its envelope verifies
    now under the key the keyring files under ``achilles-effect``, and the row's columns
    are what it signs (:func:`assurance.effect_reconciliation.in_force`) -- as the rule
    reads it: one provider readback's answer about one attempt of one dispatch.

    ``dispatch_id`` is the dispatch's idempotency key, the same for every attempt;
    ``attempt`` is 1 for the dispatch itself and higher for a retry under the same key,
    each re-gated: ``gate_outcome_id``, ``permit_digest`` and ``dispatched_at`` are that
    attempt's. ``conclusion`` is :data:`RECONCILED_COMMITTED`, :data:`RECONCILED_FAILED`
    or :data:`RECONCILED_UNKNOWN`; ``answer`` the readback's own word. A version 1
    receipt names its action by ``action_digest``; a version 2 one by ``action_ref`` and
    ``keyed_under`` (as an :class:`ObservedEffect` does), with ``action_digest`` ``""``."""

    receipt_id: str
    deployment: str
    workflow: str
    tool_kind: str
    tool_identifier: str
    action: str
    action_digest: str
    dispatch_id: str
    attempt: int
    permit_digest: str
    gate_outcome_id: str
    dispatched_at: datetime
    answer: str
    conclusion: str
    provider: str
    read_at: datetime
    action_ref: str = ""
    keyed_under: tuple[str, str] | None = None


@dataclass(frozen=True)
class CitedOutcome:
    """A recorded chain outcome a chain cites, as the rule may rely on it:
    ``evidence`` is :func:`assurance.composition.evidence_kind` over the basis IN
    FORCE, so an envelope that no longer verifies reads as what it then is.
    ``effect`` is an observed effect's evidence document, read against its signed
    digest (:func:`assurance.observed_effects.evidence_in_force`); ``None`` for
    every other outcome, and for one whose document does not match."""

    outcome_id: str
    workflow: str
    status: str
    evidence: str
    effect: ObservedEffect | None = None


@dataclass(frozen=True)
class Authentication:
    """A signed ``authentication`` record in force, as the rule reads it
    (:mod:`assurance.identity_evidence`, ``mythos.authentication/v1``): ``person``
    signed in as ``principal`` at ``authenticated_at``, through ``issuer`` over
    ``protocol``, in a session that expires at ``expires_at``; ``witness`` says who
    witnessed it."""

    outcome_id: str
    person: str
    principal: str
    authenticated_at: datetime
    expires_at: datetime
    issuer: str = ""
    protocol: str = ""
    witness: str = ""
    #: ``sha256:`` of the id_token or assertion: one sign-in, one record.
    assertion_digest: str = ""


@dataclass(frozen=True)
class Delegation:
    """A signed ``delegation`` record in force (``mythos.delegation/v1``): the grant
    ``grant_digest`` names -- ``principal_kind``/``principal_ref`` delegated ``agent``
    the ``actions`` in scope, for ``[not_before, not_after)`` -- and, when the record
    says so, the instant it was revoked. A grant may have several records (granted,
    then revoked); the digest binds them to one grant."""

    outcome_id: str
    grant_digest: str
    principal_kind: str
    principal_ref: str
    agent: str
    actions: frozenset[str]
    not_before: datetime
    not_after: datetime
    revoked_at: datetime | None = None
    witness: str = ""


@dataclass(frozen=True)
class Inputs:
    #: The graph as it stands: which component each node names, and whether it is
    #: shadow or assessed. The edges ``through_identity``, ``performs`` and reach read
    #: are read from ``edge_history``, as of dispatch; from this, only a contradiction
    #: of a hop whose chain records no dispatch -- never a proof.
    graph: Graph = field(default_factory=Graph)
    outcomes: Mapping[str, CitedOutcome] = field(default_factory=dict)
    #: How many chains in force cite each observed-effect outcome, by its id: one
    #: observation proves one chain.
    effect_citations: Mapping[str, int] = field(default_factory=dict)
    #: The signed sign-in and delegation records in force that name a principal the
    #: chains name.
    authentications: tuple[Authentication, ...] = ()
    delegations: tuple[Delegation, ...] = ()
    #: Every recorded version of the chains' workflows' approvals, oldest first, by
    #: slug; and every recorded contract of the tools they bound, oldest first, by
    #: ``(kind, identifier)``. What ``under_policy``, ``invokes`` and the approval half
    #: of ``performs`` are read against, as of each chain's dispatch instant.
    approval_history: Mapping[str, tuple[ApprovalVersion, ...]] = field(default_factory=dict)
    contract_history: Mapping[tuple[str, str], tuple[ContractVersion, ...]] = field(default_factory=dict)
    #: Every recorded change of every graph edge (:func:`graph_edges`), oldest first,
    #: by ``(kind, source, target)``; and from when that history covers the deployment
    #: (``None``: it never began). What ``through_identity``, ``performs`` and reach are
    #: read against, as of each chain's dispatch instant.
    edge_history: Mapping[tuple[str, str, str], tuple[EdgeVersion, ...]] = field(default_factory=dict)
    edges_noted_from: datetime | None = None
    #: The reconciliation receipts in force that name a gate decision the chains cite,
    #: or a dispatch of one -- every attempt of it (:func:`readback`). ``outcomes``
    #: then also holds the gate decision each names and any observed effect of each
    #: dispatch, cited by a chain or not: what a receipt is bound against.
    reconciliations: tuple[Reconciliation, ...] = ()
    #: The deployment the chains are read on (its uuid): the one a receipt must name.
    deployment: str = ""


# ------------------------------------------------------------------ the verdict


@dataclass(frozen=True)
class Reading:
    """One thing a check found about a hop: its verdict, a code from
    :data:`REASONS`, and the sentence naming what it found."""

    verdict: str
    code: str
    detail: str


@dataclass(frozen=True)
class HopVerdict:
    index: int
    hop: Hop
    verdict: str
    proven_by: tuple[Reading, ...] = ()
    reasons: tuple[Reading, ...] = ()


@dataclass(frozen=True)
class ReceiptBinding:
    """One reconciliation receipt about a chain's dispatch, and whether it BINDS -- can
    prove or break the chain's ``produces`` hop: ``why`` names what does not match, or
    that its gate decision is not on record yet; ``""`` when it binds."""

    receipt: Reconciliation
    binds: bool
    why: str = ""


@dataclass(frozen=True)
class Readback:
    """What the reconciliation receipts say about the dispatch a chain's gate decision
    let through (:func:`readback`): which dispatch, every receipt about any attempt of
    it with whether each binds, and the readings they add to the ``produces`` hop."""

    dispatch_id: str
    bindings: tuple[ReceiptBinding, ...] = ()
    readings: tuple[Reading, ...] = ()


@dataclass(frozen=True)
class ChainVerdict:
    chain: Chain
    verdict: str
    hops: tuple[HopVerdict, ...]

    @property
    def unproven(self) -> tuple[HopVerdict, ...]:
        return tuple(h for h in self.hops if h.verdict == UNPROVEN)

    @property
    def broken(self) -> tuple[HopVerdict, ...]:
        return tuple(h for h in self.hops if h.verdict == BROKEN)


@dataclass
class Cited:
    """What :func:`verify` read one chain's hops against, kept as it read it, for a
    reader that must draw it and may infer none of it (the single-chain read): per
    hop, the component each end resolved to (its uuid, or ``None`` where the rule
    resolved none); per reading, the edge history rows it rests on (by
    :attr:`EdgeVersion.record`; none for a reading that rests on no row); and the
    dispatch instant the graph hops were read as of (``None``: none is on record).
    Filled only when a caller asks for it; the decision never does."""

    resolved: dict[int, tuple[str | None, str | None]] = field(default_factory=dict)
    records: dict[Reading, tuple[str, ...]] = field(default_factory=dict)
    dispatch_at: datetime | None = None


def worst(verdicts) -> str:
    """The worst of ``verdicts``; :data:`UNPROVEN` for none -- nothing is proven by
    nothing having been checked."""
    verdicts = list(verdicts)
    if not verdicts:
        return UNPROVEN
    return max(verdicts, key=lambda v: _VERDICT_RANK[v])


def _hop_verdict(index: int, hop: Hop, readings: list[Reading]) -> HopVerdict:
    if not readings:
        readings = [Reading(UNPROVEN, "unchecked", "no check speaks for this hop")]
    # Proven only when EVERY reading is: one unproven reading among proven ones
    # leaves the hop unproven, whatever else supports it.
    verdict = worst(r.verdict for r in readings)
    proven =tuple(r for r in readings if r.verdict == PROVEN) if verdict == PROVEN else ()
    reasons = tuple(
        sorted((r for r in readings if r.verdict != PROVEN), key=lambda r: -_VERDICT_RANK[r.verdict])
    )
    return HopVerdict(index, hop, verdict, proven, reasons)


class _Index:
    """The graph, and its edge history, indexed once per verification."""

    def __init__(self, graph: Graph, edge_history: Mapping[tuple[str, str, str], tuple[EdgeVersion, ...]] | None = None):
        self.graph = graph
        self.by_identifier, self.by_name = _refs.reference_index(graph.components)
        self.by_uuid = {c.uuid: c for c in graph.components}
        #: Where :func:`verify` keeps what it read against, when its caller asks.
        self.cited: Cited | None = None
        self.edges: dict[tuple[str, str], dict[str, tuple[EdgeVersion, ...]]] = {}
        for (kind, source, target), versions in (edge_history or {}).items():
            self.edges.setdefault((kind, source), {})[target] = tuple(versions)

    def cite(self, reading: Reading, *versions: EdgeVersion) -> Reading:
        """``reading``, noting the edge history rows it rests on when a caller asked
        (:class:`Cited`): the rows themselves, never a parse of its detail."""
        if self.cited is not None:
            self.cited.records[reading] = tuple(v.record for v in versions if v.record)
        return reading

    def edge_at(self, kind: str, source: str, target: str, instant: datetime) -> EdgeVersion | None:
        """The recorded change that put the edge in force at ``instant``, if it was."""
        return _in_force_at(self.edges.get((kind, source), {}).get(target, ()), instant)

    def edges_from_at(self, kind: str, source: str, instant: datetime) -> dict[str, EdgeVersion]:
        """Every edge of ``kind`` from ``source`` in force at ``instant``, by target."""
        found = {}
        for target, versions in self.edges.get((kind, source), {}).items():
            version = _in_force_at(versions, instant)
            if version is not None:
                found[target] = version
        return found

    def existed_as_now(self, component: Component, instant: datetime) -> bool:
        """Whether ``component`` existed at ``instant`` as it is named now: the same row,
        kind, identifier and name. Not, for one re-created (a new row) or renamed since."""
        return self.edge_at(EDGE_COMPONENT, component.uuid, component_target(component), instant) is not None

    def named_at(self, kind: str, ref: str, instant: datetime) -> bool:
        """Whether a component of ``kind`` answered to ``ref`` (identifier or name) at
        ``instant``, by the history: a reference that dangles now named one then."""
        for (edge_kind, _source), targets in self.edges.items():
            if edge_kind != EDGE_COMPONENT:
                continue
            for target, versions in targets.items():
                try:
                    named_kind, identifier, name = json.loads(target)
                except (TypeError, ValueError):
                    continue
                if named_kind == kind and ref in (identifier, name) and _in_force_at(versions, instant) is not None:
                    return True
        return False

    def same_at(self, node: Node, component: Component | None, instant: datetime) -> bool:
        """Whether the node a contradiction names was, at ``instant``, what it resolves to
        now: the component it resolves to existed then as named now, or -- dangling now --
        nothing of its kind answered to its reference then either."""
        if component is not None:
            return self.existed_as_now(component, instant)
        return not self.named_at(node.kind, node.ref, instant)

    def name(self, uuid: str) -> str:
        """A component's name for a reader: the graph's now, or its uuid if it is gone."""
        component = self.by_uuid.get(uuid)
        return component.name if component is not None else uuid

    def resolve(self, node: Node) -> tuple[Component | None, list[Reading]]:
        """The component a graph node names, and what is wrong with it. ``None``
        for a node that is not a graph kind, or names no single component."""
        if node.kind not in GRAPH_KINDS:
            return None, []
        candidates, why = _refs.resolve_reference(
            node.ref, self.by_identifier, self.by_name, only_kinds=frozenset({node.kind})
        )
        if not candidates:
            return None, [Reading(UNPROVEN, "dangling_node", f"no {node.kind} {node.ref!r} is in the inventory")]
        if len(candidates) > 1 or why is not None:
            return None, [
                Reading(
                    UNPROVEN,
                    "ambiguous_node",
                    f"{len(candidates)} components answer to {node.kind} {node.ref!r}; the chain does not say which",
                )
            ]
        component = candidates[0]
        readings = []
        if component.shadow:
            readings.append(
                Reading(
                    UNPROVEN,
                    "shadow_node",
                    f"{node.kind} {component.name!r} is {component.classification or 'ungoverned'}: a shadow node",
                )
            )
        if not component.assessed:
            readings.append(
                Reading(
                    UNPROVEN,
                    "unassessed_node",
                    f"the coverage manifest lists {node.kind} {component.name!r} as never assessed",
                )
            )
        return component, readings

    def gaps_at(self, kind: str, source: str, instant: datetime) -> list[tuple[str, tuple[str, ...]]]:
        """Every gap of ``kind`` the agent ``source`` declared, in force at ``instant``,
        as ``(reference, reasons)``."""
        return sorted(_gap_of(target) for target in self.edges_from_at(kind, source, instant))


def _last_before(chain: Chain, index: int, kinds) -> Node | None:
    """The last node of one of ``kinds`` at or before hop ``index``'s source."""
    for node in reversed(chain.nodes()[: index + 1]):
        if node.kind in kinds:
            return node
    return None


# ---------------------------------------------------------- the relation checks


def _no_record(chain, i, source, target, inputs, index) -> list[Reading]:
    return [
        Reading(
            UNPROVEN,
            "no_record",
            f"this platform holds no record of {chain.hops[i].relation.replace('_', ' ')}: "
            "nothing here can show it happened",
        )
    ]


def _unrecorded(detail: str) -> Reading:
    return Reading(UNPROVEN, "dispatch_state_unrecorded", detail)


def _dispatch_state(chain: Chain, inputs: Inputs) -> tuple[DispatchState | None, Reading | None]:
    """The state the chain's effect was dispatched under, or why nothing records it:
    the cited observed effect's v2 ``dispatch`` block, read from the document its
    signed digest names. Never the record as it stands now in its place: a hop read
    as of dispatch with no dispatch state on record is unproven, not read live."""
    cited = chain.effect_outcome_id
    if not cited:
        return None, _unrecorded(
            "the chain cites no observed effect, so nothing records the state its dispatch ran under"
        )
    outcome = inputs.outcomes.get(cited)
    if (
        outcome is None
        or outcome.workflow != chain.workflow
        or outcome.evidence != _composition.EVIDENCE_OBSERVED_EFFECT
        or outcome.effect is None
    ):
        return None, _unrecorded(
            f"the observed effect the chain cites ({cited}) is not one in force for {chain.workflow!r} "
            "with a document matching its signed digest, so nothing records the state its dispatch ran under"
        )
    if outcome.effect.dispatch is None:
        return None, _unrecorded(
            f"observed effect {cited} is a mythos.observed-effect/v1 document: it records no state its "
            "dispatch ran under"
        )
    return outcome.effect.dispatch, None


def _version_at(versions, instant: datetime, when) -> tuple[object | None, list]:
    """The version of ``versions`` (oldest first) in force at ``instant`` -- the last
    one ``when`` puts at or before it -- and every one before that."""
    current, before = None, []
    for version in versions:
        if when(version) > instant:
            break
        if current is not None:
            before.append(current)
        current = version
    return current, before


def _gate_epoch(dispatch: DispatchState) -> list[Reading]:
    """What the gate's own epoch and policy at the spend say: nothing when the dispatch
    ran under the authority the permit was issued under, a reading otherwise."""
    if not dispatch.epoch:
        return [_unrecorded("the gate bound no authority epoch into the dispatch")]
    readings = []
    state = dispatch.epoch.partition(EPOCH_SEPARATOR)[0]
    if state != RUNNING_EPOCH_STATE:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_policy",
                f"the gate's authority epoch at the dispatch was {dispatch.epoch!r}, not {RUNNING_EPOCH_STATE}",
            )
        )
    if dispatch.permit_epoch != dispatch.epoch:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_policy",
                f"the permit was issued under authority epoch {dispatch.permit_epoch!r}; at the dispatch the epoch "
                f"in force was {dispatch.epoch!r}",
            )
        )
    if dispatch.permit_policy_digest != dispatch.policy_digest:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_policy",
                f"the permit was decided under operator policy {dispatch.permit_policy_digest or 'none'}; at the "
                f"dispatch the policy in force was {dispatch.policy_digest or 'none'}",
            )
        )
    return readings


def _under_policy(chain, i, source, target, inputs, index) -> list[Reading]:
    """Read AS OF DISPATCH (part 5 of the 7 Oct decision): the version the chain names
    is the one the gate signed at dispatch, the gate ran under the epoch and operator
    policy the permit was issued under, and that version was the approval in force at
    the dispatch instant by the recorded history -- not the approval in force now. A
    re-approval after the effect does not unprove it; an approval already superseded
    at the dispatch does, and so does a dispatch whose state nothing records."""
    policy = chain.hops[i].target
    if policy.ref != chain.workflow:
        return [
            Reading(
                UNPROVEN,
                "other_workflow_approval",
                f"the policy node names {policy.ref!r}; this chain serves {chain.workflow!r}",
            )
        ]
    if not policy.version:
        return [
            Reading(
                UNPROVEN,
                "policy_version_unnamed",
                f"the chain does not name the version of {policy.ref!r} it ran under",
            )
        ]
    dispatch, missing = _dispatch_state(chain, inputs)
    if missing is not None:
        return [missing]
    readings = _gate_epoch(dispatch)
    if dispatch.gate_approval is not None:
        return _under_gate_attested_policy(chain, policy, dispatch, readings, inputs)
    presented = dispatch.approval_digest
    at = _when(dispatch.dispatched_at)
    if presented is None:
        return [*readings, _unrecorded(f"the dispatch at {at} presented no approval digest of {policy.ref!r}")]
    if policy.version != presented:
        readings.append(
            Reading(
                UNPROVEN,
                "policy_version_not_in_force",
                f"the chain ran under version {policy.version} of {policy.ref!r}; the gate signed version "
                f"{presented} at the dispatch at {at}, as the dispatcher presented it",
            )
        )
    versions = inputs.approval_history.get(chain.workflow, ())
    current, before = _version_at(versions, dispatch.dispatched_at, lambda v: v.in_force_from)
    if current is None:
        readings.append(
            _unrecorded(f"no version of the approval of {policy.ref!r} is recorded at or before the dispatch at {at}")
        )
    elif current.digest != presented:
        if not current.digest:
            why = f"the approval of {policy.ref!r} had been withdrawn (from {_when(current.in_force_from)})"
        elif any(v.digest == presented for v in before):
            why = (
                f"version {presented} of {policy.ref!r} had been superseded by {current.digest} "
                f"(from {_when(current.in_force_from)})"
            )
        else:
            why = (
                f"version {presented} of {policy.ref!r} was not in force; {current.digest} was "
                f"(from {_when(current.in_force_from)})"
            )
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_policy",
                f"{why} at the dispatch at {at} (the version the dispatcher presented)",
            )
        )
    elif not readings:
        readings.append(
            Reading(
                PROVEN,
                "approval_in_force_at_dispatch",
                f"approval {policy.ref!r} at {presented}, the version in force (from "
                f"{_when(current.in_force_from)}) at the dispatch at {at}, under gate epoch {dispatch.epoch!r}; "
                "presented by the dispatcher, not attested by the gate",
            )
        )
    return readings


def _under_gate_attested_policy(chain, policy, dispatch: DispatchState, readings: list, inputs) -> list[Reading]:
    """``under_policy`` read against the approval the GATE read from this backend and
    signed (:class:`GateApproval`): a contradiction with this backend's own record is
    broken, the version in force at the dispatch instant is proven, and anything else
    is unproven, naming why. Never read against the approval as it stands now."""
    gate = dispatch.gate_approval
    at = _when(dispatch.dispatched_at)
    read = f"the gate read version {gate.version} of {policy.ref!r} at {gate.digest} (at {_when(gate.read_at)})"
    versions = inputs.approval_history.get(chain.workflow, ())
    cited_at = next((n for n, v in enumerate(versions) if v.record == gate.version), None)
    cited = None if cited_at is None else versions[cited_at]
    if gate.workflow != chain.workflow:
        return [
            *readings,
            Reading(
                BROKEN,
                "approval_digest_contradicts_gate",
                f"{read}, for workflow {gate.workflow!r}; this chain serves {chain.workflow!r}",
            ),
        ]
    if cited is None:
        return [
            *readings,
            Reading(
                BROKEN,
                "approval_digest_contradicts_gate",
                f"{read}; no version {gate.version} of {policy.ref!r} is on record here",
            ),
        ]
    if cited.digest != gate.digest:
        return [
            *readings,
            Reading(
                BROKEN,
                "approval_digest_contradicts_gate",
                f"{read}; version {gate.version} is on record here at {cited.digest or 'withdrawn'} "
                f"(from {_when(cited.in_force_from)})",
            ),
        ]
    if dispatch.approval_digest is not None and dispatch.approval_digest != gate.digest:
        return [
            *readings,
            Reading(
                BROKEN,
                "approval_digest_contradicts_gate",
                f"{read}; the dispatcher presented {dispatch.approval_digest} beside it",
            ),
        ]
    if policy.version != gate.digest:
        readings.append(
            Reading(
                UNPROVEN,
                "policy_version_not_in_force",
                f"the chain ran under version {policy.version} of {policy.ref!r}; {read}, attested by the gate",
            )
        )
    current, _ = _version_at(versions, dispatch.dispatched_at, lambda v: v.in_force_from)
    current_at = None if current is None else versions.index(current)
    if current is None or current_at < cited_at:
        readings.append(
            _unrecorded(
                f"{read}, attested by the gate; this platform's history notes that version from "
                f"{_when(cited.in_force_from)}, and has no version of it in force at the dispatch at {at}"
                if current is None
                else f"{read}, attested by the gate; this platform's history notes that version from "
                f"{_when(cited.in_force_from)}, after the dispatch at {at}, so it does not cover the dispatch "
                "with it"
            )
        )
    elif current_at > cited_at:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_policy",
                f"{read}, attested by the gate; it had been superseded by "
                f"{current.digest or 'its withdrawal'} (version {current.record}, from "
                f"{_when(current.in_force_from)}) by the dispatch at {at}",
            )
        )
    elif not readings:
        readings.append(
            Reading(
                PROVEN,
                "approval_attested_in_force_at_dispatch",
                f"{read} and signed it into observed effect {chain.effect_outcome_id}; version "
                f"{cited.record} is on record here at {cited.digest}, in force (from "
                f"{_when(cited.in_force_from)}) at the dispatch at {at}, under gate epoch {dispatch.epoch!r}",
            )
        )
    return readings


def _approved_at_dispatch(chain: Chain, node: Node, target, dispatch: DispatchState, inputs: Inputs) -> list[Reading]:
    """The approval and contract half of ``invokes``, as of dispatch: the approval in
    force at the dispatch instant names this tool, under the contract in force at that
    instant, which is the one the gate signed. When the gate verified the contract
    itself (v4), that is read instead (:func:`_contract_attested_at_dispatch`)."""
    if dispatch.tool_contract is not None and dispatch.gate_approval is not None:
        return _contract_attested_at_dispatch(chain, node, target, dispatch, inputs)
    at = _when(dispatch.dispatched_at)
    approval, _ = _version_at(
        inputs.approval_history.get(chain.workflow, ()), dispatch.dispatched_at, lambda v: v.in_force_from
    )
    if approval is None:
        return [_unrecorded(f"no version of the approval of {chain.workflow!r} is recorded at or before the dispatch at {at}")]
    if not approval.digest:
        return [
            Reading(
                UNPROVEN, "no_approval", f"the approval of {chain.workflow!r} had been withdrawn by the dispatch at {at}"
            )
        ]
    if not approval.tools:
        return [
            Reading(
                UNPROVEN,
                "approval_names_no_tools",
                f"the approval of {chain.workflow!r} in force at the dispatch at {at} names no tools",
            )
        ]
    keys = {(node.kind, node.ref)}
    if target is not None:
        keys.add((target.kind, target.identifier))
    approved = next((t for t in approval.tools if (t[0], t[1]) in keys), None)
    if approved is None:
        named = ", ".join(sorted(f"{k} {ident!r}" for k, ident, _ in approval.tools))
        return [
            Reading(
                BROKEN,
                "outside_approval",
                f"the approval of {chain.workflow!r} in force at the dispatch at {at} names {named}, and not "
                f"{node.kind} {node.ref!r}",
            )
        ]
    kind, identifier, approved_digest = approved
    contract, _ = _version_at(
        inputs.contract_history.get((kind, identifier), ()), dispatch.dispatched_at, lambda v: v.recorded_at
    )
    presented = dispatch.contracts.get((kind, identifier))
    readings: list[Reading] = []
    if contract is None:
        readings.append(_unrecorded(f"no contract of {kind} {identifier!r} is recorded at or before the dispatch at {at}"))
    elif contract.digest != approved_digest:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_contract",
                f"{kind} {identifier!r} was approved under contract {approved_digest}; the contract in force at the "
                f"dispatch at {at} was {contract.digest} (from {_when(contract.recorded_at)})",
            )
        )
    if presented is None:
        readings.append(_unrecorded(f"the dispatch at {at} presented no contract digest of {kind} {identifier!r}"))
    elif contract is not None and presented != contract.digest:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_contract",
                f"the dispatch at {at} presented contract {presented} of {kind} {identifier!r}; the contract in "
                f"force then was {contract.digest}",
            )
        )
    if readings:
        return readings
    return [
        Reading(
            PROVEN,
            "contract_in_force_at_dispatch",
            f"approved under contract {approved_digest}, the contract in force at the dispatch at {at}, as presented",
        )
    ]


def _binding_of(version: ApprovalVersion, kind: str, identifier: str) -> str | None:
    """The contract digest ``version`` binds the tool ``(kind, identifier)`` under, or
    None: it binds no such tool."""
    return next((t[2] for t in version.tools if len(t) == 3 and (t[0], t[1]) == (kind, identifier)), None)


def _contract_attested_at_dispatch(
    chain: Chain, node: Node, target, dispatch: DispatchState, inputs: Inputs
) -> list[Reading]:
    """The approval and contract half of ``invokes`` read against the contract the GATE
    verified itself at dispatch (``mythos.observed-effect/v4``'s
    ``dispatch.verified.tool_contract``): compared with the binding of that tool in the
    approval version the gate read (``workflow_approval.version``, a history row), as of
    ``dispatched_at`` -- never the newest binding, never the approval as it stands now.
    A contradiction with this backend's own record is broken, the binding of the version
    in force at the dispatch instant under the contract in force then is proven, and
    anything else is unproven, naming why."""
    gate = dispatch.gate_approval
    kind, identifier, digest = dispatch.tool_contract
    at = _when(dispatch.dispatched_at)
    verified = (
        f"the gate verified contract {digest} of {kind} {identifier!r} at the dispatch at {at}, under version "
        f"{gate.version} of {chain.workflow!r} it read"
    )
    keys = {(node.kind, node.ref)}
    if target is not None:
        keys.add((target.kind, target.identifier))
    if (kind, identifier) not in keys:
        return [
            Reading(
                UNPROVEN,
                "effect_other_tool",
                f"{verified}; this hop invokes {node.kind} {node.ref!r}, so that attestation speaks for another tool",
            )
        ]
    if gate.workflow != chain.workflow:
        return [
            Reading(
                BROKEN,
                "contract_digest_contradicts_gate",
                f"{verified}, for workflow {gate.workflow!r}; this chain serves {chain.workflow!r}",
            )
        ]
    versions = inputs.approval_history.get(chain.workflow, ())
    cited_at = next((n for n, v in enumerate(versions) if v.record == gate.version), None)
    if cited_at is None:
        return [
            Reading(
                BROKEN,
                "contract_digest_contradicts_gate",
                f"{verified}; no version {gate.version} of {chain.workflow!r} is on record here",
            )
        ]
    cited = versions[cited_at]
    bound = _binding_of(cited, kind, identifier)
    if bound != digest:
        held = f"under contract {bound}" if bound is not None else "no such tool"
        return [
            Reading(
                BROKEN,
                "contract_digest_contradicts_gate",
                f"{verified}; version {gate.version} is on record here binding {held} "
                f"(from {_when(cited.in_force_from)})",
            )
        ]
    presented = dispatch.contracts.get((kind, identifier))
    if presented is not None and presented != digest:
        return [
            Reading(
                BROKEN,
                "contract_digest_contradicts_gate",
                f"{verified}; the dispatcher presented contract {presented} of it beside it",
            )
        ]
    readings: list[Reading] = []
    contract, _ = _version_at(
        inputs.contract_history.get((kind, identifier), ()), dispatch.dispatched_at, lambda v: v.recorded_at
    )
    if contract is None:
        readings.append(_unrecorded(f"no contract of {kind} {identifier!r} is recorded at or before the dispatch at {at}"))
    elif contract.digest != digest:
        readings.append(
            Reading(
                UNPROVEN,
                "dispatched_under_superseded_contract",
                f"{verified}, attested by the gate; the contract of {kind} {identifier!r} in force at the dispatch "
                f"was {contract.digest} (from {_when(contract.recorded_at)})",
            )
        )
    current, _ = _version_at(versions, dispatch.dispatched_at, lambda v: v.in_force_from)
    current_at = None if current is None else versions.index(current)
    if current is None or current_at < cited_at:
        readings.append(
            _unrecorded(
                f"{verified}, attested by the gate; this platform's history notes that version from "
                f"{_when(cited.in_force_from)}, and so does not cover the dispatch at {at} with it"
            )
        )
    elif current_at > cited_at:
        moved = _binding_of(current, kind, identifier)
        if moved == digest:
            readings.append(
                Reading(
                    UNPROVEN,
                    "dispatched_under_superseded_policy",
                    f"{verified}, attested by the gate; version {gate.version} had been superseded by version "
                    f"{current.record} (from {_when(current.in_force_from)}) by the dispatch, which binds it under "
                    "the same contract",
                )
            )
        else:
            readings.append(
                Reading(
                    UNPROVEN,
                    "dispatched_under_superseded_contract",
                    f"{verified}, attested by the gate; version {gate.version} had been superseded by version "
                    f"{current.record} (from {_when(current.in_force_from)}) by the dispatch, which binds "
                    f"{f'it under contract {moved}' if moved is not None else 'no such tool'}",
                )
            )
    elif not readings:
        readings.append(
            Reading(
                PROVEN,
                "contract_attested_in_force_at_dispatch",
                f"{verified} and signed it into observed effect {chain.effect_outcome_id}; version {cited.record} "
                f"is on record here binding it under that contract, in force (from {_when(cited.in_force_from)}) "
                f"at the dispatch, and that contract was the tool's then",
            )
        )
    return readings


def _route_at_dispatch(dispatch: DispatchState) -> Reading:
    at = _when(dispatch.dispatched_at)
    if not dispatch.route_at_dispatch:
        return _unrecorded(f"the served route at the dispatch at {at} is not on record")
    if dispatch.route_fingerprint is not None and dispatch.route_fingerprint != dispatch.route_at_dispatch:
        return Reading(
            UNPROVEN,
            "dispatched_on_another_route",
            f"the gate signed served route {dispatch.route_fingerprint} at the dispatch at {at}; the route serving "
            f"then was {dispatch.route_at_dispatch}",
        )
    return Reading(
        PROVEN,
        "route_at_dispatch",
        f"the dispatch at {at} ran on served route {dispatch.route_at_dispatch}, as recorded when its effect was",
    )


def _invokes(chain, i, source, target, inputs, index) -> list[Reading]:
    """The approval, contract and route are read AS OF DISPATCH (part 5 of the 7 Oct
    decision), and so is the reach (its follow-up): a contract changed, a route moved or
    a reach edge removed after the effect does not unprove it, and a dispatch whose state
    nothing records is unproven rather than read live. Whether the acting agent reached
    the tool is the graph's edge history at the dispatch instant, never the graph as it
    stands."""
    readings: list[Reading] = []
    node = chain.hops[i].target
    dispatch, missing = _dispatch_state(chain, inputs)
    if missing is not None:
        readings.append(missing)
    else:
        readings.extend(_approved_at_dispatch(chain, node, target, dispatch, inputs))
        readings.append(_route_at_dispatch(dispatch))

    actor_node = _last_before(chain, i, {AGENT})
    if actor_node is None:
        readings.append(Reading(UNPROVEN, "no_actor", "no agent in the chain before this hop invokes the tool"))
    else:
        actor, _ = index.resolve(actor_node)
        if actor is None:
            readings.append(
                Reading(UNPROVEN, "actor_unresolved", f"agent {actor_node.ref!r} does not resolve to one component")
            )
        elif target is not None and dispatch is not None:
            readings.append(_reach_at_dispatch(index, inputs, actor, target, dispatch))
        elif target is not None:
            readings.extend(_live_unreachable(index, actor, target))
    return readings


def _in_force_at(versions, instant: datetime) -> EdgeVersion | None:
    """The recorded change of an edge (``versions``, oldest first) in force at
    ``instant`` -- the last one at or before it -- if it put the edge in force."""
    current, _ = _version_at(versions, instant, lambda v: v.noticed_at)
    return current if current is not None and current.in_force else None


def _edges_unrecorded(inputs: Inputs, dispatch: DispatchState) -> Reading | None:
    """Why the graph's edge history cannot say which edges were in force at the
    dispatch, or ``None`` when it covers it. A dispatch before the history began is not
    one through no edge: it is one nothing records, and never read live instead."""
    begun = inputs.edges_noted_from
    if begun is not None and begun <= dispatch.dispatched_at:
        return None
    at = _when(dispatch.dispatched_at)
    if begun is None:
        return _unrecorded(
            f"no history of the graph's edges is recorded for this deployment, so nothing says which were in "
            f"force at the dispatch at {at}"
        )
    return _unrecorded(
        f"the history of the graph's edges begins at {_when(begun)}, after the dispatch at {at}: nothing says "
        "which were in force then"
    )


def _cited(version: EdgeVersion) -> str:
    row = f"edge history row {version.record}" if version.record else "the edge history"
    return f"in force from {_when(version.noticed_at)} ({row})"


def _why(gaps) -> str:
    return ", ".join(sorted({r for _, reasons in gaps for r in reasons})) or "unresolved"


def _reach_at_dispatch(index: _Index, inputs: Inputs, actor: Component, tool: Component, dispatch: DispatchState) -> Reading:
    """Whether the acting agent reached the tool at the dispatch instant, by the edge
    history: the verdict the graph as it stood then implied. A reference to the tool
    itself unplaced then: unproven (``dangling_edge``). A declared ``invokes`` edge or
    effective access in force then: proven, citing the change that put it in force. Only
    an inferred edge, or tool references unplaced then: not in force, and nothing
    contradicts it -- unproven. None of that, over a graph fully resolved from the agent
    at the dispatch: the record contradicts the hop -- broken (``unreachable``)."""
    unrecorded = _edges_unrecorded(inputs, dispatch)
    if unrecorded is not None:
        return unrecorded
    instant = dispatch.dispatched_at
    at = _when(instant)
    gaps = index.gaps_at(EDGE_TOOL_GAP, actor.uuid, instant)
    about_this = [g for g in gaps if g[0] in {tool.identifier, tool.name}]
    if about_this:
        return Reading(
            UNPROVEN,
            "dangling_edge",
            f"at the dispatch at {at}, agent {actor.name!r} named {tool.name!r} by a reference that was "
            f"{_why(about_this)}",
        )
    for kind, how in ((EDGE_INVOKES, "declared that it invokes"), (EDGE_REACH, "reached by effective access")):
        record = index.edge_at(kind, actor.uuid, tool.uuid, instant)
        if record is not None:
            return index.cite(
                Reading(
                    PROVEN,
                    "reach_in_force_at_dispatch",
                    f"at the dispatch at {at}, agent {actor.name!r} {how} {tool.name!r}: {_cited(record)}",
                ),
                record,
            )
    if index.edge_at(EDGE_INFERRED, actor.uuid, tool.uuid, instant) is not None:
        return Reading(
            UNPROVEN,
            "reach_not_in_force_at_dispatch",
            f"at the dispatch at {at}, only an inferred edge joined agent {actor.name!r} to {tool.name!r}; nothing "
            "declared it",
        )
    if gaps:
        return Reading(
            UNPROVEN,
            "reach_not_in_force_at_dispatch",
            f"at the dispatch at {at}, no reach from agent {actor.name!r} to {tool.name!r} was in force, and the "
            f"agent declared {len(gaps)} tool reference(s) discovery could not place, so its reach was not known whole",
        )
    if not (index.existed_as_now(actor, instant) and index.existed_as_now(tool, instant)):
        return _not_the_same(
            "reach_not_in_force_at_dispatch", f"no reach from agent {actor.name!r} to {tool.name!r} was in force", at
        )
    return Reading(
        BROKEN,
        "unreachable",
        f"at the dispatch at {at}, effective access over a graph fully resolved from agent {actor.name!r} did not "
        f"reach {tool.name!r}, by the graph's edge history",
    )


def _through_identity(chain, i, source, target, inputs, index) -> list[Reading]:
    """Read AS OF DISPATCH: the verdict the agent's declared identity at the dispatch
    instant implied, by the graph's edge history. An identity unplaced then: unproven
    (``identity_unresolved``). This account then: proven, citing the change. Another
    account then, and not this one: the record contradicts the hop -- broken
    (``acts_as_another``). No identity then: unproven. An identity edited after the
    effect moves none of it; one restored after the dispatch does not lift it."""
    readings: list[Reading] = []
    dispatch, missing = _dispatch_state(chain, inputs)
    if missing is not None:
        readings.append(missing)
    actor_node = _last_before(chain, i, {AGENT})
    if actor_node is None:
        return [*readings, Reading(UNPROVEN, "no_actor", "no agent in the chain before this hop acts through an identity")]
    actor, _ = index.resolve(actor_node)
    if actor is None:
        return [
            *readings,
            Reading(UNPROVEN, "actor_unresolved", f"agent {actor_node.ref!r} does not resolve to one component"),
        ]
    if dispatch is None:
        return [*readings, *_live_acts_as_another(chain, i, actor, target, index)]
    unrecorded = _edges_unrecorded(inputs, dispatch)
    if unrecorded is not None:
        return [unrecorded]
    instant = dispatch.dispatched_at
    at = _when(instant)
    gaps = index.gaps_at(EDGE_IDENTITY_GAP, actor.uuid, instant)
    if gaps:
        return [
            Reading(
                UNPROVEN,
                "identity_unresolved",
                f"at the dispatch at {at}, agent {actor.name!r} declared an identity that was {_why(gaps)}",
            )
        ]
    acts_as = index.edges_from_at(EDGE_IDENTITY, actor.uuid, instant)
    if target is not None and target.uuid in acts_as:
        return [
            index.cite(
                Reading(
                    PROVEN,
                    "identity_in_force_at_dispatch",
                    f"agent {actor.name!r} acted as {target.name!r} at the dispatch at {at}: "
                    f"{_cited(acts_as[target.uuid])}",
                ),
                acts_as[target.uuid],
            )
        ]
    if acts_as:
        others = ", ".join(sorted(index.name(u) for u in acts_as))
        if not (index.existed_as_now(actor, instant) and index.same_at(chain.hops[i].target, target, instant)):
            return [
                _not_the_same(
                    "identity_not_in_force_at_dispatch",
                    f"agent {actor.name!r} acted as {others}, not {chain.hops[i].target.ref!r}",
                    at,
                )
            ]
        return [
            Reading(
                BROKEN,
                "acts_as_another",
                f"at the dispatch at {at}, agent {actor.name!r} declared that it acted as {others}, not "
                f"{chain.hops[i].target.ref!r}, by the graph's edge history",
            )
        ]
    return [
        Reading(
            UNPROVEN,
            "identity_not_in_force_at_dispatch",
            f"at the dispatch at {at}, agent {actor.name!r} declared no identity, by the graph's edge history",
        )
    ]


def _not_the_same(code: str, what: str, at: str) -> Reading:
    """An as-of-dispatch reading that would have contradicted the hop, about a
    component that is not, as the chain names it now, the one the history names: one
    re-created (a new row) or renamed since the dispatch. Not a contradiction of the
    hop -- the record does not show the component the chain names doing otherwise --
    so unproven, never broken."""
    return Reading(
        UNPROVEN,
        code,
        f"at the dispatch at {at}, {what}, by the graph's edge history; but a component the chain names is not, "
        "as it is named now, the one the history names then (re-created or renamed since), so nothing there "
        "contradicts the hop",
    )


def _as_it_stands(what: str = "the graph") -> str:
    """Said of every reading taken from the record as it stands: a contradiction found
    there, because no dispatch is recorded to read an older one against. Never a proof."""
    return f"in {what} as it stands -- no dispatch is recorded, so nothing older can be read --"


def _live_acts_as_another(chain: Chain, i: int, actor: Component, target: Component | None, index: _Index) -> list[Reading]:
    """With no dispatch recorded, the one thing the graph as it stands may still say of
    ``through_identity``: that it contradicts the hop -- the agent declares, cleanly,
    that it acts as another account and not this one (master's live rule). Never that
    it proves it."""
    if any(g.mechanism == _refs.MECHANISM_IDENTITY for g in index.graph.gaps.get(actor.uuid, ())):
        return []
    acts_as = {t for (s, kind, t) in index.graph.declared if s == actor.uuid and kind == "acts_as"}
    if not acts_as or (target is not None and target.uuid in acts_as):
        return []
    others = ", ".join(sorted(index.name(u) for u in acts_as))
    return [
        Reading(
            BROKEN,
            "acts_as_another",
            f"{_as_it_stands()} agent {actor.name!r} declares that it acts as {others}, not {chain.hops[i].target.ref!r}",
        )
    ]


def _live_unreachable(index: _Index, actor: Component, tool: Component) -> list[Reading]:
    """With no dispatch recorded: the graph as it stands contradicts the reach when it is
    fully resolved from the agent, nothing inferred joins them, and effective access
    does not reach the tool (master's live rule). Never a proof."""
    graph = index.graph
    if any(g.mechanism == _refs.MECHANISM_TOOLS for g in graph.gaps.get(actor.uuid, ())):
        return []
    if (
        (actor.uuid, "invokes", tool.uuid) in graph.declared
        or tool.uuid in graph.reach.get(actor.uuid, frozenset())
        or (actor.uuid, tool.uuid) in graph.inferred
    ):
        return []
    return [
        Reading(
            BROKEN,
            "unreachable",
            f"{_as_it_stands()} effective access over a graph fully resolved from agent {actor.name!r} does not reach "
            f"{tool.name!r}",
        )
    ]


def _live_permission_not_declared(chain: Chain, i: int, source, action: str, index: _Index) -> list[Reading]:
    """With no dispatch recorded: the graph as it stands contradicts ``performs`` when the
    identity, the tool it acts through and every tool its effective access reaches
    declare their permissions, and none of them this one (master's live rule)."""
    relevant: dict[str, Component] = {}
    if source is not None:
        relevant[source.uuid] = source
        for uuid in index.graph.reach.get(source.uuid, frozenset()):
            component = index.by_uuid.get(uuid)
            if component is not None and component.kind in TOOL_NODE_KINDS:
                relevant[uuid] = component
    tool_node = _last_before(chain, i, TOOL_NODE_KINDS)
    if tool_node is not None:
        tool, _ = index.resolve(tool_node)
        if tool is not None:
            relevant[tool.uuid] = tool
    if not relevant or any(c.permissions is None or action in c.permissions for c in relevant.values()):
        return []
    return [
        Reading(
            BROKEN,
            "permission_not_declared",
            f"{_as_it_stands()} {', '.join(sorted(c.name for c in relevant.values()))} declare their permissions, and "
            f"none of them is {action!r}",
        )
    ]


def _live_outside_approval(chain: Chain, action: str, inputs: Inputs) -> list[Reading]:
    """With no dispatch recorded: the approval as it stands -- its latest recorded version
    -- contradicts ``performs`` when every tool it names was approved under a contract
    that declares its permissions, and none of them this one (master's live rule)."""
    versions = inputs.approval_history.get(chain.workflow, ())
    approval = versions[-1] if versions else None
    if approval is None or not approval.digest or not approval.tools:
        return []
    perms = []
    for kind, identifier, digest in approval.tools:
        recorded = [v for v in inputs.contract_history.get((kind, identifier), ()) if v.digest == digest]
        if not recorded or recorded[-1].permissions is None:
            return []
        perms.append(recorded[-1].permissions)
    if any(action in p for p in perms):
        return []
    return [
        Reading(
            BROKEN,
            "outside_approval",
            f"{_as_it_stands(f'the approval of {chain.workflow!r}')} no tool it names was approved with {action!r}",
        )
    ]


def _performs(chain, i, source, target, inputs, index) -> list[Reading]:
    """Read AS OF DISPATCH: the permission was declared at the dispatch instant by what
    the identity acted through then, and the approval in force then approved it. The
    gate decision is the signed outcome the chain cites, as it verifies now."""
    action = chain.hops[i].target.ref
    readings: list[Reading] = []
    dispatch, missing = _dispatch_state(chain, inputs)
    if missing is not None:
        readings.append(missing)
        readings.extend(_live_permission_not_declared(chain, i, source, action, index))
        readings.extend(_live_outside_approval(chain, action, inputs))
    else:
        readings.append(_action_at_dispatch(chain, i, source, action, dispatch, inputs, index))
        readings.append(_within_approval_at_dispatch(chain, action, dispatch, inputs))
    readings.append(_gate(chain, inputs))
    return readings


def _action_at_dispatch(chain, i, source, action: str, dispatch: DispatchState, inputs: Inputs, index: _Index) -> Reading:
    """The verdict the permissions declared at the dispatch instant implied, by the edge
    history, of what the identity acted through then: the identity itself, the tool it
    acts through in this chain, and every tool its effective access reached then. One of
    them declared ``action``: proven. Every one of them declared its permissions and
    none this one: the record contradicts the hop -- broken (``permission_not_declared``).
    Otherwise not in force, and nothing contradicts it: unproven."""
    unrecorded = _edges_unrecorded(inputs, dispatch)
    if unrecorded is not None:
        return unrecorded
    instant = dispatch.dispatched_at
    at = _when(instant)
    relevant: set[str] = set()
    if source is not None:
        relevant.add(source.uuid)
        relevant.update(index.edges_from_at(EDGE_REACH, source.uuid, instant))
    tool_node = _last_before(chain, i, TOOL_NODE_KINDS)
    if tool_node is not None:
        tool, _ = index.resolve(tool_node)
        if tool is not None:
            relevant.add(tool.uuid)
    holders = sorted(
        (
            (index.name(uuid), record)
            for uuid in relevant
            if (record := index.edge_at(EDGE_ACTION, uuid, action, instant)) is not None
        ),
        key=lambda held: (held[0], held[1].noticed_at, held[1].record),
    )
    if holders:
        return index.cite(
            Reading(
                PROVEN,
                "action_in_force_at_dispatch",
                f"{', '.join(f'{name} ({_cited(record)})' for name, record in holders)} declared the permission "
                f"{action!r} at the dispatch at {at}",
            ),
            *(record for _, record in holders),
        )
    declaring = [uuid for uuid in relevant if index.edge_at(EDGE_DECLARES, uuid, "", instant) is not None]
    if relevant and len(declaring) == len(relevant):
        named = [(chain.hops[i].source, source)]
        if tool_node is not None:
            named.append((tool_node, index.resolve(tool_node)[0]))
        if not all(index.same_at(node, component, instant) for node, component in named):
            return _not_the_same(
                "action_not_in_force_at_dispatch",
                f"nothing the identity acted through declared {action!r}",
                at,
            )
        return Reading(
            BROKEN,
            "permission_not_declared",
            f"at the dispatch at {at}, {', '.join(sorted(index.name(u) for u in relevant))} declared their "
            f"permissions, and none of them was {action!r}, by the graph's edge history",
        )
    return Reading(
        UNPROVEN,
        "action_not_in_force_at_dispatch",
        f"at the dispatch at {at}, nothing the identity acted through declared {action!r}, and not everything it "
        "acted through declared its permissions, by the graph's edge history",
    )


def _approved_permissions(inputs: Inputs, kind: str, identifier: str, digest: str, instant: datetime):
    """``(found, permissions)``: what the contract of ``kind``/``identifier`` recorded
    under ``digest`` declared -- the one in force at ``instant`` if it was, else the
    latest recorded under that digest (the digest is taken over the declaration, so one
    is any) -- and whether any is on record at all."""
    versions = [v for v in inputs.contract_history.get((kind, identifier), ()) if v.digest == digest]
    if not versions:
        return False, None
    before = [v for v in versions if v.recorded_at <= instant]
    return True, (before or versions)[-1].permissions


def _within_approval_at_dispatch(chain: Chain, action: str, dispatch: DispatchState, inputs: Inputs) -> Reading:
    """The approval half of ``performs``, as of dispatch: a tool of the approval in force
    at the dispatch instant was approved, under the contract it was approved under, with
    this permission. A re-approval after the effect does not move it."""
    at = _when(dispatch.dispatched_at)
    approval, _ = _version_at(
        inputs.approval_history.get(chain.workflow, ()), dispatch.dispatched_at, lambda v: v.in_force_from
    )
    if approval is None:
        return _unrecorded(f"no version of the approval of {chain.workflow!r} is recorded at or before the dispatch at {at}")
    if not approval.digest:
        return Reading(
            UNPROVEN, "no_approval", f"the approval of {chain.workflow!r} had been withdrawn by the dispatch at {at}"
        )
    if not approval.tools:
        return Reading(
            UNPROVEN,
            "approval_names_no_tools",
            f"the approval of {chain.workflow!r} in force at the dispatch at {at} names no tools",
        )
    read = {(kind, ident): _approved_permissions(inputs, kind, ident, digest, dispatch.dispatched_at)
            for kind, ident, digest in approval.tools}
    within = sorted(ident for (_, ident), (_, perms) in read.items() if perms is not None and action in perms)
    if within:
        return Reading(
            PROVEN,
            "within_approval_at_dispatch",
            f"{', '.join(within)} {'was' if len(within) == 1 else 'were'} approved with {action!r} by the approval "
            f"of {chain.workflow!r} in force at the dispatch at {at}",
        )
    unread = sorted(f"{kind} {ident!r}" for (kind, ident), (found, _) in read.items() if not found)
    if unread:
        return _unrecorded(
            f"no contract is recorded under the digest the approval in force at the dispatch at {at} bound "
            f"{', '.join(unread)} under, so nothing says what it was approved to permit"
        )
    if all(perms is not None for _, perms in read.values()):
        return Reading(
            BROKEN,
            "outside_approval",
            f"no tool the approval of {chain.workflow!r} in force at the dispatch at {at} names was approved with "
            f"{action!r}",
        )
    return Reading(
        UNPROVEN,
        "approval_permissions_undeclared",
        f"the approval of {chain.workflow!r} in force at the dispatch at {at} names tools whose approved contracts "
        "declare no permissions",
    )


def _gate(chain: Chain, inputs: Inputs) -> Reading:
    """The Action Gate decision the chain cites (an Achilles permit check)."""
    cited = chain.gate_outcome_id
    if not cited:
        return Reading(UNPROVEN, "no_gate_decision", "the chain cites no Action Gate decision for this action")
    outcome = inputs.outcomes.get(cited)
    if outcome is None:
        return Reading(UNPROVEN, "gate_decision_not_recorded", f"no outcome {cited} is recorded on this deployment")
    if outcome.workflow != chain.workflow:
        return Reading(
            UNPROVEN,
            "gate_decision_other_workflow",
            f"outcome {cited} is for {outcome.workflow!r}; this chain serves {chain.workflow!r}",
        )
    if outcome.evidence != _composition.EVIDENCE_AUTHORIZATION_CHECK:
        return Reading(
            UNPROVEN,
            "not_a_gate_decision",
            f"outcome {cited} is {outcome.evidence} evidence, not a signed Action Gate permit check that verifies now",
        )
    if outcome.status == _composition.HELD:
        return Reading(PROVEN, "gate_permit", f"the Action Gate authorized it at dispatch (outcome {cited})")
    if outcome.status in (_composition.NOT_DEMONSTRATED, _composition.VIOLATED):
        return Reading(
            BROKEN,
            "gate_refused",
            f"the Action Gate refused this workflow's action (outcome {cited}, {outcome.status}): the chain "
            "claims an action the gate did not let through",
        )
    return Reading(UNPROVEN, "gate_incomplete", f"the Action Gate decision {cited} is {outcome.status}")


def _last_hop_before(chain: Chain, index: int, relation: str) -> Hop | None:
    """The last hop of ``relation`` before hop ``index``."""
    for hop in reversed(chain.hops[:index]):
        if hop.relation == relation:
            return hop
    return None


def _same_tool(index: _Index, node: Node, effect: ObservedEffect) -> bool:
    """Whether the invokes hop's tool ``node`` is the tool ``effect`` observed: the same
    kind, and the same reference or two references that resolve to the same one
    component."""
    if node.kind != effect.tool_kind:
        return False
    if node.ref == effect.tool_identifier:
        return True
    named, _ = index.resolve(node)
    observed, _ = index.resolve(Node(effect.tool_kind, effect.tool_identifier))
    return named is not None and observed is not None and named.uuid == observed.uuid


def _produces(chain, i, source, target, inputs, index) -> list[Reading]:
    """The observed effect the chain cites (:func:`_observed`), read beside what any
    reconciliation receipt says of the same dispatch (:func:`readback`). With no receipt
    on record, exactly the observed effect's readings. A chain that cites no observed
    effect is read by its receipts alone; one that cites one is read by both, so a
    receipt can unprove or break what the observation proved, and never lifts an
    observation that does not bind."""
    observed = _observed(chain, i, inputs, index)
    found = readback(chain, inputs, index, i)
    if found is None or not found.readings:
        return observed
    if not chain.effect_outcome_id:
        return list(found.readings)
    return [*observed, *found.readings]


def _observed(chain, i, inputs, index) -> list[Reading]:
    cited = chain.effect_outcome_id
    if not cited:
        return [
            Reading(
                UNPROVEN,
                "effect_not_observed",
                "nothing observed the effect: the chain cites no observed-effect outcome",
            )
        ]
    outcome = inputs.outcomes.get(cited)
    if outcome is None:
        return [Reading(UNPROVEN, "effect_outcome_not_recorded", f"no outcome {cited} is recorded on this deployment")]
    if outcome.workflow != chain.workflow:
        return [
            Reading(
                UNPROVEN,
                "effect_outcome_other_workflow",
                f"outcome {cited} is for {outcome.workflow!r}; this chain serves {chain.workflow!r}",
            )
        ]
    if outcome.evidence != _composition.EVIDENCE_OBSERVED_EFFECT:
        return [
            Reading(
                UNPROVEN,
                "not_an_observed_effect",
                f"outcome {cited} is {outcome.evidence} evidence; only an observed effect shows the effect happened",
            )
        ]
    effect = outcome.effect
    if effect is None:
        return [
            Reading(
                UNPROVEN,
                "effect_evidence_unread",
                f"outcome {cited} carries no evidence document matching its signed digest: nothing says which "
                "tool or dispatch it observed",
            )
        ]
    # THE BINDING. A signature says the observer saw AN effect; these say it is THIS
    # chain's: its tool, its dispatch, and no other chain's.
    readings: list[Reading] = []
    invokes = _last_hop_before(chain, i, INVOKES)
    if invokes is None:
        readings.append(
            Reading(
                UNPROVEN,
                "effect_tool_unnamed",
                f"the chain names no tool in an invokes hop; outcome {cited} observed {effect.tool_kind} "
                f"{effect.tool_identifier!r}",
            )
        )
    elif not _same_tool(index, invokes.target, effect):
        readings.append(
            Reading(
                UNPROVEN,
                "effect_other_tool",
                f"outcome {cited} observed {effect.tool_kind} {effect.tool_identifier!r}; the chain's invokes hop "
                f"names {invokes.target.kind} {invokes.target.ref!r}",
            )
        )
    performs = _last_hop_before(chain, i, PERFORMS)
    if performs is None:
        readings.append(
            Reading(
                UNPROVEN,
                "effect_action_unnamed",
                f"the chain names no action in a performs hop; outcome {cited} observed {effect.action!r}",
            )
        )
    elif performs.target.ref != effect.action:
        readings.append(
            Reading(
                UNPROVEN,
                "effect_other_action",
                f"outcome {cited} observed the action {effect.action!r}; the chain's performs hop names "
                f"{performs.target.ref!r}",
            )
        )
    if effect.gate_outcome_id != chain.gate_outcome_id:
        readings.append(
            Reading(
                UNPROVEN,
                "effect_other_dispatch",
                f"outcome {cited} was observed on the dispatch of gate decision {effect.gate_outcome_id}; this "
                f"chain cites {chain.gate_outcome_id or 'none'}",
            )
        )
    if inputs.effect_citations.get(cited, 0) > 1:
        readings.append(
            Reading(
                UNPROVEN,
                "effect_outcome_cited_twice",
                f"{inputs.effect_citations[cited]} chains in force cite outcome {cited}; one observation proves "
                "one chain",
            )
        )
    dispatch = effect.dispatch
    if dispatch is not None:
        # The dispatch instant bounds the effect's: not before the dispatch left, and
        # within the dispatch window after it.
        observed = effect.observed_at
        window = timedelta(seconds=DISPATCH_EFFECT_WINDOW_SECONDS)
        if observed is None or observed < dispatch.dispatched_at or observed - dispatch.dispatched_at > window:
            readings.append(
                Reading(
                    UNPROVEN,
                    "effect_outside_dispatch_window",
                    f"outcome {cited} observed the effect at {_when(observed)}; its dispatch left at "
                    f"{_when(dispatch.dispatched_at)}, and an effect is that dispatch's only within "
                    f"{DISPATCH_EFFECT_WINDOW_SECONDS} s after it",
                )
            )
    if readings:
        return readings
    if outcome.status == _composition.HELD:
        return [
            Reading(
                PROVEN,
                "observed_effect",
                f"the dispatch {effect.dispatch_id or '(unnamed)'} that carried the action out observed the "
                f"provider complete it (outcome {cited})",
            )
        ]
    if outcome.status == _composition.VIOLATED:
        return [
            Reading(
                BROKEN,
                "effect_violated",
                f"outcome {cited} says the effect was produced outside its authority",
            )
        ]
    return [Reading(UNPROVEN, "effect_not_established", f"the observed-effect outcome {cited} is {outcome.status}")]


# ------------------------------------------------- produces, read back (F1)

def _reads(conclusion: str) -> str:
    """What a receipt's conclusion says of its attempt: ``applied`` (``committed``),
    ``not_applied`` (``failed``), or ``no_answer`` -- ``unknown``, and anything else,
    which says nothing either way."""
    if conclusion == RECONCILED_COMMITTED:
        return "applied"
    if conclusion == RECONCILED_FAILED:
        return "not_applied"
    return "no_answer"


def _cited_effect(chain: Chain, inputs: Inputs) -> ObservedEffect | None:
    """The observed effect the chain cites, if it is one in force for the chain's
    workflow with a document matching its signed digest; else None."""
    cited = chain.effect_outcome_id
    outcome = inputs.outcomes.get(cited) if cited else None
    if (
        outcome is None
        or outcome.workflow != chain.workflow
        or outcome.evidence != _composition.EVIDENCE_OBSERVED_EFFECT
        or outcome.effect is None
    ):
        return None
    return outcome.effect


def _dispatch_fields(r: Reconciliation) -> dict:
    """What every record of one dispatch names alike, whichever attempt it is of. How
    each refers to its action is compared apart (:func:`_same_action`)."""
    return {
        "deployment": r.deployment,
        "workflow": r.workflow,
        "tool": f"{r.tool_kind} {r.tool_identifier!r}",
        "action": r.action,
    }


def _same_action(mine, theirs, where: str) -> tuple[str, str]:
    """Whether two records of one dispatch -- a receipt and an observed effect, or two
    receipts -- refer to the same action: ``(mismatch, cannot compare)``, both ``""``
    when they do.

    Two plain digests (a v1 to v4 document, a version 1 receipt) are compared as they
    always were. They are no longer QUOTED: a plain digest of an action lets whoever
    reads it confirm a guess at the action, and no reader of a chain is entitled to that
    (the core's words, ``plain digests: withheld from this reader``). A keyed reference
    (a v5 document, a version 2 receipt) is compared by the core alone
    (``mythos_core.observed_effect.compare_refs``): the same under one key id agrees,
    different under one key id is a mismatch, and anything else -- two key ids, or a
    keyed reference beside a plain digest, which an engine that signs a receipt in the
    version of its dispatch never produces -- CANNOT BE COMPARED: never equal, and never
    a conflict. This backend does not hold the key, so it tests no guess either way."""
    # Imported here: this module is the rule and loads with the URL conf; the core's
    # definition of the record is read when a chain's receipts are.
    from mythos_core import observed_effect as core

    if not mine.action_ref and not theirs.action_ref:
        if mine.action_digest == theirs.action_digest:
            return "", ""
        return f"action_digest differs from the one {where} names ({core.PLAIN_DIGESTS_WITHHELD})", ""

    def keyed(record) -> dict | None:
        return None if record.keyed_under is None else dict(zip(("chain", "chain_key"), record.keyed_under, strict=True))

    verdict = core.compare_refs(mine.action_ref or None, keyed(mine), theirs.action_ref or None, keyed(theirs))
    if verdict == core.SAME:
        return "", ""
    if verdict == core.DIFFERENT:
        return f"action_ref {mine.action_ref}; {where} names {theirs.action_ref}, under the same key id", ""
    return "", (
        f"action reference: {core.CANNOT_COMPARE} with {where} (two key ids, or a keyed reference beside a plain "
        "digest): whether the two name one action is unknown"
    )


def _attempt_fields(r: Reconciliation) -> dict:
    """What every record of one attempt names alike: the attempt, its permit, when it left."""
    return {"attempt": r.attempt, "permit_digest": r.permit_digest, "dispatched_at": _when(r.dispatched_at)}


def _receipt_problems(
    r: Reconciliation, chain: Chain, i: int, inputs: Inputs, index: _Index, about, effects
) -> tuple[list[str], list[str]]:
    """Every way receipt ``r`` does not match what the record holds for its dispatch:
    the chain it would prove (deployment, workflow, tool, action), its gate decision on
    record, the observed effect of the same dispatch, and the other receipts of it. And,
    apart, every record of the dispatch its action reference cannot be compared with
    (:func:`_same_action`): unknown, which is neither a match nor a mismatch."""
    problems: list[str] = []
    uncompared: list[str] = []
    if r.deployment != inputs.deployment:
        problems.append(f"deployment {r.deployment!r}, not this one ({inputs.deployment or 'unnamed'})")
    if r.workflow != chain.workflow:
        problems.append(f"workflow {r.workflow!r}; the chain serves {chain.workflow!r}")
    tool = f"{r.tool_kind} {r.tool_identifier!r}"
    invokes = _last_hop_before(chain, i, INVOKES)
    if invokes is None:
        problems.append(f"tool {tool}; the chain names no tool in an invokes hop")
    elif not _same_tool(index, invokes.target, ObservedEffect(r.tool_kind, r.tool_identifier, r.gate_outcome_id)):
        problems.append(f"tool {tool}; the chain's invokes hop names {invokes.target.kind} {invokes.target.ref!r}")
    performs = _last_hop_before(chain, i, PERFORMS)
    if performs is None:
        problems.append(f"action {r.action!r}; the chain names no action in a performs hop")
    elif performs.target.ref != r.action:
        problems.append(f"action {r.action!r}; the chain's performs hop names {performs.target.ref!r}")
    gate = inputs.outcomes.get(r.gate_outcome_id)
    if gate is not None:
        if gate.workflow != r.workflow:
            problems.append(f"gate_outcome_id {r.gate_outcome_id}: that gate decision is for {gate.workflow!r}")
        if gate.evidence != _composition.EVIDENCE_AUTHORIZATION_CHECK:
            problems.append(
                f"gate_outcome_id {r.gate_outcome_id}: that outcome is {gate.evidence} evidence, not a signed Action "
                "Gate decision that verifies now"
            )
        elif gate.status != _composition.HELD:
            problems.append(f"gate_outcome_id {r.gate_outcome_id}: that gate decision did not permit it ({gate.status})")
    mine = _dispatch_fields(r)
    for outcome, effect in effects:
        where = f"observed effect {outcome.outcome_id} of the same dispatch"
        theirs = {
            "workflow": outcome.workflow,
            "tool": f"{effect.tool_kind} {effect.tool_identifier!r}",
            "action": effect.action,
        }
        problems.extend(f"{name} {mine[name]!r}; {where} names {value!r}" for name, value in theirs.items() if mine[name] != value)
        differs, unknown = _same_action(r, effect, where)
        problems.extend([differs] if differs else [])
        uncompared.extend([unknown] if unknown else [])
        if effect.gate_outcome_id == r.gate_outcome_id and effect.permit_digest != r.permit_digest:
            problems.append(f"permit_digest {r.permit_digest}; {where}, of the same attempt, names {effect.permit_digest}")
    for other in about:
        if other.receipt_id == r.receipt_id:
            continue
        where = f"receipt {other.receipt_id} of the same dispatch"
        theirs = _dispatch_fields(other)
        problems.extend(f"{name} {mine[name]!r}; {where} names {theirs[name]!r}" for name in mine if mine[name] != theirs[name])
        differs, unknown = _same_action(r, other, where)
        problems.extend([differs] if differs else [])
        uncompared.extend([unknown] if unknown else [])
        if other.gate_outcome_id == r.gate_outcome_id:
            own, same = _attempt_fields(r), _attempt_fields(other)
            problems.extend(
                f"{name} {own[name]!r}; {where}, of the same gate decision, names {same[name]!r}"
                for name in own
                if own[name] != same[name]
            )
        elif other.attempt == r.attempt:
            problems.append(f"attempt {r.attempt}; {where} names the same attempt under gate decision {other.gate_outcome_id}")
    return problems, uncompared


def _listed(names: list[str]) -> str:
    return ", ".join(names)


def readback(chain: Chain, inputs: Inputs, index: _Index | None = None, i: int | None = None) -> Readback | None:
    """What the reconciliation receipts on record say about the dispatch the chain's gate
    decision let through, as the ``produces`` hop reads it; None when no receipt is
    about it.

    THE DISPATCH: the one the receipts naming the chain's gate decision name, and the one
    the cited observed effect names when it was observed on that gate decision. Every
    receipt of that dispatch is read, whatever attempt it is of: a retry keeps the
    dispatch id (it is the idempotency key the provider was given) under a later attempt
    with a gate decision and a permit of its own.

    BINDING (:class:`ReceiptBinding`): a receipt proves only when it names this
    deployment, the chain's workflow, the tool its invokes hop names and the action its
    performs hop names; its gate decision is on record as a signed permit for that
    workflow; and it agrees with every other record of its dispatch -- the observed
    effect and the other receipts -- on the tool, the action and the action digest (or,
    for a v5 document and a version 2 receipt, the keyed action reference under one key
    id), and, for the same attempt, on the permit digest, the attempt and the instant it
    left. Any mismatch reads ``reconciliation_mismatch`` and nothing about the dispatch
    proves. A receipt whose action reference CANNOT BE COMPARED with another record of
    its dispatch (:func:`_same_action`) binds nothing either, and reads
    ``reconciliation_cannot_compare``: unknown is never a match, and it is no conflict.
    A receipt whose gate decision is not on record yet is kept, and binds once it is.

    CONFLICT (``effect_evidence_conflicts``): one attempt read both applied (an observed
    effect, or a ``committed`` receipt) and not applied (a ``failed`` one); two attempts
    read applied; or an attempt read not applied after an earlier attempt read applied.
    Conflicting evidence proves nothing. The ``not_applied`` of an EARLIER attempt is no
    conflict: it is the answer that allowed the retry (Achilles carries out a retry only
    after a readback answers not_applied). An observed attempt no receipt numbers is the
    dispatch's last: Achilles never retries an observed one.

    THE CHAIN'S OWN ATTEMPT (the gate decision it cites): a bound ``committed`` receipt
    proves the hop (``readback``); a bound ``failed`` one breaks it
    (``effect_not_produced``) -- the action did not produce the effect, whatever a later
    attempt did; ``cannot_say`` alone leaves it unproven (``effect_unknown``)."""
    gate = chain.gate_outcome_id
    effect = _cited_effect(chain, inputs)
    own = sorted(
        (r for r in inputs.reconciliations if gate and r.gate_outcome_id == gate),
        key=lambda r: (r.attempt, r.read_at, r.receipt_id),
    )
    dispatches = {r.dispatch_id for r in own}
    if effect is not None and gate and effect.gate_outcome_id == gate:
        dispatches.add(effect.dispatch_id)
    if not dispatches:
        return None
    index = index if index is not None else _Index(inputs.graph, inputs.edge_history)
    if i is None:
        i = max((k for k, h in enumerate(chain.hops) if h.relation == PRODUCES), default=len(chain.hops) - 1)
    if len(dispatches) > 1:
        why = f"dispatch_id: the evidence of gate decision {gate} names more than one dispatch ({_listed(sorted(dispatches))})"
        return Readback(
            dispatch_id="",
            bindings=tuple(ReceiptBinding(r, False, why) for r in own),
            readings=(
                Reading(
                    UNPROVEN,
                    "reconciliation_mismatch",
                    f"{why}: one gate decision lets one dispatch through, and a receipt that does not match the record "
                    "proves nothing",
                ),
            ),
        )
    (dispatch,) = dispatches
    about = sorted(
        (r for r in inputs.reconciliations if r.dispatch_id == dispatch),
        key=lambda r: (r.attempt, r.read_at, r.receipt_id),
    )
    if not about:
        return None
    effects = sorted(
        (
            (o, o.effect)
            for o in inputs.outcomes.values()
            if o.evidence == _composition.EVIDENCE_OBSERVED_EFFECT and o.effect is not None and o.effect.dispatch_id == dispatch
        ),
        key=lambda pair: pair[0].outcome_id,
    )

    bindings: list[ReceiptBinding] = []
    mismatched: list[ReceiptBinding] = []
    unknown: list[ReceiptBinding] = []
    for r in about:
        problems, uncompared = _receipt_problems(r, chain, i, inputs, index, about, effects)
        if problems:
            binding = ReceiptBinding(r, False, "; ".join(problems + uncompared))
            mismatched.append(binding)
        elif uncompared:
            binding = ReceiptBinding(r, False, "; ".join(uncompared))
            unknown.append(binding)
        elif r.gate_outcome_id not in inputs.outcomes:
            binding = ReceiptBinding(
                r,
                False,
                f"its gate decision {r.gate_outcome_id} is not on record here: stored, it proves nothing until it binds",
            )
        else:
            binding = ReceiptBinding(r, True)
        bindings.append(binding)
    kept = tuple(bindings)
    if mismatched:
        named = " | ".join(f"receipt {b.receipt.receipt_id}: {b.why}" for b in mismatched)
        return Readback(
            dispatch,
            kept,
            (
                Reading(
                    UNPROVEN,
                    "reconciliation_mismatch",
                    f"{named}. A receipt that does not match the record proves nothing about dispatch {dispatch}",
                ),
            ),
        )
    if unknown:
        # Unknown is unknown, never ok: nothing about the dispatch is read as proven by a
        # receipt while one of its records cannot be set beside another. And never a
        # conflict: the hop is unproven, not broken.
        named = " | ".join(f"receipt {b.receipt.receipt_id}: {b.why}" for b in unknown)
        return Readback(
            dispatch,
            kept,
            (
                Reading(
                    UNPROVEN,
                    "reconciliation_cannot_compare",
                    f"{named}. A receipt that cannot be compared with the record binds nothing about dispatch "
                    f"{dispatch}: it is neither a match nor a conflict",
                ),
            ),
        )

    # What each attempt of the dispatch reads, by its gate decision.
    attempts: dict[str, dict] = {}
    for r in about:
        entry = attempts.setdefault(r.gate_outcome_id, {"number": r.attempt, "applied": [], "not_applied": [], "no_answer": []})
        entry[_reads(r.conclusion)].append(f"receipt {r.receipt_id}")
    for outcome, observed in effects:
        entry = attempts.setdefault(observed.gate_outcome_id, {"number": None, "applied": [], "not_applied": [], "no_answer": []})
        entry['applied'].append(f"observed effect {outcome.outcome_id}")

    def label(g: str) -> str:
        number = attempts[g]["number"]
        return f"attempt {number} (gate decision {g})" if number is not None else f"the observed attempt (gate decision {g})"

    applied = sorted(g for g, a in attempts.items() if a["applied"])
    conflicts: list[str] = []
    if len(applied) > 1:
        each = "; ".join(f"{label(g)}: {_listed(attempts[g]['applied'])}" for g in applied)
        conflicts.append(f"{len(applied)} attempts of dispatch {dispatch} read applied ({each}), and one dispatch produces its effect once")
    for g in applied:
        if attempts[g]["not_applied"]:
            conflicts.append(
                f"{label(g)} read both applied ({_listed(attempts[g]['applied'])}) and not_applied "
                f"({_listed(attempts[g]['not_applied'])})"
            )
    if len(applied) == 1 and attempts[applied[0]]["number"] is not None:
        first = attempts[applied[0]]["number"]
        for g in sorted(attempts):
            later = attempts[g]
            if g != applied[0] and later["not_applied"] and later["number"] is not None and later["number"] > first:
                conflicts.append(
                    f"{label(g)} read not_applied ({_listed(later['not_applied'])}) after {label(applied[0])} read applied "
                    f"({_listed(attempts[applied[0]]['applied'])})"
                )
    if conflicts:
        return Readback(
            dispatch,
            kept,
            (
                Reading(
                    UNPROVEN,
                    "effect_evidence_conflicts",
                    f"{'; '.join(conflicts)}: conflicting evidence for one dispatch proves nothing",
                ),
            ),
        )

    mine = attempts.get(gate)
    if mine is None:
        return Readback(dispatch, kept, ())
    bound = {b.receipt.receipt_id for b in bindings if b.binds}

    def of(conclusion: str) -> list[Reconciliation]:
        return [r for r in own if r.conclusion == conclusion]

    def unbound(receipts: list[Reconciliation]) -> Reading:
        return Reading(
            UNPROVEN,
            "reconciliation_unbound",
            f"{_listed([f'receipt {r.receipt_id}' for r in receipts])} of dispatch {dispatch} name gate decision {gate}, "
            "which is not on record here: stored, they prove nothing until it is",
        )

    if mine["applied"]:
        committed = of(RECONCILED_COMMITTED)
        proving = [r for r in committed if r.receipt_id in bound]
        if proving:
            r = proving[0]
            return Readback(
                dispatch,
                kept,
                (
                    Reading(
                        PROVEN,
                        "readback",
                        f"the provider's readback answered {r.answer} for dispatch {dispatch}, attempt {r.attempt} "
                        f"(receipt {r.receipt_id}, read from {r.provider} at {_when(r.read_at)}): the action produced the "
                        "effect, proven after the fact by reading the provider back",
                    ),
                ),
            )
        # Applied by the observed effect alone (which proves it), or by receipts that do not bind yet.
        return Readback(dispatch, kept, (unbound(committed),) if committed else ())
    if mine["not_applied"]:
        failed = of(RECONCILED_FAILED)
        breaking = [r for r in failed if r.receipt_id in bound]
        if not breaking:
            return Readback(dispatch, kept, (unbound(failed),))
        r = breaking[0]
        later = f"; {label(applied[0])} of the same dispatch produced it" if applied else ""
        return Readback(
            dispatch,
            kept,
            (
                Reading(
                    BROKEN,
                    "effect_not_produced",
                    f"the provider's readback answered {r.answer} for dispatch {dispatch}, attempt {r.attempt} (receipt "
                    f"{r.receipt_id}, read from {r.provider} at {_when(r.read_at)}): the dispatch this chain's gate "
                    f"decision let through did not produce the effect{later}",
                ),
            ),
        )
    r = [r for r in own if _reads(r.conclusion) == "no_answer"][0]
    return Readback(
        dispatch,
        kept,
        (
            Reading(
                UNPROVEN,
                "effect_unknown",
                f"the provider could not say whether dispatch {dispatch}, attempt {r.attempt} was applied (receipt "
                f"{r.receipt_id} answered {r.answer}, read from {r.provider} at {_when(r.read_at)}): the effect stays "
                "unknown",
            ),
        ),
    )


def _effect_instant(chain: Chain, inputs: Inputs) -> datetime | None:
    """When the chain's effect happened, as far as a signature says: the instant of
    the observed effect it cites, read from the document its signed digest names. None
    when it cites none, or one that is not this workflow's, not an observed effect, or
    carries no document in force."""
    cited = chain.effect_outcome_id
    outcome = inputs.outcomes.get(cited) if cited else None
    if (
        outcome is None
        or outcome.workflow != chain.workflow
        or outcome.evidence != _composition.EVIDENCE_OBSERVED_EFFECT
        or outcome.effect is None
    ):
        return None
    return outcome.effect.observed_at


def _instant_unknown(chain: Chain) -> Reading:
    return Reading(
        UNPROVEN,
        "effect_instant_unknown",
        f"the chain cites no observed effect whose signed document says when the effect happened "
        f"({chain.effect_outcome_id or 'none cited'}), so nothing can be placed against it",
    )


def _when(instant: datetime | None) -> str:
    return instant.isoformat() if instant is not None else "never"


def _authenticated_as(chain, i, source, target, inputs, index) -> list[Reading]:
    hop = chain.hops[i]
    person, principal = hop.source.ref, hop.target.ref
    named = [a for a in inputs.authentications if a.person == person and a.principal == principal]
    if not named:
        return [
            Reading(
                UNPROVEN,
                "no_authentication_record",
                f"no signed authentication record in force says {person!r} signed in as {principal!r}",
            )
        ]
    # The sign-in the gate saw at dispatch, if it saw one: only that record proves it.
    dispatch, _ = _dispatch_state(chain, inputs)
    if dispatch is not None and dispatch.assertion_digest is not None:
        named = [a for a in named if a.assertion_digest == dispatch.assertion_digest]
        if not named:
            return [
                Reading(
                    UNPROVEN,
                    "authentication_not_dispatched",
                    f"the dispatch carried sign-in assertion {dispatch.assertion_digest}; no record in force of it "
                    f"says {person!r} signed in as {principal!r}",
                )
            ]
    instant = _effect_instant(chain, inputs)
    if instant is None:
        return [_instant_unknown(chain)]
    opens = instant - timedelta(seconds=AUTHENTICATION_WINDOW_SECONDS)
    in_window = [a for a in named if opens <= a.authenticated_at <= instant]
    live = [a for a in in_window if instant < a.expires_at]
    if live:
        a = max(live, key=lambda a: (a.authenticated_at, a.outcome_id))
        return [
            Reading(
                PROVEN,
                "authentication",
                f"{person!r} signed in as {principal!r} through {a.issuer or 'an identity provider'} "
                f"({a.protocol or 'protocol unnamed'}) at {_when(a.authenticated_at)}, inside the chain's window "
                f"[{_when(opens)}, {_when(instant)}], in a session open until {_when(a.expires_at)} "
                f"(record {a.outcome_id}, witnessed by {a.witness or 'unnamed'})",
            )
        ]
    if in_window:
        a = max(in_window, key=lambda a: (a.expires_at, a.outcome_id))
        return [
            Reading(
                UNPROVEN,
                "authentication_expired",
                f"the session {person!r} opened as {principal!r} at {_when(a.authenticated_at)} expired at "
                f"{_when(a.expires_at)}, before the effect at {_when(instant)}",
            )
        ]
    return [
        Reading(
            UNPROVEN,
            "authentication_out_of_window",
            f"{len(named)} sign-in(s) of {person!r} as {principal!r} on record, none inside the chain's window "
            f"[{_when(opens)}, {_when(instant)}]: at {', '.join(sorted(_when(a.authenticated_at) for a in named))}",
        )
    ]


def _names(index: _Index, node: Node, kind: str, ref: str) -> bool:
    """Whether ``node`` is the ``kind`` ``ref`` a record names: the same kind, and the
    same reference -- or, for a graph kind, two references that resolve to the same
    one component."""
    if node.kind != kind:
        return False
    if node.ref == ref:
        return True
    if kind not in GRAPH_KINDS:
        return False
    named, _ = index.resolve(node)
    recorded, _ = index.resolve(Node(kind, ref))
    return named is not None and recorded is not None and named.uuid == recorded.uuid


def _delegates_to(chain, i, source, target, inputs, index) -> list[Reading]:
    hop = chain.hops[i]
    named = [
        d
        for d in inputs.delegations
        if _names(index, hop.source, d.principal_kind, d.principal_ref) and _names(index, hop.target, AGENT, d.agent)
    ]
    who = f"{hop.source.kind} {hop.source.ref!r}"
    if not named:
        return [
            Reading(
                UNPROVEN,
                "no_delegation_record",
                f"no signed delegation record in force says {who} delegated to agent {hop.target.ref!r}",
            )
        ]
    # The grant the gate saw at dispatch, if it saw one: only that grant proves it.
    dispatch, _ = _dispatch_state(chain, inputs)
    if dispatch is not None and dispatch.grant_digest is not None:
        named = [d for d in named if d.grant_digest == dispatch.grant_digest]
        if not named:
            return [
                Reading(
                    UNPROVEN,
                    "delegation_not_dispatched",
                    f"the dispatch carried grant {dispatch.grant_digest}; no record in force of it says {who} "
                    f"delegated to agent {hop.target.ref!r}",
                )
            ]
    instant = _effect_instant(chain, inputs)
    if instant is None:
        return [_instant_unknown(chain)]
    actions = [h.target.ref for h in chain.hops[i + 1 :] if h.relation == PERFORMS]
    if not actions:
        return [
            Reading(
                UNPROVEN,
                "delegation_action_unnamed",
                f"the chain names no action after {who}'s delegation for its scope to cover",
            )
        ]
    grants: dict[str, list[Delegation]] = {}
    for d in named:
        grants.setdefault(d.grant_digest, []).append(d)
    failures: list[Reading] = []
    for digest in sorted(grants):
        records = grants[digest]
        grant = records[0]  # the digest binds every record of it to the same grant
        # REVOCATION IS AUTHORITY, read at the effect's instant: the earliest revocation
        # on record. Revoked after the effect, the effect was produced under a grant in
        # force and stays proven; revoked before (or at) it, it was not.
        revoked = min((r.revoked_at for r in records if r.revoked_at is not None), default=None)
        why: list[Reading] = []
        outside = [a for a in actions if a not in grant.actions]
        if outside:
            why.append(
                Reading(
                    UNPROVEN,
                    "delegation_out_of_scope",
                    f"grant {digest} delegated {sorted(grant.actions)}; the chain performs {outside}",
                )
            )
        if instant < grant.not_before:
            why.append(
                Reading(
                    UNPROVEN,
                    "delegation_out_of_window",
                    f"grant {digest} opens at {_when(grant.not_before)}, after the effect at {_when(instant)}",
                )
            )
        elif instant >= grant.not_after:
            why.append(
                Reading(
                    UNPROVEN,
                    "delegation_expired",
                    f"grant {digest} closed at {_when(grant.not_after)}, before the effect at {_when(instant)}",
                )
            )
        if revoked is not None and revoked <= instant:
            why.append(
                Reading(
                    UNPROVEN,
                    "delegation_revoked",
                    f"grant {digest} was revoked at {_when(revoked)}, before the effect at {_when(instant)}",
                )
            )
        if not why:
            after = f"; revoked at {_when(revoked)}, after the effect, which stands" if revoked is not None else ""
            return [
                Reading(
                    PROVEN,
                    "delegation",
                    f"{who} delegated agent {hop.target.ref!r} {sorted(grant.actions)} for "
                    f"[{_when(grant.not_before)}, {_when(grant.not_after)}), holding the effect at {_when(instant)} "
                    f"(grant {digest}, witnessed by {grant.witness or 'unnamed'}){after}",
                )
            ]
        failures.extend(why)
    # No grant proves it: every reason any grant fails for, each code once.
    seen: set[str] = set()
    return [r for r in failures if not (r.code in seen or seen.add(r.code))]


_relation_checks = {
    AUTHENTICATED_AS: _authenticated_as,
    DELEGATES_TO: _delegates_to,
    UNDER_POLICY: _under_policy,
    INVOKES: _invokes,
    THROUGH_IDENTITY: _through_identity,
    PERFORMS: _performs,
    PRODUCES: _produces,
}


def _in_grammar(hop: Hop) -> bool:
    spec = GRAMMAR.get(hop.relation)
    return spec is not None and hop.source.kind in spec[0] and hop.target.kind in spec[1]


def verify(chain: Chain, inputs: Inputs, cited: Cited | None = None) -> ChainVerdict:
    """Every hop of ``chain``, read against ``inputs``. Pure; never raises on data.

    A hop in no relation the grammar in force defines -- a stored row written under
    a grammar since changed -- is unproven, read rather than refused: a stored
    chain is never dropped from the decision for being malformed. A relation in
    :data:`NO_RECORD_RELATIONS` is unproven whatever its checks would say.

    ``cited``: a :class:`Cited` to fill with what the hops were read against, for a
    reader that serves it; the verdict is the same with it or without it."""
    index = _Index(inputs.graph, inputs.edge_history)
    index.cited = cited
    if cited is not None:
        dispatch, _ = _dispatch_state(chain, inputs)
        cited.dispatch_at = dispatch.dispatched_at if dispatch is not None else None
    out = []
    for i, hop in enumerate(chain.hops):
        if not _in_grammar(hop):
            readings = [
                Reading(UNPROVEN, "not_in_grammar", f"{hop.relation!r} from {hop.source.kind} to {hop.target.kind}")
            ]
        else:
            source, source_readings = index.resolve(hop.source)
            target, target_readings = index.resolve(hop.target)
            if cited is not None:
                cited.resolved[i] = (
                    source.uuid if source is not None else None,
                    target.uuid if target is not None else None,
                )
            check = _no_record if hop.relation in NO_RECORD_RELATIONS else _relation_checks.get(hop.relation)
            readings = [*source_readings, *target_readings]
            if check is not None:
                readings += check(chain, i, source, target, inputs, index)
        out.append(_hop_verdict(i, hop, readings))
    verdict = worst(h.verdict for h in out) if out else UNPROVEN
    return ChainVerdict(chain=chain, verdict=verdict, hops=tuple(out))


def in_force(records: Sequence[tuple[int, Chain]]) -> tuple[list[int], list[int]]:
    """Which recorded chains stand: the newest per ``(workflow, effect)``, by the
    order they were recorded in. Returns ``(standing, superseded)`` record keys.

    A newer chain for the same effect of the same workflow is a correction of the
    older one, and the older one is kept and published as superseded -- never
    deleted. The cost, owned: a chain with a broken hop is lifted by recording the
    chain that actually ran. Lifted to what that chain proves, and no further:
    every chain is verified against the record, so a newer chain claims nothing the
    graph, the approval and the signed outcomes do not bear out."""
    newest: dict[tuple[str, str], int] = {}
    for key, chain in records:
        group = (chain.workflow, chain.effect)
        if group not in newest or key > newest[group]:
            newest[group] = key
    standing = sorted(newest.values())
    kept = set(standing)
    return standing, sorted(k for k, _ in records if k not in kept)
