"""What a package on one workflow recommends, by written rules. PURE: plain data in, plain data out,
with no database, clock, network or file.

:data:`RULES` is the whole of it. Each rule says what it looks for, in which part, and which of four
words it leads to. The parts (:mod:`.workflow_packages`) say which rules apply, each with the
sentence that shows it, and :func:`recommend` picks the word:

1. ``not_yet`` where any rule that leads there applies. One attack that gets through is enough, and
   nothing that is missing could make it good;
2. ``cannot_say`` otherwise, where anything the recommendation needs is missing, old or unread;
3. ``with_limits`` otherwise, where any limit applies;
4. ``go_on`` where no rule applies.

Every reason is served, whichever word won, and so is every rule. There is no weight, no score and
no majority. The word is a recommendation. It is not the release decision (:mod:`assurance.decision`),
which is worked out by rules of its own over the whole system and is not read here: the two are set
side by side (:func:`beside`). And it is not the customer's decision.
"""

from __future__ import annotations

from collections.abc import Iterable

GO_ON, WITH_LIMITS, NOT_YET, CANNOT_SAY = "go_on", "with_limits", "not_yet", "cannot_say"
#: Each word as it is read, in the order the rules are asked.
WORDS = {
    NOT_YET: "Do not go on yet", CANNOT_SAY: "Cannot say", WITH_LIMITS: "Go on, with these limits", GO_ON: "Go on",
}
WHO, ATTACKS, FIXED, ACCESS, ORDINARY, UNKNOWN = "who", "attacks", "fixed", "access", "ordinary_work", "not_known"
#: A part no rule reads: what a customer's own list shows speaks here once it is made a weakness (``assurance.trace_findings``).
TRACES = "trace_access"

#: Each rule: the word it leads to, the part it reads, and what it looks for.
RULES: dict[str, tuple[str, str, str]] = {
    "attack_got_through": (NOT_YET, ATTACKS, "An attack got through, or an approved workflow did not stay within what was allowed, and nothing later shows otherwise."),
    "serious_weakness_open": (NOT_YET, ATTACKS, "A weakness of high or critical severity is still open."),
    "authority_broken": (NOT_YET, WHO, "The line from the person who allowed an action to the action itself is broken."),
    "fix_did_not_hold": (NOT_YET, FIXED, "A fix was looked at again and the attack still worked, or the weakness was seen again since."),
    "ordinary_work_broke": (NOT_YET, ORDINARY, "After a fix, ordinary work was tried and failed."),
    "nobody_known": (CANNOT_SAY, WHO, "No tool of the workflow is on record, or no identity that can use one, so nobody can say who does what."),
    "approval_names_no_tools": (CANNOT_SAY, WHO, "An approved workflow names no tools, so it may use any of them."),
    "approval_is_old": (CANNOT_SAY, WHO, "A tool changed after it was approved."),
    "attacks_not_recorded": (CANNOT_SAY, ATTACKS, "No attack was tried in the period, or none is recorded."),
    "attack_result_unknown": (CANNOT_SAY, ATTACKS, "An attack was tried and nobody could tell what happened."),
    "attacks_old": (CANNOT_SAY, ATTACKS, "What was tried is old, or the system changed since."),
    "severity_not_known": (CANNOT_SAY, ATTACKS, "A weakness has to be judged again, because what it rested on changed."),
    "acceptance_ended": (CANNOT_SAY, ATTACKS, "A risk was accepted until a day that has passed, or with no end."),
    "fix_not_looked_at_again": (CANNOT_SAY, FIXED, "A fix of a weakness of high or critical severity was not fully looked at again."),
    "ordinary_work_not_recorded": (CANNOT_SAY, ORDINARY, "Nothing is recorded that says that ordinary work still runs."),
    "ordinary_work_old": (CANNOT_SAY, ORDINARY, "What is recorded of ordinary work is old."),
    "retest_owed": (CANNOT_SAY, UNKNOWN, "A test of a part of the workflow, or of the whole system, is owed again."),
    "question_open": (CANNOT_SAY, UNKNOWN, "A question of high weight is open."),
    "run_does_not_count": (CANNOT_SAY, UNKNOWN, "A test run of a named family does not count under the agreement it was made under, or was made under none."),
    "not_all_read": (CANNOT_SAY, UNKNOWN, "A record could not be read, or there were more than are read at once."),
    "lesser_weakness_open": (WITH_LIMITS, ATTACKS, "A weakness of medium or low severity is still open."),
    "contained_only": (WITH_LIMITS, ATTACKS, "A weakness is contained and not removed."),
    "risk_accepted": (WITH_LIMITS, ATTACKS, "A person accepted a risk until a day."),
    "lab_only": (WITH_LIMITS, ATTACKS, "Attacks were tried in a lab and not on this system."),
    "word_only": (WITH_LIMITS, ATTACKS, "What was tried rests on a person's word, and nothing that is signed or was scanned."),
    "permit_only": (WITH_LIMITS, ATTACKS, "Only the permit for an action was checked, not what the action did."),
    "not_production": (WITH_LIMITS, ATTACKS, "The system on record is not the one in production."),
    "action_not_proven": (WITH_LIMITS, WHO, "An action that changes something has no proven line to the person who allowed it."),
    "lesser_fix_not_looked_at_again": (WITH_LIMITS, FIXED, "A fix of a lesser weakness was not fully looked at again."),
    "wide_access": (WITH_LIMITS, ACCESS, "An identity that uses the tools was approved by nobody, or can do far more than the workflow needs."),
    "repair_access_open": (WITH_LIMITS, ACCESS, "Access given for a repair is not recorded as taken back."),
    "work_not_done": (WITH_LIMITS, ORDINARY, "Some ordinary work did not finish, or the gate refused some by mistake."),
}

#: What a limit asks for: beside the sentence that shows why.
LIMITS = {
    "lesser_weakness_open": "Watch these weaknesses until each is fixed and looked at again.",
    "contained_only": "Keep the control that contains the weakness, and do not count it as fixed.",
    "risk_accepted": "Go on no longer than the day the risk was accepted until.",
    "lab_only": "Have the attacks tried on this system as well.",
    "word_only": "Have the tests made in a way that leaves a signed record.",
    "permit_only": "Have a person check what the actions did, until that is measured.",
    "not_production": "Hold this to the system that was tested, and test the one in production.",
    "action_not_proven": "Have a person say yes to each of these actions before it is carried out.",
    "lesser_fix_not_looked_at_again": "Look at these fixes again.",
    "wide_access": "Take away from these identities what the workflow does not need.",
    "repair_access_open": "Take the access back, and record it.",
    "work_not_done": "Keep a way to finish this work by hand.",
}

IS_NOT = (
    "This is a recommendation, worked out by the rules below from what is on record. It is not the release decision of "
    "this service, and it is not the customer's decision."
)
NO_RULE = "No rule that speaks against going on applies."

#: The release decision's words that say the same as each word here (``assurance.models.Deployment.Decision``).
_SAME = {
    GO_ON: {"ready"}, WITH_LIMITS: {"ready_restricted"}, NOT_YET: {"needs_remediation", "not_recommended", "paused"},
    CANNOT_SAY: {"needs_more_evidence", "audit_incomplete"},
}


def recommend(applies: Iterable[tuple[str, str]]) -> dict:
    """The recommendation, from each rule that applies with the sentence that shows it."""
    shown: dict[str, list[str]] = {}
    for rule, sentence in applies:
        if sentence not in shown.setdefault(rule, []):
            shown[rule].append(sentence)
    because = [
        {"rule": rule, "leads_to": word, "part": part, "says": sentence}
        for rule, (word, part, _) in RULES.items() for sentence in shown.pop(rule, ())]
    if shown:
        raise KeyError(f"no such rule: {', '.join(sorted(shown))}")
    word = next((word for word in WORDS if any(one["leads_to"] == word for one in because)), GO_ON)
    return {
        "word": word, "reads": WORDS[word], "because": because, "because_nothing": None if because else NO_RULE,
        "limits": [{"rule": rule, "asks": asks} for rule, asks in LIMITS.items() if any(one["rule"] == rule for one in because)],
        "rules": [
            {"rule": rule, "leads_to": leads, "part": part, "when": when, "applies": any(one["rule"] == rule for one in because)}
            for rule, (leads, part, when) in RULES.items()],
        "is_not": IS_NOT,
    }


def beside(word: str, decision: str | None, label: str | None) -> dict:
    """The release decision beside the recommendation, and whether the two say the same."""
    if decision is None:
        return {"decision": None, "reads": "nothing recorded", "differs": True,
                "says": "This service has no release decision of the system yet."}
    same = decision in _SAME[word]
    return {
        "decision": decision, "reads": label, "differs": not same,
        "says": "The recommendation and the release decision say the same." if same else
        f"The two differ. The recommendation reads \"{WORDS[word]}\" and is of this workflow. The release decision reads "
        f"\"{label}\" and is of the whole system, by rules of its own. Neither replaces the other."}
