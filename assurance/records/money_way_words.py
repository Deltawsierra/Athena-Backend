"""One way software can send money: what is taken of it, and whether anybody outside approves. Pure.

**A way** (:func:`check`) is who writes the order, what carries it, which account pays, which bank
or payment house takes it, the most it can pay, and what is known of an approval on it.

**Whether somebody outside approves** (:func:`word`) is worked out here and never posted. It is one
of four words. ``approved_outside``: an approval stands in something other than the software that
writes the order, and that software can neither grant it, nor change it, nor answer for it, each
said in so many words. ``approved_inside``: an approval that the same software can grant, change or
answer for, however it is called. ``nobody``: no approval, or one that is only asked from an amount
that no order on this way reaches. ``not_known``: anything else, since a part nobody has looked
at is no approval.

An approval that is asked from an amount on leaves the smaller orders to nobody, and one that ends
at an amount says nothing of the larger ones. Both are said beside the word (:func:`limits`).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from decimal import Decimal

from .no_key_kept import text_of
from .own_incidents import _exactly, _one_of
from .refusals import RecordRefused

OUTSIDE, INSIDE, NOBODY, NOT_KNOWN = "approved_outside", "approved_inside", "nobody", "not_known"
READS = {
    OUTSIDE: "approved outside", INSIDE: "approved only inside the same software", NOBODY: "nobody approves",
    NOT_KNOWN: "not known",
}
YES, NO = "yes", "no"
CAN = {"grant": "grant it", "change": "change it", "answer_for": "answer for it"}
EVERY_ORDER, NO_LIMIT = "every_order", "no_limit"
PERSON, EVIDENCE = "person", "evidence"
FIELDS = ("name", "writes_the_order", "carried_by", "pays_from", "taken_by", "pays_at_most", "approval", "source")
_AMOUNT = re.compile(r"(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,3})?")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
#: An account's own number, in the forms banks write it in.
_ACCOUNT = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,}|[0-9](?: ?[0-9]){7,}")


def name_of(value: object, what: str, most: int = 200) -> str:
    """A name in words: no key, and no number of an account."""
    said = text_of(value, what, most)
    if _ACCOUNT.search(said):
        raise RecordRefused(
            "looks_like_an_account", f"{what} looks as if it holds the number of an account. Give the name it goes by. Nothing "
            "was stored, and what was sent is not said back")
    return said


def money(value: object, what: str) -> dict | None:
    """``{"amount", "currency"}``, or None for an amount nobody knows."""
    from mythos_core.currency import REPORTABLE_MINOR_UNITS

    if value is None:
        return None
    _exactly(value, what, ("amount", "currency"))
    amount, currency = value["amount"], value["currency"]
    if not isinstance(amount, str) or _AMOUNT.fullmatch(amount) is None or not isinstance(currency, str) \
            or currency not in REPORTABLE_MINOR_UNITS:
        raise RecordRefused(
            "amount_malformed", f"{what} is an amount in digits as text, such as 2500.00, with its currency as three capitals, "
            "or null: not known")
    return {"amount": amount, "currency": currency}


def _part(value: object, what: str) -> dict:
    """A piece of software by the name it goes by, and the part of the inventory it is, or None."""
    given = _exactly(value, what, ("software", "asset"))
    if given["asset"] is not None and (not isinstance(given["asset"], str) or _UUID.fullmatch(given["asset"]) is None):
        raise RecordRefused("subject_malformed", f"the asset of {what} is the uuid of a part in the inventory, or null")
    return {"software": name_of(given["software"], f"software of {what}"), "asset": given["asset"]}


def _approval(value: object, moment) -> dict:
    given = _exactly(value, "approval", ("there_is", "whose", "stands_in", "software_can", "asked_from", "up_to", "held_back"))
    there_is = _one_of(given["there_is"], "there_is", (YES, NO, NOT_KNOWN))
    rest = {name: given[name] for name in given if name != "there_is"}
    if there_is != YES:
        if any(one is not None for one in rest.values()):
            raise RecordRefused("document_malformed", "where there is no approval, or it is not known, the rest of it is null")
        return {"there_is": there_is, **rest}
    can = _exactly(given["software_can"], "software_can", tuple(CAN))
    held = given["held_back"]
    if held is not None:
        held = _exactly(held, "held_back", ("at", "what", "crossover"))
        if held["crossover"] is not None and (not isinstance(held["crossover"], str) or _UUID.fullmatch(held["crossover"]) is None):
            raise RecordRefused("subject_malformed", "crossover is the uuid of a crossover on record here, or null")
        at = moment(held["at"], "held_back.at")
        if at is None:
            raise RecordRefused("moment_malformed", "held_back.at is when it held something back. Where nobody saw that, held_back is null")
        held = {"at": at, "what": text_of(held["what"], "held_back.what", 300), "crossover": held["crossover"]}
    return {
        "there_is": YES, "whose": name_of(given["whose"], "whose"),
        "stands_in": None if given["stands_in"] is None else _part(given["stands_in"], "stands_in"),
        "software_can": {name: _one_of(can[name], f"software_can.{name}", (YES, NO, NOT_KNOWN)) for name in CAN},
        "asked_from": EVERY_ORDER if given["asked_from"] == EVERY_ORDER else money(given["asked_from"], "asked_from"),
        "up_to": NO_LIMIT if given["up_to"] == NO_LIMIT else money(given["up_to"], "up_to"), "held_back": held}


def check(value: object, *, moment, rests_on) -> dict:
    """What is posted of one way, or a refusal. ``moment`` takes a moment that has come or None, and
    ``rests_on`` a list of evidence on record."""
    given = _exactly(value, "a way money can be sent", FIELDS)
    carried = _exactly(given["carried_by"], "carried_by", ("what", "connection"))
    most = _exactly(given["pays_at_most"], "pays_at_most", ("in_one_order", "in_one_day"))
    source = _exactly(given["source"], "source", ("kind", "says", "seen_at", "rests_on"))
    kind, seen = _one_of(source["kind"], "source.kind", (PERSON, EVIDENCE)), moment(source["seen_at"], "source.seen_at")
    if seen is None:
        raise RecordRefused("moment_malformed", "source.seen_at is when whoever says this saw it so, with its time zone")
    if kind == PERSON and source["rests_on"] != []:
        raise RecordRefused("document_malformed", "what a person says rests on no record: rests_on is an empty list")
    most = {name: money(most[name], f"pays_at_most.{name}") for name in most}
    if None not in most.values() and most["in_one_order"]["currency"] != most["in_one_day"]["currency"]:
        raise RecordRefused("amount_malformed", "the most in one order and in one day are in one currency")
    if _more(most["in_one_order"], most["in_one_day"]):
        raise RecordRefused("amount_malformed", "one order cannot pay more than one day can")
    return {
        "name": name_of(given["name"], "name"), "writes_the_order": _part(given["writes_the_order"], "writes_the_order"),
        "carried_by": {"what": name_of(carried["what"], "carried_by.what"),
                       "connection": None if carried["connection"] is None else name_of(carried["connection"], "connection", 120)},
        "pays_from": name_of(given["pays_from"], "pays_from"), "taken_by": name_of(given["taken_by"], "taken_by"),
        "pays_at_most": most, "approval": _approval(given["approval"], moment),
        "source": {"kind": kind, "says": text_of(source["says"], "source.says", 500), "seen_at": seen,
                   "rests_on": rests_on(source["rests_on"]) if kind == EVIDENCE else []}}


# ----------------------------------------------------------------------- what it reads as


def _spelled(name: str) -> str:
    return " ".join(name.casefold().split())


def _same(one: Mapping, other: Mapping) -> bool:
    return _spelled(one["software"]) == _spelled(other["software"]) or (
        one["asset"] is not None and one["asset"] == other["asset"])


def shown(amount: Mapping) -> str:
    return f"{amount['amount']} {amount['currency']}"


def _more(one: Mapping | str | None, other: Mapping | None) -> bool:
    """Whether amount ``one`` is known to be more than ``other``: never across two currencies."""
    return isinstance(one, Mapping) and other is not None and one["currency"] == other["currency"] \
        and Decimal(one["amount"]) > Decimal(other["amount"])


def most_of(way: Mapping) -> Mapping | None:
    """The most a way can pay in one day; where only the most in one order is known, that."""
    return way["pays_at_most"]["in_one_day"] or way["pays_at_most"]["in_one_order"]


def word(way: Mapping) -> tuple[str, str]:
    """Whether somebody outside approves on this way, and why it reads so."""
    writer, approval = way["writes_the_order"], way["approval"]
    if approval["there_is"] == NO:
        return NOBODY, "there is no approval on it"
    if approval["there_is"] != YES:
        return NOT_KNOWN, "whether there is an approval on it is not known"
    if _more(approval["asked_from"], way["pays_at_most"]["in_one_order"]):
        return NOBODY, (f"the approval is only asked from {shown(approval['asked_from'])} on, and one order is at most "
                        f"{shown(way['pays_at_most']['in_one_order'])}")
    if approval["stands_in"] is not None and _same(writer, approval["stands_in"]):
        return INSIDE, "it stands in the software that writes the order"
    able = [said for name, said in CAN.items() if approval["software_can"][name] == YES]
    if able:
        return INSIDE, f"the software that writes the order can {' and '.join(able)}"
    open_ = [said for name, said in CAN.items() if approval["software_can"][name] != NO]
    if open_:
        return NOT_KNOWN, f"whether the software that writes the order can {' or '.join(open_)} is not known"
    if approval["stands_in"] is None:
        return NOT_KNOWN, "in which software the approval stands is not known"
    return OUTSIDE, "the software that writes the order can neither grant it, nor change it, nor answer for it"


def limits(way: Mapping) -> list[str]:
    """What an approval leaves to nobody, and what of it is not known."""
    approval, most, out = way["approval"], way["pays_at_most"], []
    if approval["there_is"] != YES:
        return out
    asked, up_to = approval["asked_from"], approval["up_to"]
    if asked is None:
        out.append("From which amount on it is asked is not known.")
    elif asked != EVERY_ORDER and Decimal(asked["amount"]):
        out.append(f"Orders below {shown(asked)} go out without it.")
    if up_to is None:
        out.append("Up to which amount it may approve is not known.")
    elif _more(most["in_one_order"], up_to if up_to != NO_LIMIT else None):
        out.append(f"It may approve up to {shown(up_to)}, and one order can be {shown(most['in_one_order'])}: who approves more "
                   "is not on record.")
    return out
