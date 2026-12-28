"""Which words of a record say that money moves in a system or that a bill can grow
(``docs/economics/spec-v1.md``, section 54.1).

Two words are kept apart. **Seen**: a record says what a part may do or whom it uses, as a
permission declared for a tool, or a provider recorded for a model. **Perhaps**: only a name, a
title or an address holds the word, or the word has other meanings too ("order", "limit",
"transfer"), or the permission is to read only. A name alone is never "seen", however clear it
looks. Neither says that money did move: nothing was watched for it.

Words are compared whole, never as part of another: "border" holds no order and "payload" no pay.

:data:`KINDS` names each place, the question asked where no record speaks of it, and the ready
scenarios that fit, the nearest first, each with why. Pure: words and nothing else.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

SEEN, PERHAPS, ASKED = "seen", "perhaps", "asked"
WORDS_SAY: Mapping[str, str] = MappingProxyType(
    {
        SEEN: "A record says it. Nobody watched money move.",
        PERHAPS: "Only a name or a word with several meanings hints at it. Look before you take it.",
        ASKED: "No record speaks of it. That is not a no: you are asked.",
    }
)

_AI = "mythos.economics.ai-pack/v1"
_BANK = "mythos.economics.banking-pack/v1"
_SAAS = "mythos.economics.saas-pack/v1"
_TALKED = (_AI, "ai_agent_talked_into_payment")
_MISTAKE = (_AI, "ai_agent_payment_mistake")


@dataclass(frozen=True)
class Place:
    says: str
    asks: str
    fits: tuple[tuple[tuple[str, str], str], ...]
    #: Words that mean this and nothing else, and words that may mean it.
    clear: frozenset[str] = frozenset()
    unclear: frozenset[str] = frozenset()


def _w(words: str) -> frozenset[str]:
    return frozenset(words.split())


#: Two words side by side are written with "+" and are read before single ones.
KINDS: Mapping[str, Place] = MappingProxyType(
    {
        "payments": Place(
            "Payments go out",
            "Can this system send a payment, or change one?",
            (
                (_TALKED, "an outsider's words get the agent to pay"),
                (_MISTAKE, "the agent pays wrongly with nobody attacking"),
                (
                    (_BANK, "payment_agent_misuse"),
                    "a bank's own payments are altered or started",
                ),
            ),
            _w(
                "payment payout disbursement remittance fund+transfer money+transfer wire+transfer bank+transfer sepa+transfer"
            ),
            _w("pay transfer wire ach sepa charge purchase invoice billing"),
        ),
        "refunds": Place(
            "Refunds are given",
            "Can this system give a customer money back?",
            (
                (
                    _TALKED,
                    "a refund is a payment that somebody can talk the agent into",
                ),
                (_MISTAKE, "a refund too high or paid twice"),
            ),
            _w("refund reimbursement chargeback"),
            _w("reimburse compensation"),
        ),
        "limits": Place(
            "Credit or spending limits are set",
            "Can this system raise what somebody may borrow or spend?",
            (
                (
                    (_AI, "ai_credit_wrongly_granted"),
                    "credit is given that should have been refused",
                ),
                (
                    (_BANK, "agent_approval_bypass"),
                    "a limit is raised without the approval it needs",
                ),
            ),
            _w(
                "credit+limit spending+limit payment+limit overdraft+limit transaction+limit"
            ),
            _w("limit credit overdraft"),
        ),
        "orders": Place(
            "Orders are placed",
            "Can this system order goods or services?",
            (
                (
                    _TALKED,
                    "an order is a payment that somebody can talk the agent into",
                ),
                (_MISTAKE, "a wrong or a double order"),
            ),
            _w("purchase+order place+order create+order order+create submit+order"),
            _w("order checkout cart booking procurement"),
        ),
        "discounts": Place(
            "Discounts are given",
            "Can this system lower a price or give a voucher?",
            (
                (_TALKED, "read what is paid out as the discount given away"),
                (_MISTAKE, "read the wrong amount as the discount too much"),
            ),
            _w("discount voucher coupon"),
            _w("rebate promo promotion price"),
        ),
        "bank_details": Place(
            "Bank details are kept or changed",
            "Can this system change where a payment goes?",
            (
                (
                    (_BANK, "payment_agent_misuse"),
                    "a payment goes to an account somebody put in",
                ),
                (_TALKED, "the agent is talked into paying another account"),
            ),
            _w("iban beneficiary payee bank+account bank+detail"),
            _w("bank account+number"),
        ),
        "metered_ai": Place(
            "An outside AI is used, whose bill can grow",
            "Does this system use an AI that is charged by use?",
            (
                ((_AI, "ai_runaway_bill_capped"), "a cap stops the service"),
                ((_AI, "ai_runaway_bill"), "no cap stops it"),
                (
                    (_AI, "ai_provider_failure"),
                    "the provider is gone and the work with it",
                ),
            ),
        ),
        "metered_cloud": Place(
            "An outside cloud service is used, whose bill can grow",
            "Does this system use a cloud service that is charged by use?",
            (
                (
                    (_SAAS, "saas_api_abuse"),
                    "somebody misuses the interface and the bill grows",
                ),
                ((_BANK, "third_party_provider_outage"), "the provider is gone"),
            ),
        ),
    }
)

_ONLY_READS = _w("read readonly view list get lookup search")
_CHANGES = _w(
    "write create send make execute submit change update issue initiate approve set manage admin full all"
)
_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")


def tokens(value) -> tuple[str, ...]:
    """The words of a name or permission: ``createRefunds`` and ``refunds:create`` alike."""
    words = (
        [w.lower() for w in _SPLIT.split(value) if w] if isinstance(value, str) else []
    )
    return tuple(
        w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
        for w in words
    )


def in_name(value) -> dict[str, str]:
    """The kinds a name, a title or an address hints at, each with the word: never more than perhaps."""
    words = tokens(value)
    have = set(words) | {f"{a}+{b}" for a, b in itertools.pairwise(words)}
    found = {}
    for kind, place in KINDS.items():
        hit = sorted(have & (place.clear | place.unclear))
        if hit:
            found[kind] = hit[0].replace("+", " ")
    return found


def in_permissions(permissions: Iterable) -> dict[str, tuple[str, str]]:
    """The kinds that declared permissions speak of: ``(seen or perhaps, the permission)``. Seen
    only where the words mean this and nothing else, and the permission is not to read only."""
    found: dict[str, tuple[str, str]] = {}
    for permission in permissions:
        words = tokens(permission)
        have = set(words) | {f"{a}+{b}" for a, b in itertools.pairwise(words)}
        reads_only = bool(have & _ONLY_READS) and not have & _CHANGES
        for kind, place in KINDS.items():
            if have & place.clear and not reads_only:
                found[kind] = (
                    (SEEN, permission)
                    if found.get(kind, (PERHAPS,))[0] != SEEN
                    else found[kind]
                )
            elif have & (place.clear | place.unclear):
                found.setdefault(kind, (PERHAPS, permission))
    return found


__all__ = [
    "ASKED",
    "KINDS",
    "PERHAPS",
    "SEEN",
    "WORDS_SAY",
    "Place",
    "in_name",
    "in_permissions",
    "tokens",
]
