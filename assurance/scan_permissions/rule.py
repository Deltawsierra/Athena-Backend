"""What a scan may do, and what the chat assistant may be told: the permissions there are, and what each
answer says.

The rule that decides one is the shared core's (:func:`mythos_core.scan_permissions.decide`) and is written
nowhere here: a ceiling can only say no, a scan's own setting goes before the system's, the customer's and the
default, and what cannot be read is off. The engine is handed the result, signed (:mod:`.signing`).

Four permissions are the engine's own (``of_the_engine``): a signed set names exactly these. Two of them need the
customer's contract (``needs_contract``). There is no register of contracts yet, so :func:`contract` covers
them for nobody and they stay off, whatever the page or a scan says. Nobody at the customer is asked.

The two of the assistant are asked by the console that holds the assistant, before each question. No scan
asks them, so no scan has a setting of them (``of_a_scan``).

It refuses nothing and stores nothing. On always means that a scan may do more, so off is always the careful
side.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mythos_core.scan_permissions import Decision


def __getattr__(name: str):
    """``decide`` and ``Decision`` are the core's own, loaded when they are first asked for: nothing this
    service loads at its start brings the core's signed records with it."""
    if name in ("decide", "Decision"):
        from mythos_core import scan_permissions as core

        return core.decide if name == "decide" else core.Decision
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


#: The core's levels, by the names it gives them.
STOP, INSTALLATION, ORDER, LOCK = "stop", "installation", "order", "lock"
SCAN, SYSTEM, CUSTOMER, DEFAULT = "scan", "system", "customer", "default"
UNREADABLE = "unreadable"

ADMINS, STARTERS = "admins", "starters"
#: Who may turn a permission on for one scan where the default has it off.
WHO_MAY = {ADMINS: "Administrators only", STARTERS: "Also people who start scans"}

#: What each level says, where it is the one that decided: ``(on, off)``. A ceiling only says no.
SAYS: Mapping[str, tuple[str, str]] = {
    UNREADABLE: ("", "The permissions could not be read, so this is off"),
    STOP: ("", "A Stop was asked for this scan"),
    INSTALLATION: ("", "This installation cannot do it as it is set up"),
    ORDER: ("", "It needs the customer's contract, and Athena keeps no register of contracts yet"),
    LOCK: ("", "Locked off for every scan"),
    SCAN: ("On for this scan", "Off for this scan"),
    SYSTEM: ("On for this system", "Off for this system"),
    CUSTOMER: ("On for this customer", "Off for this customer"),
    DEFAULT: ("On by default", "Off by default"),
}
#: The ceiling this service does not ask of every permission, in words for the page.
NOT_ASKED: Mapping[str, str] = {
    ORDER: "Athena keeps no register of contracts yet. What needs the contract is off for everybody. For the rest nothing "
    "on this page says whether the contract covers it, and whoever turns something on has to know that it does. Nobody "
    "at the customer is asked. The engagement holds the scope, the window and the status, and it is not signed.",
}


@dataclass(frozen=True)
class Permission:
    """One yes or no about what a scan may do. ``asks`` is the one sentence put to whoever turns it
    on; ``not_done`` is what a report says where it was off. ``of_a_scan`` is false for what no scan asks;
    ``of_a_customer`` is true where one customer can have a setting of its own; ``of_the_engine`` where the
    engine keeps to it by the signed set; ``needs_contract`` where only the customer's contract can allow it."""

    id: str
    title: str
    what: str
    group: str
    ships_on: bool
    ships_who: str
    asks: str
    not_done: str
    at_start: bool = False
    of_a_scan: bool = True
    of_a_customer: bool = False
    of_the_engine: bool = False
    needs_contract: bool = False


REACHES, LEAVES = "Reaches the customer's system", "Goes outside"
PENETRATION, VULNERABILITY = "start_penetration_tests", "start_vulnerability_scans"
SIGN_IN, WRONG_PASSWORDS, NO_MARK, RETEST = "sign_in", "wrong_passwords", "no_mark", "retest"
EMAIL, TICKETS = "email_report", "open_tickets"
ALERTS, TOLD = "assistant_reads_alerts", "assistant_told_results"

PERMISSIONS: Mapping[str, Permission] = {
    one.id: one
    for one in (
        Permission(
            PENETRATION,
            "Start penetration tests",
            "Penetration tests may start. Off keeps a new one from starting and ends none that runs.",
            REACHES,
            True,
            ADMINS,
            "New penetration tests may then start against customers' systems.",
            "The test was not started.",
            at_start=True,
        ),
        Permission(
            VULNERABILITY,
            "Start vulnerability scans",
            "Vulnerability scans may start. Off keeps a new one from starting and ends none that runs.",
            REACHES,
            True,
            ADMINS,
            "New vulnerability scans may then start against customers' systems.",
            "The scan was not started.",
            at_start=True,
        ),
        Permission(
            SIGN_IN,
            "Sign in to the tested system",
            "A scan signs in with the test account typed at its start and tests what is behind the sign-in. The account "
            "goes to the engine alone and is never shown again.",
            REACHES,
            False,
            ADMINS,
            "The scan then acts on the tested system as the account typed at its start.",
            "Nothing behind the sign-in was tested.",
            of_the_engine=True,
        ),
        Permission(
            WRONG_PASSWORDS,
            "Try wrong passwords",
            "Sends 15 failed sign-ins to each sign-in form found. Accounts may lock.",
            REACHES,
            False,
            ADMINS,
            "Accounts on tested systems may lock.",
            "Wrong passwords were not tried at the sign-in forms.",
            of_the_engine=True,
            needs_contract=True,
        ),
        Permission(
            NO_MARK,
            "Send requests without our mark",
            "Each request carries a mark, so that the customer can pick our traffic out of the logs. On leaves it off.",
            REACHES,
            False,
            ADMINS,
            "The customer can then no longer pick our traffic out of the logs.",
            "Requests carried our mark.",
            of_the_engine=True,
            needs_contract=True,
        ),
        Permission(
            RETEST,
            "Go back for a retest",
            "A person may repeat the test of one finding on the customer's system. Turned off for a scan, nobody goes "
            "back for what it found.",
            REACHES,
            True,
            ADMINS,
            "Findings may then be tested again on customers' systems.",
            "The finding was not tested again.",
            of_the_engine=True,
        ),
        Permission(
            EMAIL,
            "Email the report",
            "The report goes to the address typed for the scan. With no address nothing is sent.",
            LEAVES,
            False,
            STARTERS,
            "Reports then go by email to the address typed for each scan.",
            "The report was not emailed.",
        ),
        Permission(
            TICKETS,
            "Open tickets by itself",
            "Findings go to the connected ticket system without a person sending them. The severity and the "
            "connection are set on each system.",
            LEAVES,
            False,
            ADMINS,
            "Findings then go to the connected ticket systems without a person sending them.",
            "Tickets were not opened by themselves.",
        ),
        Permission(
            ALERTS,
            "Let the assistant read alerts",
            "A question about a customer's alerts sends the text of up to 40 of them to the assistant. One customer can "
            "differ.",
            LEAVES,
            False,
            ADMINS,
            "The alerts of every customer may then go to the assistant with a question about them.",
            "The assistant was not given the alerts.",
            of_a_scan=False,
            of_a_customer=True,
        ),
        Permission(
            TOLD,
            "Tell the assistant site names and counts",
            "Every message to the assistant carries how many clients, sites and tests there are, the findings by "
            "severity, and the names of the sites tested last.",
            LEAVES,
            False,
            ADMINS,
            "Site names and counts of this installation then go to the assistant with every message.",
            "The assistant was told nothing of this installation.",
            of_a_scan=False,
        ),
    )
}
STARTS = tuple(one.id for one in PERMISSIONS.values() if one.at_start)
#: What a signed set names, and whether each ships on: the engine's own list, name for name.
SHIPS: Mapping[str, bool] = {one.id: one.ships_on for one in PERMISSIONS.values() if one.of_the_engine}
#: What a scan does only from its start on, so that no scan that has ended has a use for it.
IN_THE_RUN = frozenset(SHIPS) - {RETEST}


@dataclass(frozen=True)
class Default:
    """The default that holds: what is stored, or what this release ships. The core's rule reads the first two."""

    on: bool
    locked: bool = False
    who_may: str = ADMINS
    version: int = 0


def said(answer: Decision) -> str:
    """The words of the level that decided."""
    return SAYS[answer.level][0 if answer.on else 1]


def readable(answer: Decision) -> bool:
    return answer.level != UNREADABLE


def contract(permission: str) -> bool | None:
    """Whether the customer's contract covers it, and None where it needs none. With no register of
    contracts, what needs one is covered for nobody."""
    return False if PERMISSIONS[permission].needs_contract else None


def shipped(permission: str) -> Default:
    one = PERMISSIONS[permission]
    return Default(one.ships_on, who_may=one.ships_who)


def may_turn_on(default: Default, *, admin: bool, starter: bool) -> bool:
    """Whether a person may turn it on for one scan: never under a lock, always an administrator, and
    whoever may start scans where an administrator opened it."""
    return not default.locked and (admin or (starter and default.who_may == STARTERS))
