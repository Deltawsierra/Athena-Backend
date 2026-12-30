"""What a scan may do, and what the chat assistant may be told: the permissions there are, and the rule
that decides one.

The rule is one ladder of two kinds of level. The upper ones are ceilings: a Stop, what the
installation can do, what the customer signed, a default locked off. Each has to let it through and
none turns anything on. The lower ones choose: the scan's own setting, then the system's (tickets are
switched per system) or the customer's (the alerts the assistant may read), then the default::

    may = not stopped and installation can and order covers and not locked off
          and (the scan's setting, else the system's or the customer's, else the default)

A ceiling nobody asked is named in ``not_asked`` and never read as a yes: this service asks neither the
engine's own answer nor the customer's contract yet, for there is no register of contracts. What cannot be
read is off.

The two of the assistant are asked by the console that holds the assistant, before each question. No scan
asks them, so no scan has a setting of them (``of_a_scan``).

It refuses nothing and stores nothing: it is given what was read and answers with what follows.
On always means that a scan may do more, so off is always the careful side.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

ADMINS, STARTERS = "admins", "starters"
#: Who may turn a permission on for one scan where the default has it off.
WHO_MAY = {ADMINS: "Administrators only", STARTERS: "Also people who start scans"}

STOP, INSTALLATION, ORDER = "stop", "installation", "order"
LOCK, SCAN, SYSTEM, CUSTOMER = "lock", "scan", "system", "customer"
DEFAULT, UNREADABLE = "default", "unreadable"
#: What each level says, where it is the one that decided: ``(on, off)``. A ceiling only says no.
SAYS: Mapping[str, tuple[str, str]] = {
    UNREADABLE: ("", "The permissions could not be read, so this is off"),
    STOP: ("", "A Stop was asked for this scan"),
    INSTALLATION: ("", "This installation cannot do it as it is set up"),
    ORDER: ("", "What the customer signed does not cover it"),
    LOCK: ("", "Locked off for every scan"),
    SCAN: ("On for this scan", "Off for this scan"),
    SYSTEM: ("On for this system", "Off for this system"),
    CUSTOMER: ("On for this customer", "Off for this customer"),
    DEFAULT: ("On by default", "Off by default"),
}
#: The ceilings this service does not ask, in words for the page.
NOT_ASKED: Mapping[str, str] = {
    INSTALLATION: "The engine's own answer is not asked here.",
    ORDER: "The customer's contract is not asked here: Athena keeps no register of contracts yet. So nothing on this "
    "page says whether the contract covers it, and whoever turns something on has to know that it does. Nobody at the "
    "customer is asked. The engagement holds the scope, the window and the status, and it is not signed.",
}


@dataclass(frozen=True)
class Permission:
    """One yes or no about what a scan may do. ``asks`` is the one sentence put to whoever turns it
    on; ``not_done`` is what a report says where it was off. ``of_a_scan`` is false for what no scan asks;
    ``of_a_customer`` is true where one customer can have a setting of its own."""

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


REACHES, LEAVES = "Reaches the customer's system", "Goes outside"
PENETRATION, VULNERABILITY = "start_penetration_tests", "start_vulnerability_scans"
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


@dataclass(frozen=True)
class Default:
    """The default that holds: what is stored, or what this release ships."""

    on: bool
    locked: bool = False
    who_may: str = ADMINS
    version: int = 0


@dataclass(frozen=True)
class Decision:
    """Whether it is ``on``, the level that decided, and that level's words."""

    on: bool
    level: str
    not_asked: tuple[str, ...] = ()

    @property
    def said(self) -> str:
        return SAYS[self.level][0 if self.on else 1]

    @property
    def readable(self) -> bool:
        return self.level != UNREADABLE


def shipped(permission: str) -> Default:
    one = PERMISSIONS[permission]
    return Default(one.ships_on, who_may=one.ships_who)


def decide(
    default: Default | None,
    *,
    stopped: bool = False,
    installation: bool | None = None,
    order: bool | None = None,
    scan: bool | None = None,
    system: bool | None = None,
    customer: bool | None = None,
) -> Decision:
    """What follows. ``default`` is None where the permissions could not be read. ``installation`` and
    ``order`` are None where nobody asked them; ``scan``, ``system`` and ``customer`` where none has a
    setting of its own."""
    not_asked = tuple(level for level, answer in ((INSTALLATION, installation), (ORDER, order)) if answer is None)
    if stopped:
        return Decision(False, STOP, not_asked)
    if default is None:
        return Decision(False, UNREADABLE, not_asked)
    ceilings = ((INSTALLATION, installation is False), (ORDER, order is False), (LOCK, default.locked))
    for level, closed in ceilings:
        if closed:
            return Decision(False, level, not_asked)
    for level, own in ((SCAN, scan), (SYSTEM, system), (CUSTOMER, customer)):
        if own is not None:
            return Decision(own, level, not_asked)
    return Decision(default.on, DEFAULT, not_asked)


def may_turn_on(default: Default, *, admin: bool, starter: bool) -> bool:
    """Whether a person may turn it on for one scan: never under a lock, always an administrator, and
    whoever may start scans where an administrator opened it."""
    return not default.locked and (admin or (starter and default.who_may == STARTERS))
