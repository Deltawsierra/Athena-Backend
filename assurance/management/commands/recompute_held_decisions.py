"""Recompute the stored decisions held ``unrecomputed:`` that nobody has read.

A take-down holds its deployment's decision and starts no recompute; the first publishing
read recomputes it. Where nobody reads it -- the process stopped before anyone did -- it
stays held: never READY, but held. Run this once a process has started (after
``migrate``), and whenever an operator asks: it recomputes at most ``--rows`` held rows,
beginning none after ``--seconds``, each reading its inputs with no write transaction
open and writing in one short transaction only if the row is unchanged since
(``assurance.decision.sweep_held_decisions``). No stop waits on it. A row it cannot
recompute stays held, and is said.

Exits non-zero while a decision is still held once it has done all it can: one it could
not recompute, one with a live watch (its first publishing read brings that current, not
another run), or one past the row or the time bound (run it again).
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from assurance.decision import SWEEP_ROWS, SWEEP_SECONDS, sweep_held_decisions


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise ValueError(text)
    return value


def _positive_seconds(text: str) -> float:
    value = float(text)
    if not 0 < value < float("inf"):
        raise ValueError(text)
    return value


class Command(BaseCommand):
    help = "Recompute the stored decisions held unrecomputed that nobody has read (bounded)."

    def add_arguments(self, parser):
        parser.add_argument("--rows", type=_positive_int, default=SWEEP_ROWS, help="the most held rows to recompute")
        parser.add_argument(
            "--seconds", type=_positive_seconds, default=SWEEP_SECONDS, help="begin no row after this many seconds"
        )

    def handle(self, *args, **options):
        try:
            swept = sweep_held_decisions(rows=options["rows"], seconds=options["seconds"])
        except RuntimeError as exc:
            raise CommandError(str(exc)) from exc
        for pk, why in swept.left_held:
            self.stdout.write(f"deployment {pk}: left held ({why})")
        self.stdout.write(
            f"recomputed {len(swept.recomputed)} held decision(s); {len(swept.left_held)} left held"
            + ("; more are held: run it again" if swept.more else "")
        )
        owed = [f"deployment {pk} ({why})" for pk, why in swept.left_held]
        if swept.more:
            owed.append("more past this run's bound: run it again")
        if owed:
            raise CommandError("decisions still held: " + "; ".join(owed))
