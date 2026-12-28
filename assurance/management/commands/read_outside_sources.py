"""Go through the reading desk's list once, from the operator's shell:

    manage.py read_outside_sources

One round (:func:`assurance.economics.reading.rounds.run`): each source of the fixed list by
itself, read only where a person reviewed its licence and allowed it, an admin switched it on
and live reading is on for the installation. It prints one line for each source: what was
read, what was unchanged, and what was refused or failed, with the code. It never prints a
word of an answer. A source that fails ends nothing, and is no failure of the command. A
second round while one is running is refused, and nothing is sent or written.

Nothing schedules this command: no timer and no other module runs it. It is on no stop path,
and reads nothing a stop reads.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Read each allowed source of the reading desk's fixed list once, and record what was read, refused or unchanged."

    def handle(self, *args, **options):
        # The desk loads when it is used, and not when a command is looked up.
        from assurance.economics.reading import desk, rounds
        from assurance.economics.reading.models import OutsideRoundEnd, OutsideRoundLine

        try:
            row = rounds.run()
        except rounds.RoundRunning as refused:
            raise CommandError(f"nothing was read: {refused}") from None
        counts: dict[str, int] = {}
        for line in OutsideRoundLine.objects.filter(round=row).order_by("id"):
            counts[line.outcome] = counts.get(line.outcome, 0) + 1
            if line.code:
                said = f"{line.code}: {desk.meaning(line.code)}"
            else:
                said = f"{line.new} new, {line.changed} changed, {line.seen_again} seen again, {line.left_out} not kept"
            self.stdout.write(f"{line.source_key} ({line.lane}): {line.outcome}, {said}")
        total = ", ".join(f"{count} {outcome}" for outcome, count in sorted(counts.items())) or "no source in the list"
        self.stdout.write(f"round {row.number}: {total}")
        without = OutsideRoundEnd.objects.get(round=row).without_line
        if without:
            raise CommandError(f"the database took no line for {without} source(s); the program's log names them")
