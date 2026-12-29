"""Write down who was heard, once, and end (:func:`assurance.watching.heard.note`). For a timer of the
operator, every minute.

``--ask`` is the address of this service's own health page, such as ``http://127.0.0.1:8000/api/health/``. With it each
run also writes whether the service answered, which is the only way a later reading can tell that nobody was
heard because this service itself was not running. Run it from a process that is not the service's.

Exit 0 when it was written, also where the service did not answer. No stop waits for it, and where it does
not run every silence of a kind of record and of an engine reads "not known"."""

from django.core.management.base import BaseCommand

from assurance.watching.heard import note


class Command(BaseCommand):
    help = "Write down which watchers were heard since the last run, and whether this service answers."

    def add_arguments(self, parser):
        parser.add_argument("--ask", default="", metavar="ADDRESS", help="this service's own health page")

    def handle(self, *args, **options):
        done = note(options["ask"])
        answered = {None: "was not asked", True: "answered", False: "did not answer"}[done["answered"]]
        self.stdout.write(
            f"wrote {done['spans']} spans of records and {done['engines']} polls of engines, deleted {done['deleted']} old "
            f"rows; this service {answered}")
