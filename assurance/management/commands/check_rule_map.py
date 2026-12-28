"""``manage.py check_rule_map <file>``: what a rule map would show, before it is switched on.

Reads the file as the running service would (:mod:`assurance.rule_map`), says each rule's
state today, and prints the digest to switch it on with. It writes nothing and switches
nothing on. A file the service would refuse is refused here, with the field at fault."""

from __future__ import annotations

import hashlib

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from assurance import rule_map


class Command(BaseCommand):
    help = "Read a rule map file, say what it would show today, and print the digest that switches it on."

    def add_arguments(self, parser):
        parser.add_argument("file")

    def handle(self, *args, **options):
        try:
            raw = rule_map.read_file(options["file"])
            document = rule_map.parse(raw)
        except rule_map.RuleMapUnreadable as exc:
            raise CommandError(f"This file would not be shown. {exc}") from None
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        served = rule_map.served(document, digest, timezone.now().date())
        self.stdout.write(served["notice"])
        for rule in served["rules"]:
            self.stdout.write(
                f"{rule['name']}: {rule['why']} {rule['rows']} parts, {rule['rows_with_nothing_of_ours']} with nothing of ours."
            )
        self.stdout.write(f"What counsel would read has the digest {rule_map.content_digest(document)}")
        self.stdout.write(f"{rule_map.DIGEST_ENV}={digest}")
