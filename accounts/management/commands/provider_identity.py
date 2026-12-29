"""
Link a person of the identity provider to an account here, or end that.

    python manage.py provider_identity list
    python manage.py provider_identity link --username ann --issuer https://idp.example/realms/one --subject 24400320 --by "J. Doe"
    python manage.py provider_identity link --username ann --saml --issuer https://sts.example/one/ --subject Uz2Pqz1X7pxe --by "J. Doe"
    python manage.py provider_identity unlink --username ann

The issuer and the subject are the provider's own names for itself and for the person;
the console's Teams page shows both of somebody who has signed in there. An email
address or a username is neither. The account keeps the role it has.

`--saml` says that they sign in by SAML: the issuer is the provider's entity id, the
subject the persistent name id it gives the person (safety.saml_sign_in). An account has
one person, so somebody who changes from one kind of provider to the other is unlinked first.

`--remove-password` takes the account's password away as well, so that the provider is
the one way in to it. `unlink` also ends the sessions the account has open.
"""

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from accounts.models import ProviderIdentity
from safety.provider_sign_in import Person


class Command(BaseCommand):
    help = "Link a person of the identity provider to an account here, end that, or list the links."

    def add_arguments(self, parser):
        parser.add_argument("what", choices=["list", "link", "unlink"])
        parser.add_argument("--username")
        parser.add_argument("--issuer")
        parser.add_argument("--subject")
        parser.add_argument("--saml", action="store_true", help="the provider is a SAML one, and the subject its persistent name id")
        parser.add_argument("--by", default="", help="who is linking them, for the record")
        parser.add_argument("--remove-password", action="store_true", help="the provider becomes the one way in to the account")

    def handle(self, *args, **options):
        {"list": self._list, "link": self._link, "unlink": self._unlink}[options["what"]](options)

    def _list(self, options):
        active = dict(get_user_model()._default_manager.values_list("pk", "is_active"))
        links = list(ProviderIdentity.objects.all())
        for one in links:
            standing = {True: "", False: " (the account is not active)"}.get(active.get(one.account_pk), " (the account is gone)")
            self.stdout.write(f"{one.account_username}: {one.subject} at {one.issuer}, linked {one.linked_at:%Y-%m-%d} by {one.linked_by or 'nobody named'}{standing}")
        if not links:
            self.stdout.write("nobody is linked")

    def _account(self, options):
        if not options["username"]:
            raise CommandError("--username names the account")
        account = get_user_model()._default_manager.filter(username=options["username"]).first()
        if account is None:
            raise CommandError(f"there is no account {options['username']!r}")
        return account

    def _link(self, options):
        from django.conf import settings

        account = self._account(options)
        issuer, subject = (options["issuer"] or "").strip(), (options["subject"] or "").strip()
        if not issuer or not subject:
            raise CommandError("--issuer and --subject name the person, as the provider does")
        if options["saml"]:
            issuer = Person(issuer, subject, "saml").linked_issuer
        if account.get_username() == getattr(settings, "FAILSAFE_SERVICE_USER", None):
            raise CommandError("the failsafe service account is nobody's to sign in to")
        try:
            with transaction.atomic():
                ProviderIdentity.objects.create(
                    issuer=issuer, subject=subject, account_pk=account.pk, account_username=account.get_username(), linked_by=options["by"][:150]
                )
                if options["remove_password"]:
                    account.set_unusable_password()
                    account.save(update_fields=["password"])
        except IntegrityError:
            raise CommandError("nothing was linked: that person, or that account, is linked already") from None
        self.stdout.write(f"{account.get_username()} is {subject} at {issuer}" + ("; its password is removed" if options["remove_password"] else ""))

    def _unlink(self, options):
        from accounts.views import _blacklist_outstanding

        gone, _ = ProviderIdentity.objects.filter(account_username=options["username"] or "").delete()
        if not gone:
            raise CommandError(f"no person is linked to {options['username']!r}")
        account = get_user_model()._default_manager.filter(username=options["username"]).first()
        if account is not None:
            _blacklist_outstanding(account.pk)
        self.stdout.write(f"{options['username']} is linked to nobody, and the sessions it had open can not be renewed")
