import logging

from django.contrib.auth import get_user_model
from django.db import models

from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from accounts.models import announce_withdrawal
from accounts.serializers import UserSerializer
from accounts.permissions import IsAdmin

User = get_user_model()
logger = logging.getLogger(__name__)


def _deactivate_and_revoke(user):
    """Deactivate ``user`` and revoke its tokens: it can no longer sign a
    command, refresh, or be read as an operator.

    A deactivated account fails SimpleJWT's active-user check, so its access
    tokens stop working at once; blacklisting its outstanding refresh tokens
    stops new access being minted. This is the fallback when a protected
    reference keeps the row from being deleted."""
    User.objects.filter(pk=user.pk).update(is_active=False)
    try:
        from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

        for token in OutstandingToken.objects.filter(user_id=user.pk):
            BlacklistedToken.objects.get_or_create(token=token)
    except Exception:  # noqa: BLE001 - deactivation already revokes access; blacklisting is best effort
        logger.exception("could not blacklist outstanding tokens for deactivated user %s", user.pk)
    # Its role is withdrawn with it: announced, and revoked once this is answered.
    announce_withdrawal(user.pk)


#: What the answer to an account's removal says has happened, in its
#: :data:`REMOVAL_HEADER`: the account is deactivated at once, in every answer; its
#: records are removed once the answer is written (``pending``), or not at all, because
#: a record depends on it (``not_removed``).
REMOVAL_HEADER = "X-Account-Removal"
REMOVAL_SAID = {
    "pending": "deactivated; removal pending",
    "not_removed": "deactivated; not removed: other records depend on it",
}


def _depended_on(user) -> bool:
    """Whether a record that refuses to let go of ``user`` names it: one EXISTS for each
    relation to the account that PROTECTs or RESTRICTs it -- a count the schema fixes,
    never the account's history. A record that depends on it further down (through one
    the removal would delete) is met by the removal itself, after the answer."""
    for relation in User._meta.related_objects:
        if getattr(relation, "on_delete", None) not in (models.PROTECT, models.RESTRICT):
            continue
        if relation.related_model._base_manager.filter(**{relation.field.name: user.pk}).exists():
            return True
    return False


def _after_the_answer(response, job, *args) -> None:
    """Run ``job(*args)`` once ``response`` has been written: a server closes the response
    once it has sent it, and runs its closers then (Django's ``HttpResponseBase.close``,
    before ``request_finished``). Never before the answer; a job that raises is logged."""

    def run():
        try:
            job(*args)
        except Exception:  # noqa: BLE001 - the answer is given and the account deactivated; only the log says more
            logger.exception("work after an account's removal was answered did not complete")

    response._resource_closers.append(run)


def _blacklist_outstanding(pk) -> None:
    """Blacklist account ``pk``'s outstanding refresh tokens: none of them opens a new
    access token again. Raises what the database raises."""
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

    for token in OutstandingToken.objects.filter(user_id=pk):
        BlacklistedToken.objects.get_or_create(token=token)


def _revoke_deactivated(pk) -> None:
    """Blacklist a deactivated account's outstanding refresh tokens -- already refused,
    since the account is inactive -- and announce that its role is withdrawn."""
    try:
        from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

        for token in OutstandingToken.objects.filter(user_id=pk):
            BlacklistedToken.objects.get_or_create(token=token)
    except Exception:  # noqa: BLE001 - deactivation already refuses its tokens; blacklisting is best effort
        logger.exception("could not blacklist outstanding tokens for deactivated user %s", pk)
    announce_withdrawal(pk)


#: The rows a stop writes that name an account: a pause its deployment, a take-down its
#: claim, a signature its command, a scan's Stop its scan, a withdrawal its engagement.
_A_STOP_WRITES = frozenset({
    "assurance.Deployment", "assurance.AssuranceClaim", "failsafe.FailsafeCommand", "pentest.PentestScan",
    "pentest.Engagement",
})


def _let_go_of_what_a_stop_writes(user) -> None:
    """Take ``user`` off the rows a stop writes (:data:`_A_STOP_WRITES`), each table in one
    short statement of its own, before the removal.

    The removal takes it off every row that names it, in one transaction, and holds each
    until the last is written: a deployment it owned was held for 2.3 s with fifty thousand
    claim events, and a pause of it waited (``tests/postgres_lock_cases.py``). It finds none
    of these left. Where the removal then fails, the account stays, deactivated and off
    these rows, as asking again would leave it."""
    for relation in User._meta.related_objects:
        if relation.on_delete is models.SET_NULL and relation.related_model._meta.label in _A_STOP_WRITES:
            rows = relation.related_model._base_manager.filter(**{relation.field.name: user.pk})
            rows.update(**{relation.field.name: None})  # not-a-decision-writer: the column that names an account


def _remove_after_the_answer(pk, destroy=None) -> None:
    """Remove deactivated account ``pk`` and let go of every record that names it, once
    the removal has been answered.

    Django's delete collector reads every related row with NO transaction open, then
    deletes and lets go in one transaction (``Collector.delete``). An account already
    gone -- a second removal of it answered while the first was pending -- is nothing to
    do. One that cannot be removed -- a record further down depends on it, the database
    refused -- stays deactivated, its outstanding tokens blacklisted, and that is said at
    ERROR; asking to remove it again tries again. ``destroy``: the view's own
    ``perform_destroy`` (the account's ``delete()`` where none is given)."""
    user = User.objects.filter(pk=pk).first()
    if user is None:
        logger.info("account %s was already removed", pk)
        return
    try:
        _let_go_of_what_a_stop_writes(user)
        if destroy is None:
            user.delete()
        else:
            destroy(user)
    except Exception as exc:  # noqa: BLE001 - the account stays deactivated, its tokens refused; said below
        _revoke_deactivated(pk)
        logger.error(
            "account %s is deactivated and its tokens refused, but it was not removed (%s: %s); "
            "ask to remove it again to retry",
            pk,
            type(exc).__name__,
            exc,
        )


class UserViewSet(viewsets.ModelViewSet):
    """
    Admin-only user management API.
    """

    queryset = User.objects.all().order_by("username")
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated, IsAdmin]

    def destroy(self, request, *args, **kwargs):
        """Remove an operator. Removing one is a stop (the complete revoke), so it
        must never be refused, and it never waits on the account's history.

        ONE bounded write comes first: the account is deactivated (one UPDATE), after
        which it cannot sign in, act, or refresh a session -- every token of its is
        refused with it. Then one EXISTS per relation that PROTECTs or RESTRICTs the
        account (:func:`_depended_on`), a count the schema fixes. The removal itself
        -- Django's delete collector, whose reads grow with the account's history and
        ran inside this request's transaction -- runs once the answer is written
        (:func:`_remove_after_the_answer`), never before it (owner, 1 Dec).

        The answer says which has happened (:data:`REMOVAL_HEADER`): deactivated, and
        its removal pending (204, as before); or, where a record depends on it --
        a MaterialityDecision they decided (decided_by is PROTECT) -- deactivated and
        not removed, its tokens revoked once this is answered, and the body says so
        (200, as before; lead decision, round 5). A second removal of the same account
        is answered the same way; one made after it is gone is the 404 of any account
        that does not exist."""
        user = self.get_object()
        User.objects.filter(pk=user.pk).update(is_active=False)
        if _depended_on(user):
            response = Response(
                {
                    "detail": (
                        f"{user.username} could not be deleted because other records depend on it; "
                        "the account has been deactivated and its tokens revoked instead."
                    ),
                    "deactivated": True,
                    "removed": False,
                },
                status=status.HTTP_200_OK,
            )
            response[REMOVAL_HEADER] = REMOVAL_SAID["not_removed"]
            _after_the_answer(response, lambda pk: _revoke_deactivated(pk), user.pk)
            return response
        response = Response(status=status.HTTP_204_NO_CONTENT)
        response[REMOVAL_HEADER] = REMOVAL_SAID["pending"]
        _after_the_answer(response, lambda pk: _remove_after_the_answer(pk, self.perform_destroy), user.pk)
        return response

    @action(detail=False, methods=["get"], permission_classes=[IsAuthenticated])
    def me(self, request):
      """Return the currently authenticated user's profile."""
      serializer = self.get_serializer(request.user)
      return Response(serializer.data)

    @action(detail=True, methods=["patch"])
    def set_role(self, request, pk=None):
        """
        Update a user's role.
        """
        user = self.get_object()
        new_role = request.data.get("role")

        valid_roles = [choice[0] for choice in User.Roles.choices]
        if new_role not in valid_roles:
            return Response(
                {"error": f"Invalid role. Must be one of {valid_roles}"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # The one UPDATE it always was; a promotion then records who granted it and
        # when (spec-v1, section 35.6, T9b), which a later approval reads. A demotion
        # records nothing, reads nothing more and is never refused: it is a revoke.
        user.change_role(new_role, by=request.user)

        return Response(
            {"status": f"Role updated to '{new_role}' for user {user.username}."}
        )

