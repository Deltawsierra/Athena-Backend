from django.db import models


class SignInCount(models.Model):
    """The sign-in attempts counted under one key in one window
    (safety.sign_in). One row per key and window, incremented in the database
    by one atomic ``UPDATE ... SET count = count + 1`` before any password is
    hashed, so every worker process -- and every thread -- counts against the
    same number."""

    #: SHA-256 of the scope and what it counts: an address, or an address and
    #: a username. Neither is stored.
    key = models.CharField(max_length=64)
    #: The window's number: seconds since the epoch, divided by its length.
    window = models.BigIntegerField()
    count = models.PositiveIntegerField(default=0)
    #: When the row stops mattering (the end of the window after this one), in
    #: seconds since the epoch: rows past it are removed.
    until = models.BigIntegerField(db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["key", "window"], name="safety_signin_key_window")]

    def __str__(self):
        return f"{self.key[:12]} window {self.window}: {self.count}"


class WorkTaken(models.Model):
    """What was taken from one of the operator's limits in one window
    (safety.work_limits). One row per limit, who it is counted for, and window, added
    to in the database before the work starts, so every process counts against the
    same number. Nothing is given back."""

    #: SHA-256 of the limit's name, unit and window and of whom it is counted for: a
    #: limit whose unit or window the operator changes starts a count of its own.
    key = models.CharField(max_length=64)
    limit = models.CharField(max_length=200)
    #: ``everybody``, or ``account`` and its number.
    who = models.CharField(max_length=64)
    #: The window's number: seconds since the epoch, divided by its length.
    window = models.BigIntegerField()
    taken = models.BigIntegerField(default=0)
    #: How often work was served although it went over, while the limits only watch.
    over = models.PositiveIntegerField(default=0)
    #: When the row stops mattering (the end of the window after this one), in
    #: seconds since the epoch.
    until = models.BigIntegerField(db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["key", "window"], name="safety_work_key_window")]

    def __str__(self):
        return f"{self.limit} for {self.who}, window {self.window}: {self.taken}"
