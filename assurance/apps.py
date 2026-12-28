from django.apps import AppConfig


class AssuranceConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "assurance"
    verbose_name = "Assurance (system of record)"

    def ready(self):
        # Connect the post_save receiver that ingests a scan into the assurance
        # data model when it completes. This is the Phase 0.1b wiring, and it is
        # complete: the Phase 0.1 data model (assurance.models), the ingest
        # pipeline (assurance.ingest), and this on-commit signal (assurance.signals)
        # are all in place and covered by tests.test_assurance_ingest_signal — no
        # data-model work remains outstanding under this phase.
        from . import signals  # noqa: F401

        # A reverse that would drop a recorded component list, advisory copy or reading is
        # refused before anything is unapplied. It listens to the migrate command alone.
        from .advisories import signals as advisory_signals  # noqa: F401

        # Wire the tracing exporter. This was defined and never called, which
        # is worse than not having it: with a collector configured in the
        # environment, `status()` reported `exporting: False` and the detail
        # "spans are created and dropped: no collector is configured" -- so the
        # one operator who had done the work was told to go and do it. It also
        # dropped the SPINE half of every cross-engine trace, which is the half
        # this service contributes.
        from . import observability

        observability.configure()

        # The background dispatch's settings (#303), read once here: one that is
        # not a number is an ERROR now, once, and `manage.py check` names it; the
        # default is used in its place, and no request logs it again.
        from django.core import checks

        from . import closure_forward, dispatch
        from .checks import closure_forward_credentials, dispatch_settings

        checks.register(dispatch_settings)
        dispatch.read_settings()

        # The closure forward's Minotaur credential: Blue's outcome-recorder key, or
        # the legacy shared runner key -- said loudly once here, and by `manage.py
        # check`, when role separation is not in force. Never refuses a start.
        checks.register(closure_forward_credentials)
        closure_forward.say_credential()

        # The identity emitter (authority chain short 2): a role grant recorded is
        # signed once it commits; a role withdrawn -- a demotion, a deactivation, a
        # removal -- has the grant it ends revoked once the change is answered, never
        # before (assurance.identity_emitter.after_the_answer). The accounts app sends
        # the signals and imports none of this.
        from . import identity_emitter

        identity_emitter.connect()
