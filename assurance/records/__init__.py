"""Records an assessment is read from beside its findings: lists fixed before they are
answered, what a run measured, and what a tool of the customer's own said.

- :mod:`~assurance.records.models`: the tables, and the guard that keeps them append-only.
  :mod:`assurance.models` imports it, so they are this app's.
- :mod:`~assurance.records.fixed_lists`: what a list and its answers read as. Pure.
- :mod:`~assurance.records.evidence`: which records of a deployment an answer may name,
  and which of them still stand.
- :mod:`~assurance.records.lists`: a list fixed, an answer recorded, and both read.
- :mod:`~assurance.records.run_inputs`: a run's counts, and the metric-set document they
  make. Pure.
- :mod:`~assurance.records.runs`: a measured run recorded, signed or reported, and read.
- :mod:`~assurance.records.acceptance`: acceptance criteria, and what the runs made under
  them say of each. Pure.
- :mod:`~assurance.records.gate`: criteria agreed to by another administrator, and read.
- :mod:`~assurance.records.outside_formats`: a report of a tool the customer already uses,
  read to plain lines. Pure.
- :mod:`~assurance.records.outside_traces`: a trace an agent's own tracing wrote, read to
  its steps. Pure.
- :mod:`~assurance.records.outside_reports`: such a report recorded, and what our own tests
  have to say of each line of it.
- :mod:`~assurance.records.refusals`: how a record is refused.
- :mod:`~assurance.records.api`: the routes, loaded behind a guard of their own
  (:mod:`assurance.urls`).

THE SAFETY RULE. No stop reads, writes or waits for any of this
(``tests/test_no_stop_waits_on_an_assurance_record.py``). A row holds no key to an
account, an engagement, a claim, a policy or a stop's command: people and records are
named as text. Its one key outside these tables, the deployment's, is kept without a
database constraint, so an insert takes no lock on the row a pause locks. Every write is
checked first, with no transaction open, and is then one insert. Nothing here runs by
itself, and nothing here moves a release decision, a finding or a claim.
"""
