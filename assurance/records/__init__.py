"""Records an assessment is read from beside its findings: lists fixed before they are
answered, what a run measured, what a supplier holds, what each copy of a planted value
holds, who looks after a failure, what a device is set to, and what a tool of the
customer's own said, how a repair was planned and tried, what was looked at, how an incident
is brought back to service, what a result rests on, an incident in our own products, who was behind
one, which connections lead in, an incident in three judgments, what still uses a key, which
objects a repair is of, by which ways software can send money, what got done by hand in an outage, who can read what an AI was asked, under
which agreement a test runs, and one package of all of it on one workflow, for somebody outside.

- :mod:`~assurance.records.models`: the tables, and the guard that keeps them append-only.
  :mod:`assurance.models` imports it, so they are this app's.
- :mod:`~assurance.records.fixed_lists`: what a list and its answers read as. Pure.
- :mod:`~assurance.records.evidence`: which records of a deployment an answer may name,
  and which of them still stand.
- :mod:`~assurance.records.lists`: a list fixed, an answer recorded, and both read.
- :mod:`~assurance.records.run_inputs`: a run's counts, and the metric-set document they
  make. Pure.
- :mod:`~assurance.records.runs`: a measured run recorded, signed or reported, and read.
- :mod:`~assurance.records.outcome_measures`: what time to find, time to answer and wrong
  alarms read as, and what a list of cases run on two versions shows. Pure.
- :mod:`~assurance.records.paired_inputs`: such a list as it is posted. Pure.
- :mod:`~assurance.records.outcomes`: the three read from a deployment's records, and a
  finding's stated beginning and a list run on two versions recorded.
- :mod:`~assurance.records.acceptance`: acceptance criteria, and what the runs made under
  them say of each. Pure.
- :mod:`~assurance.records.gate`: criteria agreed to by another administrator, and read.
- :mod:`~assurance.records.copies`: which running copies of some software an update reached.
  Pure.
- :mod:`~assurance.records.collected`: what a collector saw, taken in as it was signed.
- :mod:`~assurance.records.receipts`: the receipt of an emergency update, read from both.
- :mod:`~assurance.records.suppliers`: what a supplier's sheet says and reads as. Pure.
- :mod:`~assurance.records.sheets`: a supplier's sheet recorded, and read.
- :mod:`~assurance.records.copy_cells`: a table of copies, field by copy, read. Pure.
- :mod:`~assurance.records.copy_tables`: such a table recorded, and coverage by copy.
- :mod:`~assurance.records.failure_cards`: a card for one failure, recorded and read, and
  the open failures that have none.
- :mod:`~assurance.records.devices`: what a device should be set to, what it was read as,
  by whom, and whether an alarm of its own would sound. Pure.
- :mod:`~assurance.records.equipment`: a device's sheet and its reports recorded, and read.
- :mod:`~assurance.records.outside_formats`: a report of a tool the customer already uses,
  read to plain lines. Pure.
- :mod:`~assurance.records.outside_traces`: a trace an agent's own tracing wrote, read to
  its steps. Pure.
- :mod:`~assurance.records.outside_reports`: such a report recorded, and what our own tests
  have to say of each line of it.
- :mod:`~assurance.records.repair_plans`: the plan of a repair, a named person's yes to it,
  and whether the repair may be called done.
- :mod:`~assurance.records.repair_tries`: what a runner sent after a repair, item by item.
- :mod:`~assurance.records.stages`: which stages of each running copy were looked at.
- :mod:`~assurance.records.recoveries`: a person's word on each part of an incident's way back
  to service, a gate accepted that is not open, and a step of the runbook done.
- :mod:`~assurance.records.recovery_reads`: what all of that reads as now.
- :mod:`~assurance.records.result_parts`: which parts a test's result rests on, which of them
  moved, and who does the retest that is owed.
- :mod:`~assurance.records.own_incidents`: an incident in our own products: its eight stages, what
  was expected to report and what did, and which jobs were waiting. No finding is one.
- :mod:`~assurance.records.attribution`: who was behind an incident, in five steps that each rest
  on evidence of their own, and a named person's yes.
- :mod:`~assurance.records.handoffs`: what is handed to police or an insurer under such a yes.
- :mod:`~assurance.records.connections`: the routes into a deployment and its suppliers' ways in.
- :mod:`~assurance.records.incident_records`: an incident as the shared core reads it: three
  judgments, four verdicts on each action, and how long each step of the response took.
- :mod:`~assurance.records.dependents`: what still uses a key or a name in the DNS, and how far
  its change has come.
- :mod:`~assurance.records.issuer_answers`: what was done with a key after an incident and what its issuer
  answered each time it was tried, which alone says that it is ended (pure); :mod:`~assurance.records.incident_keys` lists the
  keys of an incident by it, and :mod:`~assurance.records.no_key_kept` refuses a text that holds a key.
- :mod:`~assurance.records.money_ways`: the ways software can send money, and where nobody outside that
  software approves, by the rules of :mod:`~assurance.records.money_way_words` (pure).
- :mod:`~assurance.records.repair_objects`: the exact objects a repair is of, joined with its
  decision, its yes, its states before and after, and its retest.
- :mod:`~assurance.records.destinations`: which outside systems a system's records may be sent
  to, and what each may take (asked at the sending by :mod:`assurance.where_data_goes`).
- :mod:`~assurance.records.outages`: the work done while a customer's own system was out, and
  :mod:`~assurance.records.outage_orders`: what was usual, done and missing, from counted orders.
- :mod:`~assurance.records.defense_numbers`: how well the defenses worked, figure by figure.
- :mod:`~assurance.records.trace_stores`: who can read what an AI was asked and answered, store by
  store, and :mod:`~assurance.records.trace_access`: what is taken of such a list and what it
  answers, with :mod:`~assurance.records.trace_words`: what each maker calls it. The last two are pure.
- :mod:`~assurance.records.agreements`: under which agreement a system is tested, version by version, and
  whether a run counts under it, by the rules of :mod:`~assurance.records.agreement_words` (pure);
  :mod:`~assurance.records.agreement_page` reads it, and lists the systems without one.
- :mod:`~assurance.records.crossovers`: the same cases while a gate watched and while it held back, as pairs
  (:mod:`~assurance.records.crossover_pairs`, pure).
- :mod:`~assurance.records.admission`: whether evidence is fresh and about this very act.
- :mod:`~assurance.records.versions`: how the next version of a word is written.
- :mod:`~assurance.records.refusals`: how a record is refused.
- :mod:`~assurance.records.workflow_packages`: what is on record of one workflow, kept as it was
  made, and what the customer decided on it. It says whether it was read from one snapshot.
- :mod:`~assurance.records.package_rules`: the written rules its recommendation follows. Pure.
- :mod:`~assurance.records.package_page`: such a package as a page to read and print. Pure.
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
