# SPINE Economic Exposure, specification v1 (phases E0 and E1)

Economic Exposure estimates what a technical finding could cost a customer, as a
range with its confidence, sources and assumptions. It is a SPINE capability, not
a new product: a consequence layer on the same graph of evidence, claims, effects
and authority. The owner granted it a freeze exception on 7 Oct 2026 (FREEZE.md in
Mythos-Core, owner exception 9) and adopted the plan's decisions on 8 Oct 2026.

This file is the specification for phase E0, the foundations, and phase E1,
money, currency, FX and cost-index normalization, with the deterministic scenario
engine (MVP step 4): parameters and their units, the formula catalogue, loss
events and their components, insurance, and the customer parameter set with its
API; and the scenario builder (MVP step 5, section 24), which builds a scenario's
loss events from SPINE effects and findings through six banking templates. It states the calculation policy every later step follows, the vocabularies
and the currency table, the records and who may write them, the governance rules,
how an amount is held, converted and normalized and with what provenance, the
observation data, how a loss component is computed and with what invariants, and
what this version does not do. The scenario engine computes deterministic low, base
and high ranges, and the routes it serves are the customer parameter set's (section
19), the scenario builder's (section 24), and raising a source's trust tier (section
6.1). The distribution catalogue and the seeded
sampler (phase E2, section 23) are pure; MVP step 7b (section 25) wires them to the
formulas and the loss model through a service that simulates a stored scenario version
and records the result, and serves no route; and MVP step 8 (section 26) analyses a
stored result's sensitivity on its own draws, grades it, writes its Financial
Exposure Validity Card and signs its Financial Exposure Receipt, and serves no route
either. MVP step 6 gives a stated distribution and the scenario's frequency their
writers, the parameter set and the builder, and holds every stated distribution to
its row's figures from both sides, and the frequency by the rate its count implies
(sections 19.4 and 25.1); and it serves steps 5, 7b and 8 (section 27): a scenario
version with its parameters' provenance, a simulation of it under a named policy,
and the deterministic report JSON of a stored result, with the banner a result graded
Unknown carries; the step-5 events route carries the same banner (sections 24.8 and
27.6). E5 (section 33) totals a deployment's scenarios into a portfolio from their
draws, with correlation groups, a shared loss event counted once a year, every draw
normalised before it is summed, and each scenario's contribution to the mean and to
the tail. Section 36 normalizes the figures a run reads when its scenario version is
built: a parameter-set figure in another currency, or at another date, is normalized
into the build's currency at its as-of date, and its record is carried into the run's
inputs, report, card and receipt.
E7 (section 37) makes the banking pack one pack of a registry of industry
packs, each with its scenario library and its customer-input schema: a scenario builds
under exactly one pack, recorded with the version and in its report and card, and a
banking build is byte for byte what it was.

## Contents

1. [Status and scope](#1-status-and-scope)
2. [Safety](#2-safety)
3. [Calculation policy](#3-calculation-policy)
4. [Vocabularies](#4-vocabularies)
5. [The currency table](#5-the-currency-table)
6. [Records and their permitted writers](#6-records-and-their-permitted-writers)
7. [Governance rules and refusal codes](#7-governance-rules-and-refusal-codes)
8. [References into SPINE](#8-references-into-spine)
9. [Open FAIR](#9-open-fair)
10. [Limitations](#10-limitations)
11. [Money](#11-money)
12. [FX, cost indices and normalization](#12-fx-cost-indices-and-normalization)
    (12.8, MVP step 12: [the primary source, and sources that disagree](#128-the-primary-source-and-sources-that-disagree-mvp-step-12))
13. [Observation data and the synthetic snapshot](#13-observation-data-and-the-synthetic-snapshot)
14. [Parameters and units](#14-parameters-and-units)
15. [The formula catalogue](#15-the-formula-catalogue)
16. [Loss events, components and totals](#16-loss-events-components-and-totals)
17. [Insurance](#17-insurance)
18. [The invariants](#18-the-invariants)
19. [The customer parameter set and its API](#19-the-customer-parameter-set-and-its-api)
    (19.4, MVP step 6: [the writer of stated distributions and the frequency](#194-the-writer-of-stated-distributions-and-the-frequency-mvp-step-6))
20. [The scenario records](#20-the-scenario-records)
21. [Known-answer fixtures](#21-known-answer-fixtures)
22. [Limitations of the scenario engine, and decisions for the owner](#22-limitations-of-the-scenario-engine-and-decisions-for-the-owner)

Phase E2, MVP step 7a, after the scenario engine's sections 14 to 22 (MVP step 4):

23. [Distributions and simulation](#23-distributions-and-simulation)

The scenario builder, MVP step 5 (merged after step 7a):

24. [The scenario builder (MVP step 5)](#24-the-scenario-builder-mvp-step-5)

Phase E2, MVP step 7b, wiring step 7a to steps 4 and 5:

25. [Wiring the simulation (MVP step 7b)](#25-wiring-the-simulation-mvp-step-7b)

MVP step 8, on step 7b's stored result:

26. [Sensitivity, grade, Validity Card and receipt (MVP step 8)](#26-sensitivity-grade-validity-card-and-receipt-mvp-step-8)

MVP step 6, serving steps 5, 7b and 8:

27. [The scenario endpoints and the report (MVP step 6)](#27-the-scenario-endpoints-and-the-report-mvp-step-6)

MVP step 13, one remediation option per scenario version, on steps 7b, 8 and 6:

28. [One remediation option, its residual run and its economics (MVP step 13)](#28-one-remediation-option-its-residual-run-and-its-economics-mvp-step-13)

MVP step 10, built up to its gate (live fetching waits on the owner's keys):

29. [The live feeds (MVP step 10)](#29-the-live-feeds-mvp-step-10)

The reads the dashboard's financial views need (MVP step 14), on step 6's routes:

30. [The read routes the dashboard needs (MVP step 14 support)](#30-the-read-routes-the-dashboard-needs-mvp-step-14-support)

MVP step 11, on step 10's framework, context only (live fetching waits on the owner's keys):

31. [The cloud price catalogs, SEC EDGAR and enforcement (MVP step 11)](#31-the-cloud-price-catalogs-sec-edgar-and-enforcement-mvp-step-11)

Economic Exposure E5, on step 6's report:

33. [Portfolio aggregation (Economic Exposure E5)](#33-portfolio-aggregation-economic-exposure-e5)

Continuous financial assurance (E6), on steps 7b, 8, 6, 10 and SPINE's invalidation:

34. [Continuous financial assurance (E6)](#34-continuous-financial-assurance-e6)

MVP steps 3 and 12 in runs, on steps 5, 7b, 8 and 6:

36. [Figures normalized into a run's reporting currency](#36-figures-normalized-into-a-runs-reporting-currency-mvp-steps-3-and-12-in-runs)

Industry packs beyond banking (E7), on steps 4, 5 and 6:

37. [Industry packs beyond banking (Economic Exposure E7)](#37-industry-packs-beyond-banking-economic-exposure-e7)

The owner's decision 12 (1 Nov 2026), on step 6's report and section 30's read routes:

38. [The deployment's economic-exposure report](#38-the-deployments-economic-exposure-report)

Beside the exposure, from the customer's own figures and one approved run:

39. [What abuse costs, in four columns](#39-what-abuse-costs-in-four-columns)

## 1. Status and scope

| | |
|---|---|
| Phase | E0: taxonomy, source registry, model governance, currency rules. E1: money, the one currency table, FX and cost-index observations, normalization; the scenario engine (MVP step 4): parameters, formulas, loss events and components, insurance, the customer parameter set and its API; and the scenario builder (MVP step 5): the causal graph, six banking templates, the builder and its routes |
| Code | `assurance/economics/`: the pure core in `engine/` (E1: `money.py`, `fx.py`, `cost_index.py`, `normalization.py`, `snapshot.py`; scenarios: `parameters.py`, `formulas.py`, `loss.py`, `parameter_set.py`; the builder: `templates.py`), the Django records in `models.py`, the snapshot loader in `snapshots.py`, the parameter-set and trust-raise routes in `api.py` (and the operator's `manage.py raise_source_trust`, section 6.1), the scenario builder in `builder.py` and its routes in `scenario_api.py`; step 8 (section 26): `engine/sensitivity.py` and `engine/grade.py`, the Validity Card in `validity_service.py`, the receipt in `receipt_service.py`; step 6 (section 27): the scenario endpoints in `report_api.py`, the report in `report.py`, the chart series in `charts_service.py` and `engine/charts.py`; step 10 (section 29): the feed adapters in `engine/feeds.py`, the fetch and freshness in `feeds.py`, the data-health route in `health_api.py`, and the operator's `manage.py fetch_financial_source`; step 12 (section 12.8): the primary and source disagreement in `engine/fx.py`, `engine/cost_index.py` and `engine/normalization.py`, and the normalization from usable sources in `normalization_service.py`; section 36: the figures a run reads normalized at build in `run_normalization.py` and `engine/figure_normalization.py` |
| Migrations | `assurance/migrations/0060_economic_exposure_foundations.py` (E0), `0061_fx_and_cost_index_observations.py` (E1), `0062_scenario_parameters_and_loss_events.py` (scenarios), `0063_causal_graph_and_scenario_builds.py` (the builder), `0064_parameter_distributions_and_simulation_results.py` (step 7b), `0065_financial_validity_cards_and_receipts.py` (step 8), `0066_scenario_fingerprint_unavailable.py` (step 8's follow-up: the fingerprint at build), `0067_simulation_charts.py` (step 6), `0068_financial_source_trust_raises.py` (trust raises, section 6.1), `0069_remediation_options.py` (step 13, section 28), `0070_financial_source_fetches.py` (step 10, section 29), `0071_financial_source_records.py` (step 11, section 31), `0072_portfolio_results.py` (E5, section 33), `0073_exposure_assurance.py` (E6, section 34), `0074_section_28_hardening.py` (section 35), `0075_section_28_row_macs.py` (section 35.9), `0076_figure_normalizations.py` (section 36), `0077_parameter_set_pack.py` (section 37), `0085_history_keys_have_no_reverse_accessor.py` (state only, no SQL: the reverse accessors of section 10) |
| Tests | `tests/test_economics_engine.py`, `tests/test_economics_money.py`, `tests/test_economics_scenarios.py`, `tests/test_economics_known_answers.py` and `tests/test_economics_templates.py` (no database), `tests/test_economics_records.py`, `tests/test_economics_scenario_records.py`, `tests/test_economics_builder.py` and `tests/test_economics_trust_raise.py`; step 8: `tests/test_economics_sensitivity_and_grade.py` (no database) and `tests/test_economics_validity_card.py`; step 6: `tests/test_economics_report.py`; step 10: `tests/test_economics_feeds.py`; step 12: `tests/test_economics_disagreement.py`; section 36: `tests/test_economics_run_normalization.py` |
| mythos-core | `104fdc9` or later: `mythos_core.currency` (Mythos-Core#49) |
| Data in these phases | committed fixture snapshots only, SYNTHETIC TEST DATA in E1 (section 13); step 10 adds the live feeds' adapters and fetch (section 29), which make no request until the owner adds the keys and turns on `ECONOMICS_LIVE_FEEDS_ENABLED` |

The package is a subpackage of the installed `assurance` app, not an app of its
own: its models are registered by one import line in `assurance/models.py` and
migrate with the rest of `assurance`. The pure core imports no Django, and of
mythos-core only its currency table; a test imports it in a fresh interpreter
with Django and every other part of mythos-core poisoned.

Out of scope, and added by later steps: running the distributions and the
sampler of section 23 for a scenario (step 7b); every endpoint but the customer
parameter set's, the scenario builder's, the trust raises' and step 6's (section
27). (Feeds and their adapters: step 10, section 29; source disagreement: step 12, section 12.8.)
Building and verifying the signed Financial Exposure Receipt
(`mythos_core.exposure_receipt`, pinned since E1) is MVP step 8's (section 26).

## 2. Safety

No economics code is on any stop, pause, stand-down, terminate or revoke path, or
on a scan's Stop. Nothing in this package refuses, delays or holds back a stop,
and no stop reads or waits for an economics record.

Two writes reach these tables from outside economics, and neither can be held
back by them:

1. **Removing an operator, which is a stop** (`accounts:user-detail` `DELETE` in
   `safety.stops`). It sets every economics account column the operator is named
   in to NULL: `recorded_by`, `author`, `reviewer`, `requested_by` and `approver`.
   The usernames written with the rows stay, so attribution outlives the account.
2. **Deleting a deployment** (no route does this today: the admin, and later the
   customer exit). It cascades away the deployment's sources and scenarios, and
   their reviews, overrides and approvals, and the FX and cost-index observations
   of its sources (E1), and its customer parameter sets, every financial
   parameter, and the loss events and components of its scenarios (the scenario
   step).

Django runs both through each model's base manager, which is Django's plain
manager: the append-only refusals are not on that path, and `Meta.base_manager_name`
is never set on these models (a test pins it). Nor can a database constraint
refuse either write: a delete violates none, and a NULL account satisfies every
constraint that names an account column (the one-approval-each constraint leaves
NULL approvers out, and no check constraint names an account). The tests that pin
them are `test_removing_an_operator_is_never_held_back_by_economics_rows`, which
removes an operator named in every role through the real route and reads `204`,
and `test_the_records_go_with_their_deployment`, both in
`tests/test_economics_records.py`. The E1 observations name no account, so
removing an operator never writes them
(`test_removing_an_operator_who_registered_a_snapshot_is_never_held_back`), and
they go with their source and its deployment
(`test_a_tenants_snapshot_goes_with_its_deployment`). A customer parameter set
names its author as a scenario does, and removing that operator answers `204`
through the real route, nulls the account and keeps the name
(`test_removing_an_operator_is_never_held_back_by_a_parameter_set`); the scenario
records go with their deployment (`test_the_records_go_with_their_deployment` in
`tests/test_economics_scenario_records.py`). Neither a financial parameter, a loss
event nor a loss component has an account column.

The package is off every stop path in the other direction too. Two
first-party modules import `assurance.economics`: `assurance/models.py`, to
register its models, and `assurance/urls.py`, to mount its two route modules,
`assurance.economics.api`, the customer parameter-set routes (section 19), and
`assurance.economics.scenario_api`, the scenario builder's (section 24), each in a
guard of its own; `tests/test_economics_engine.py` fails if anything else imports
it. The builder and its template module are imported by that route module only,
never on Django's load path, so a fault in either leaves only the builder's routes
unserved (`test_a_builder_fault_never_takes_down_a_stop`). None of those routes is a
stop: both are classified in `safety.stops.NOT_STOPS`, the stop
tripwire (`tests/test_no_control_holds_back_a_stop.py`) holds them there, and
`test_no_economics_route_is_a_stop` pins that none is in the stop set or rides its
exemption -- but one, added by section 35: the override revoke takes away the
approval a receipt would be signed on, so it IS a stop (section 35.7), served from a
module of its own that imports only the economics models and `safety.stops`, and the
economics fault runs (`tests/economics_fault_cases.py`) hold that it is answered and
recorded under every fault. The write is accounted for as one that cannot move the decision
(`tests/test_every_write_route_keeps_the_decision_current.py`): it writes nothing
the decision reads. `assurance/urls.py` imports the route module GUARDED: the
root URLconf imports `assurance/urls.py`, so an import that raised there would take
the URLconf down, and every route with it -- the scan's Stop, every other stop, and
the URL check that `manage.py check` and `deliver_owed_stops` run first. A route
module that does not import is logged and its routes are not served; nothing else
changes (`test_the_economics_routes_are_imported_guarded`, read off the source).
A later step that serves more adds its route module to the import test, and that
module is never one the stop lane (`safety.stops`) judges. An economics failure is
never a reason to refuse anything outside economics.

That includes a currency table that is not the pinned one (section 5), and one
that cannot be imported at all. Django imports the economics models, and through
them the money engine and its currency adapter, when it loads `assurance.models`,
so anything the adapter did at import that could fail -- importing core's module,
which reads core's table file, or checking the pin -- would take `django.setup()`
down, and every route with it, every stop among them. The adapter therefore
imports no part of mythos-core and checks nothing at import. On the first
economics use it imports core's module -- a failure is logged and recorded as
`mythos_core.currency cannot be imported`, never raised past it -- and checks the
pin once, recording the result; every economics use refuses with
`CurrencyTableInvalid` (core's class, or a local one when core's module will not
import) while either holds. No other module the models import does work at import
that reads the environment: the vocabularies, the formula catalogue and the
parameter-set schema are built from constants.

Three fresh pytest runs, each breaking economics before Django loads, hold this:

| Fault | Plugin | Test |
|---|---|---|
| one entry of core's table changed | `tests/economics_mismatched_core.py` | `test_a_changed_core_table_never_takes_down_the_scan_stop` (`tests/economics_mismatched_core_cases.py`) |
| the route module does not import | `tests/economics_broken_api.py` | `test_an_economics_fault_never_takes_down_a_stop` (`tests/economics_fault_cases.py`) |
| `mythos_core.currency` does not import | `tests/economics_missing_core.py` | the same |

Under each, Django loads, the scan's Stop route resolves, answers (202) and saves
the Stop, and economics use refuses. Under the last two, `deliver_owed_stops` also
runs the system checks, the URL check among them, and reaches its handler, and
`manage.py check` passes; the parameter-set write answers 503 while the table
cannot be read, and records nothing.

## 3. Calculation policy

Every later step computes under these rules. A step that cannot follow one says
so and does not compute. Sections 11 and 12 say how phase E1 holds them for
money, FX and cost indices.

1. **Decimal money only.** An amount is a `Decimal` with its ISO 4217 code beside
   it, never a float, and the currency is never inferred from a locale. The
   original amount and currency are never overwritten: a converted value is a new
   value with its conversion path recorded.
2. **Minor units are for display.** Calculation runs at higher precision; a value
   is rounded to its currency's minor unit only when shown (section 5).
3. **The normalization order.** A historical amount is converted in this order:
   native amount, then event-date FX into the base currency, then the cost index to the valuation date, then valuation-date FX into the reporting currency.
   Exchange-rate change and time-value change are never mixed in one step.
4. **A missing rate is never interpolated silently.** With no rate for the date
   the policy asks for, the conversion is unavailable and says so. Where a
   scenario's policy allows an estimated rate, it is marked as estimated, the
   rule used (last official reference rate, licensed current rate) is recorded,
   and the scenario's confidence is reduced. A weekend or holiday rule is recorded
   in the same way.
5. **Market-value loss is never added to cash loss.** A share-price or
   market-capitalisation reaction is reported separately, when public-company
   analysis is enabled at all, and is never added to cash loss or to any loss
   family's total. It is not a loss family (section 4.1).
6. **Ranges, never an exact cost.** Results are ranges (P10, P50, P90, mean) with a
   confidence grade, its reason, the sources and the assumptions. Currency
   uncertainty is kept separate from scenario uncertainty.
7. **Every figure has a source.** A parameter carries its `source_type`; a source
   carries its license class, trust tier and snapshot hash. A production run never
   reads an `unreviewed` source, nor one still trusted as `unverified` (section 7).
8. **No legal, accounting, underwriting or materiality decision** is made for the
   customer. A regulatory penalty is modelled only where legally grounded, as a
   range for decision support.

## 4. Vocabularies

Each value below is a stable code: what a stored row, a fixture or a report
carries. A code is never renamed or reused; a change is a new code. The codes are
pinned by `tests/test_economics_engine.py`.

### 4.1 Loss families (`engine/taxonomy.py`)

| Code | Family | Examples |
|---|---|---|
| `direct_financial` | Direct financial loss | Fraud, theft, unauthorized transfer, erroneous disbursement |
| `business_interruption` | Business interruption | Lost revenue or margin, missed transactions, degraded service |
| `incident_response` | Incident response | Forensics, external responders, war room, communications |
| `recovery` | Recovery | Restore, rebuild, reissue credentials, infrastructure replacement |
| `legal` | Legal | External counsel, discovery, litigation, settlement defense |
| `regulatory_compliance` | Regulatory and compliance | Investigation, mandatory remediation, penalties where legally grounded |
| `notification` | Notification | Customer and regulator notices, call center, monitoring services |
| `customer_restitution` | Customer restitution | Credits, reimbursements, identity protection, reversed fees |
| `contractual` | Contractual | SLA credits, indemnification, partner claims |
| `data_and_ip` | Data and intellectual property | Trade secrets, model assets, proprietary data, training corpus |
| `customer_loss` | Customer loss | Churn, reduced acquisition, lost recurring margin |
| `third_party_downstream` | Third-party and downstream | Vendor remediation, partner losses, pass-through liability |
| `insurance` | Insurance | Deductible, uninsured portion, premium impact |
| `remediation_investment` | Remediation investment | Engineering, controls, licenses, operational change |
| `physical_operational` | Physical and operational | Equipment, fleet, plant, cyber-physical downtime |

### 4.2 Source types (`engine/provenance.py`)

What one parameter rests on: `CUSTOMER_PROVIDED`, `MYTHOS_OBSERVED`, `CALCULATED`,
`OFFICIAL_PUBLIC`, `LICENSED_MARKET`, `INDUSTRY_BENCHMARK`, `EXPERT_ESTIMATE`,
`UNKNOWN`. An industry benchmark is a prior or context, never customer-specific
truth.

### 4.3 Confidence grades (`engine/confidence.py`)

`A` (evidence rich), `B` (supported), `C` (indicative), `D` (exploratory) and
`Unknown`: Mythos cannot responsibly quantify the scenario, and says so rather
than printing a number. A grade is always shown with its reason and the range.

### 4.4 License classes (`engine/provenance.py`)

| Code | Meaning | Production run |
|---|---|---|
| `unreviewed` | nobody has reviewed the provider's terms (the default) | refused |
| `open` | reviewed: storing, deriving and redistributing are allowed | allowed |
| `restricted` | reviewed: storing and deriving allowed, not redistributing raw data | allowed |
| `licensed` | reviewed: a paid license governs use, on its recorded terms | allowed |
| `customer` | the customer's own data, on the engagement's terms | allowed |

Each production data source needs its own licensing review before its adapter
lands (owner exception 9).

### 4.5 Trust tiers (`engine/provenance.py`)

Strongest first: `authoritative` (the official publisher), `customer` (the
customer's own records), `licensed_vendor` (a commercial aggregator), `benchmark`
(an industry study or survey), `unverified` (the default: nothing yet establishes
how reliable it is).

A production run never relies on a source still trusted as `unverified`
(`source_unverified`, sections 6 and 7; the owner's decision of 12 Oct 2026, before
the first customer run). A run for a deployment recorded as `dev` or `staging` is not
a production run, and may.

A tier is raised in the opposite order, weakest to strongest: `unverified` <
`benchmark` < `licensed_vendor` < `customer` < `authoritative`
(`governance.TRUST_ORDER`). Only an admin raises one, only upward, and
`authoritative` only with a second admin's approval (section 6.1).

## 5. The currency table

`mythos_core.currency` is the one currency table for Economic Exposure
(Mythos-Core#49, pinned since E1 at `104fdc9`). Phase E0 carried a copy of its
own, `assurance/economics/engine/data/iso4217.json`; core's table was made from
that copy entry for entry, and E1 deleted the copy and its loader.
`engine/currency.py` is now a thin adapter: it adds no entry, changes none, and
every name it exports is core's own object. Each entry has:

| Field | Meaning |
|---|---|
| `code` | the ISO 4217 alphabetic code, three capital letters, read exactly as written (`usd` is unknown) |
| `name` | the English name the list gives |
| `minor_units` | the exponent: 0 for JPY, 2 for USD, 3 for KWD; null where ISO 4217 assigns none (precious metals, bond-market units, the SDR, XTS, XXX) |
| `status` | `active` (in List One) or `retired` (in List Three only) |
| `successor` | for a retired code, the code that replaced it (HRK to EUR); null for an active one. It says which currency replaced it, never at what rate |

A code is reportable when it is active and has a minor unit. A retired code, and
one with no minor unit, is in the table so that it is known, and is refused as a
base or reporting currency with core's code `currency_retired`; a code the table
does not hold is `currency_unknown`, exactly as `mythos_core.exposure_receipt`
refuses them (section 11).

Two pins hold the table, and a core bump that changes it fails until they move in
the same reviewed change:

- **The entries.** The SHA-256 of the canonical JSON of the 216 entries
  (`mythos_core.currency.entries_digest`) is
  `00cb16d39eea4ed912c1f8fb9d43b58e19d96328090a3ad766f9cf03a868038a`, the value
  #141's copy had. `tests/test_economics_engine.py` pins the same value. The
  adapter checks, on the first economics use and never at import, whether core's
  table is the pinned one, and records the result: every economics USE of the
  table -- `currency()`, `minor_units()`, `current_successor()`,
  `reporting_refusal()`, the table names, and through them every `Money`, rate
  and policy -- raises `CurrencyTableInvalid` while it is not (section 2).
- **The file.** core pins the SHA-256 of its file's bytes, entries and `source`
  and `review` records together:
  `b23e144243e33946633529178e494ce7a43ef332408a3fd4271eceeefeaa2f9a`. The test
  pins it too, as #141's whole-document digest did, since what the table says
  about where its entries came from and how far they are checked is reviewed data
  as well.

The table records its own source (ISO 4217 List One and List Three, maintained by
SIX Financial Information as the ISO 4217 Maintenance Agency), how it was made,
and its review state. It was transcribed rather than generated from the
published files, because the build environment could not download them, and
cross-checked against two independent derivations of the standard: the active
codes and names against Debian iso-codes 4.16.0, and every entry's minor unit
against OpenJDK 21.0.10's `java.util.Currency`, which carries the historic codes
too (OpenJDK lacks UYW, whose 4 is kept; ROL was corrected to OpenJDK's 0). Its
review state says the owner verifies it against the current lists before a
production run reads an entry the tests do not pin, and names the open questions.

The retired entries are the currencies the euro replaced (GRD and PTE among
them), and the redenominations whose successor is one active code.

The tests pin, against core's table, what #141 pinned against its copy: JPY 0,
USD 2, KWD 3, the retired HRK, GRD and PTE with their successor EUR, the euro's
21 predecessors, ROL 0, CLF 4, and XAU and XXX with no minor unit. #141's table
rules (a broken entry, a duplicate, a successor loop, a wrong schema) are tested
against core's loader, which the engine now reads.

## 6. Records and their permitted writers

All are `assurance` models in `assurance/economics/models.py`. Every one is
append-only: a recorded row is never saved again or deleted, its queryset refuses
`update`, `bulk_update`, `delete` and `bulk_create`, and a new instance carrying a
recorded row's key fails rather than overwriting it. A row goes only with its
deployment, through the foreign key's cascade. These refusals guard the ORM paths
code is written against, not the table (section 10).

People are named as claim events name them: an account foreign key, nulled if the
account is removed, and a username. The username is always the account's own,
written from the account when the row is written; whatever the caller passes is
overwritten. A review, an override request and an approval need an account at
write time, so a username with no account is only ever read on a row whose account
was removed afterwards, and then still names that person.

Each coded field is checked on save and by a database check constraint: the
verdict, the license class and the trust tier. A source key, provider, dataset,
schema version and scenario title are never blank. A platform-wide source is never
licensed or trusted as `customer` data (also a check constraint). None of these
constraints touches a column a stop's write changes (section 2).

Before the scenario step no route, command or signal wrote or read any of these. The
simulation step (section 25) adds no route: its service is the only writer of a
simulation result, which step 6's simulate route calls (section 27); step 6's chart
service is the only writer of a result's chart series.
The scenario step adds one route module (section 19), the only writer of a
customer parameter set and its parameters, and since 12 Oct 2026 of a trust raise
and the source version it records (section 6.1), with the operator's command; the builder step adds another (section
24), the only writer of a built scenario, its parameters, events, components,
effects, finding links and build record. The permitted writers below are the
ones the later steps may add, and, for the observations, the snapshot loader an
operator runs; any other writer is a defect.

| Model | Holds | Permitted writers |
|---|---|---|
| `FinancialSource` | one version of one source: `source_key`, `version` (assigned on save), provider, dataset, URL, license class, trust tier, retrieval time, snapshot hash, schema version; `deployment` empty for a platform-wide source, set for one customer's own | the fixture-snapshot loader an operator runs (MVP), and (step 10) the feed fetch an operator runs, `manage.py fetch_financial_source`, through the same loader, never at `authoritative` (section 29); an admin raising its trust tier (section 6.1), which records a new version, every field as the old one's but the tier, `recorded_by` the admin who completed the raise, and is the ONLY writer of an `authoritative` version (a second admin's approval); an admin may record a reviewed license class as a new version |
| `FinancialSourceTrustRaise` (trust raises) | one raise of one source version's trust tier: the version raised from and (once done) the version recorded, the tier from and to, the reason, the channel it came through (`api` or `command`), who requested it and when, who approved it and when, who withdrew it, when and through which channel, and its state (`pending`, `done`, `withdrawn` or `expired`); append-only but for that one transition | the trust-raise routes and `manage.py raise_source_trust` (section 6.1): an admin only, and only the signed-in route approves |
| `ModelInventoryEntry` | one model release: model id, version, `revision` (assigned on save), owner, intended use, limitations, retirement date | an admin, as the model-risk owner; never the engine |
| `FinancialScenario` | a scenario's identity and authorship: deployment, title, system fingerprint (the deployment's when the builder built the version, section 24.6; or none, and why, in `system_fingerprint_unavailable`), causal effect, the scenario it supersedes, its author | the scenario builder, and an admin or analyst of the deployment |
| `ScenarioReview` | one review of one scenario version: reviewer, verdict (`approved` or `returned`), note | an admin or analyst who authored no version of the scenario |
| `SensitiveOverride` | a request to override a parameter or value: subject, reason, requester | an admin or analyst |
| `OverrideApproval` | one approval of one override: approver | an admin, other than the requester; one approval per person |
| `OverrideRevocation` (section 35) | one revocation of one override: who, when and the reason kept | the override revoke route (`revoke_api`), for any admin or analyst: a stop, recorded in every state of the override and refused in none (section 35.5) |
| `FXObservation` (E1) | one exchange rate read from a source version's snapshot: base, quote, rate (`Decimal`), rate type, provider, `observed_at`, effective date, the source snapshot hash; linked to its `FinancialSource` | `assurance/economics/snapshots.py` `register_snapshot`, run by an operator on a committed snapshot; and `snapshots.register`, through which the feed fetch registers a fetched answer (step 10, section 29) |
| `CostIndexObservation` (E1) | one published value of one cost-index series: series id, geography, category, base (`2020-03=100`), period, value (`Decimal`), vintage date; linked to its `FinancialSource` | the same |
| `FinancialSourceFetch` (step 10) | one fetch of one platform-wide feed source: its key, as-of date, when, and its outcome -- `recorded`, `unchanged` (the version that holds the payload named) or `refused` with its code only; the payload hash; no account, no deployment | `assurance/economics/feeds.py` `fetch`, run by `manage.py fetch_financial_source` (section 29) |
| `FinancialSourceRecords` (step 11) | the records one step-11 source version holds (cloud prices, a company's facts or filing watch, enforcement records), as one list in their stored spelling, with their kind, count and digest; one row per version | `snapshots.register`, through which the feed fetch registers a catalog's answer (section 31); read by `snapshots.records_of` only |
| `CustomerParameterSet` (scenarios) | one version of one deployment's customer parameter set: `set_key`, `version` (assigned on save), the excluded insurance families, `variable_count`, `content_digest`, its author | the parameter-set API (section 19): an admin or analyst of the deployment, the roles that author a scenario; a viewer reads, never writes |
| `FinancialParameter` (scenarios) | one parameter: name, unit, `source_type`, low, base and high (decimal strings), currency, evidence reference, effective date, `fresh_until`, for a derived one, `derived_from` (the parameters it was taken across, section 24.5), and the distribution it states, if any (section 25.1); linked to exactly one scenario or one parameter-set version | a set version's parameters: the parameter-set API, with their version and only then; a scenario's: the scenario builder (section 24) |
| `LossEvent` (scenarios) | one causal loss event of a scenario: key, currency, SPINE effect, business process, trigger, correlation group | the scenario builder (section 24), through its build route |
| `LossComponent` (scenarios) | one component of one event: family, formula id and version, as-of date, the parameters it cites by input; its status and amounts are computed on save | the same |
| `ScenarioBuild` (builder) | how one scenario version was built: its parameter-set version, currency, as-of date, versions, canonical inputs and their digest, unique per deployment | the scenario builder only |
| `CausalEffect` (builder) | one effect of a built scenario version, in exactly one of its loss events (section 24.1) | the same |
| `EffectFinding` (builder) | one finding enabling one effect, and its role | the same |
| `FigureNormalization` (section 36) | one figure a build normalized: the native figure, the scenario parameter read in its place, and the record of how with its digest (section 36.2) | the scenario builder only, in the build's transaction |
| `FinancialNormalizationPolicy` (section 36) | one version of a stored normalization policy, platform-wide or one deployment's own: its key, version, document and digest, and the admin who recorded it (section 36.1) | an admin, through `FinancialNormalizationPolicy.record`; no route or command records one (section 36.11) |
| `SimulationResult` (simulation) | one Monte Carlo run of one scenario version: seed, draws, canonical inputs and their digest, every version, the record and its digest, or the refusal's code; the timing (section 25.6) | the simulation service only (section 25.7) |
| `FinancialValidityCard` (step 8) | one simulation result's Validity Card: its grade and the grade's version digest, the card and its digest, the sensitivity analysis and its digest, when it was issued; one per result (section 26.4) | the validity service only (`validity_service.issue_card`, section 26) |
| `FinancialExposureReceipt` (step 8) | one simulation result's signed receipt: the `mythos.financial-exposure-receipt/v1` document, its DSSE envelope, the key id, its card; one per result and per card (section 26.5) | the receipt service only (`receipt_service.issue_receipt`, section 26) |
| `SimulationCharts` (step 6) | one completed simulation result's chart-ready series: the exceedance curve and histogram of each line, made on the run's own draws, and their digest; one per result (section 27.4) | the chart service only (`charts_service.issue_charts`, section 27), which the simulate route calls |
| `RemediationOption` (step 13) | the ONE remediation option of a scenario version: its document and digest, its costs, its control effect and what it cites, and its author (section 28) | an admin or analyst, through the option route (`remediation_service.record_option`) |
| `ToleranceLine` | ONE accepted line, "a chance of P that a year costs more than X", for the deployment or one scenario, with who set it, why and from when, and the line it replaces (section 40) | an admin or analyst, through the tolerance route |
| `LossEntry` | ONE real incident or near miss: its kind, its dates, what it cost and what came back, the entry it corrects, and the id and digest of the result in force on its date (section 40) | an admin or analyst, through the losses route |
| `StatedConfirmation` | the second person of one line or one entry (section 40) | an admin or analyst who did not enter it, through the two confirm routes |
| `TailReading` | one completed result's spread of simulated years and its bad-year figure under two other tails, and its digest (section 40) | the simulate and refresh routes (`tail_service.issue_reading`) |
| `LossForecast` | ONE result kept as the forecast of one quarter or year before it began: the version, the run and its digest, the figures a check needs, `real` or `made_up` (section 42) | an admin or analyst, through the forecasts route |
| `PeriodStatement` | somebody's word that every loss of a forecast's period is in the ledger, or what is made up of a made-up one (section 42) | an admin or analyst, through the complete route |
| `PeriodConfirmation` | the second person of one such statement (section 42) | an admin or analyst who did not make it |
| `PolicyWording` | what one person typed in of one policy: the passages that speak of AI, their places and readings, and the renewal day (section 47) | an admin or analyst, through the insurance check route |
| `RepairList` (section 48) | ONE list of repair options that a person typed in: the options, what each needs, excludes and repairs, and their author | an admin or analyst, through the repairs route |
| `CostsTogether` | which costs of one scenario version a person says rise together, how far, or by which named cause (section 51) | an admin or analyst, through the scenario's `together/` route, before the version's first completed run |
| `ValueFromTest` | one value of a money test a person chose for the deployment: the file's digest, the run, why it holds here, and what it does not show (section 52) | an admin or analyst, through the measured-values route |
| `LearningDecision` | what one person decided about one proposal from new evidence, with the proposal and every piece of evidence in it (section 57) | an admin or analyst, through the scenario's `learning/` route, append-only |
| `MeasuredTime` | one time measured in a drill, an exercise or on a replica (section 58) | an admin or analyst, through the deployment's `speeds/` route, append-only |
| `CompanyTotal` | several systems of one customer in one figure, as one person named them (section 59) | an admin or analyst, through the deployment's `company/` route, append-only |
| `CompanyConfirmation` | the second person of a company total's accepted line (section 59) | another admin or analyst, through its `confirm/` route, append-only |
| `ScenarioOccurrence` (section 41) | the ONE statement of a scenario version of how often each of its events comes and how much the AI may do alone: its document and digest, its author, its MAC | the occurrence route (section 41), before the version's first completed run |
| `FrequencyEvidence` (section 41.4) | the ONE statement of a scenario version of an event's yearly frequency counted from the deployment's own records: the counts, each record's uuid and digest, its author, its MAC | the frequency-evidence route (section 41.4), before the version's first completed run |
| `CorrelationGroup` (E5) | one version of one correlation group of a deployment: its key, strength, source and evidence, the scenario versions in it, and its author (section 33.3) | an admin or analyst, through the groups route (`portfolio.record_group`) |
| `PortfolioResult` (E5) | one portfolio of a deployment's scenarios: its seed, draws, canonical inputs and record with their digests, or the refusal's code (section 33) | the portfolio service only (`portfolio.simulate_portfolio`), which the portfolio simulate route calls |
| `ExposureDependencies` (E6) | what one completed exposure run depends on, read before the run, and its digest; one per run (section 34.1) | the simulation service only, with the run (`continuous_service.record_dependencies`) |
| `ExposureStaleness` (E6) | one exposure run found stale: the reasons, their digest, and the refresh it owes (sections 34.2 and 34.3) | the continuous-assurance service only (`continuous_service.record_staleness`), called by the check, on its route or by `manage.py check_financial_assurance`, and by the refresh |
| `ExposureRefresh` (E6) | the refresh that closed one obligation: the new run, its card, its receipt where one was signed, SPINE's outcome, and who asked for it (section 34.4) | the continuous-assurance service only (`continuous_service.close_obligations`), which the refresh route calls |

The two observation models are checked on save by the engine's own contracts
(`fx.FXRate`, `cost_index.IndexPoint`), so a row is refused with the engine's code
(section 11.5) for everything the engine refuses: a float, NaN or Infinity, a zero
or negative rate or value, an unknown code or one with no minor unit, a pair of
one code, an unknown rate type, a naive instant, a malformed period, a vintage
dated before its period's last day. An FX row is refused unless its snapshot hash is its source
version's own (`snapshot_hash_mismatch`), and either row unless its column holds
its value exactly (`value_precision`, section 13). A series stays one geography,
one category and one base within a source (`index_series_mismatch`). The database holds a
positive rate and value, a known rate type and a pair of two codes as check
constraints, and one row per provider, pair, rate type and date (one per series,
period and vintage) as unique constraints. Neither model has an account column.

`FinancialSource.check_usable_for_production(deployment)` raises unless a production
run for that deployment may use that version: a reviewed license class, not
synthetic, and either platform-wide or the deployment's own. `FinancialSource.objects.usable_for_production(deployment)`
returns exactly those: the reviewed platform-wide sources and the deployment's own,
never an `unreviewed` one, never a synthetic one (`FinancialSource.synthetic`, set
from a snapshot's own flag) and never another deployment's. Both read the version
as STORED: `check_usable_for_production` reads its licence class, synthetic flag,
tenant and trust tier from its row by primary key, never from the object handed in
(whose fields a caller may have changed in memory, though the row never changes), and
refuses a row that is not stored (`cross_tenant_reference`), as `snapshots.fx_book`
and `snapshots.index_book` refuse one (review of #154).

**The trust tier, for a production run** (the owner's decision of 12 Oct 2026, before
the first customer run). A production run also needs a version trusted above
`unverified`: `check_usable_for_production` refuses an `unverified` one with
`source_unverified`, after the licence, synthetic-data and tenancy refusals, and
`usable_for_production` leaves it out. The refusal names the source: its key, version
and trust tier. Which runs are production runs is decided by
`models.runs_in_production(deployment)`, from the deployment's STORED environment,
never the object handed in: a run for a deployment recorded as `dev` or `staging` is
not one and keeps the gate as it was; a run for a deployment in `production` (the
default) or `other`, for one that is not recorded, or for no deployment (`None`) is
one. A version's tier never changes; a higher tier is a new version, recorded only by
an admin's raise (section 6.1). The snapshot loader an operator runs takes the tier
from the snapshot's own document, except `authoritative`, which it refuses.

`SensitiveOverride.check_in_force()` raises unless two
different people, neither the requester, have approved it. Whatever would use a
source or apply an override calls these first.

### 6.1 Raising a source's trust tier

The owner's decision of 12 Oct 2026, after the trust-tier gate: an admin-only action
raises a tier, it records who raised it and when, and the top tier needs a second
person. Review round 1 of #155 closed the ways round the second person and decided
the rest (13 Oct 2026). `FinancialSourceTrustRaise` (`models.py`) holds the rules on
the record itself, and the routes and the command call its methods, so each refuses
with the same code.

- **A new version.** A version's tier never changes, so a raise records a NEW version
  of the same source: the same tenant, key, provider, dataset, URL, licence, snapshot
  hash, retrieval time, schema version and synthetic flag, at the new tier, with
  `recorded_by` the admin who completed the raise. It is saved through
  `FinancialSource`'s own checks, so a synthetic source stays `unverified`
  (`synthetic_source`), `customer` needs a tenant (`customer_source_without_tenant`),
  and the check constraints hold. Its version number is pinned to the one after the
  version raised: a version recorded meanwhile (a snapshot registered between the
  check and the insert, which PostgreSQL's READ COMMITTED allows) collides with it,
  and the approval is refused 409 with nothing written. The version raised from
  stays as it was, and a production run still refuses it (`source_unverified`) while
  it accepts the new one.
- **Its observations.** A raised version holds no FX or cost-index rows of its own,
  and none are copied: a copy would hold the database's write lock for as long as it
  took, and every stop's write would wait behind it. `snapshots.fx_book` and
  `snapshots.index_book` read a version's rows from the EARLIEST version of the same
  tenant, key and snapshot hash, the one the loader registered: one indexed read, no
  write. Each observation's provenance names the version handed in, the one the gate
  checked, as `source_version`, and the version holding the row as
  `observations_version`; the second key appears only where the two differ, so the
  provenance of a version read as itself is unchanged. Normalised from the raised
  version, an amount comes out the same as from the version the loader registered.
- **Only a second admin's approval records `authoritative`.** `FinancialSource`
  refuses a version at `authoritative` (`second_person_required`) unless it carries
  a marker only `FinancialSourceTrustRaise.approve()` sets: a plain save, the snapshot
  loader and any other writer through the model are refused. The loader refuses a
  file stating `authoritative` before it writes anything, and its message names the
  raise route. Lower tiers are recorded as their file states them.
- **Admin only** (`admin_required`): an active account whose role is admin, or a
  superuser, as every write to the assurance record is. Anonymous is 401; any other
  signed-in account is 403, before the body is read. A tenant's source is found as its
  deployment is (the deployment scoping of section 19): 404 for anyone that scoping
  does not show the tenant, whether or not it exists. A platform-wide source is every
  signed-in account's to see. Reading the raises needs no more than seeing the source.
- **Upward only** (`trust_not_raised`): the new tier is above the version's own in
  the order of section 4.5; the same tier or a lower one is refused. A tier this
  platform does not know is `code_unrecognised`.
- **From the latest version only** (`source_superseded`): a raise starts from the
  latest version of its source (its tenant and key), and an approval is refused if a
  newer version was recorded since the request, by another raise or the snapshot
  loader. A message names a version by its key and number, never a database key.
- **A reason** (`required_field_blank`, `reason_too_long`): text, not blank, at most
  2000 characters.
- **One step below the top.** Below `authoritative`, one admin raises in one call:
  the new version and the record, `done`, its requester its approver, are written in
  one transaction.
- **Two people for `authoritative`.** The request is recorded `pending` and no version
  is written. An admin OTHER than the requester approves it, through the signed-in
  route only (`second_person_required` for the requester, matched on the account and
  on the recorded username so a removed requester is still the requester, and for
  the operator's command, which never approves); and only while the requester is
  still an active admin (`requester_no_longer_admin` for a requester demoted,
  deactivated or removed). That records the version and the record moves to `done`.
  Any active admin may withdraw a pending request, and the record names who did,
  when and through which channel: cancelling a request for more trust is never harder
  than granting it. A request that is done, withdrawn or expired is never approved
  or withdrawn again (`trust_raise_not_pending`; `trust_raise_expired` for an
  approval of an expired one). No write through the ORM records a raise to
  `authoritative` as done without that approval: the model inserts it only pending.
- **A pending request expires** 30 days after its request
  (`governance.TRUST_RAISE_EXPIRES_AFTER`, the owner's decision of 13 Oct 2026), to
  the instant, by the service's clock and the request's stored `requested_at` (the
  service's clock when the request was recorded, whatever the row carried) --
  never a time a caller sends. Expiry is found lazily, at approve time, with no
  background job: an approval of an expired request is refused
  (`trust_raise_expired`), nothing is recorded, and the request moves to `expired`
  in its one conditional transition, which is kept though the approval is refused.
  A read shows a request past its time as `expired` even if nobody has tried to
  approve it, computing it and writing nothing; each record says when it expires
  (`expires_at`). A withdrawal of an expired request is refused as not pending
  (`trust_raise_not_pending`) and writes nothing: only an approval moves it.
- **Atomic and single-use.** An approval locks the raise's row (`select_for_update`)
  and reads under that lock that it is still pending, that the approver is not the
  requester, that the requester is still an admin and that its version is still the
  latest; then it records the version and moves the record with one conditional write
  (only while it is still pending), all in one transaction. Two concurrent approvals
  give exactly one version: the second waits for the lock and finds the raise done.
  On PostgreSQL the row lock does that; SQLite, which the tests run on, ignores
  `select_for_update` and serialises the whole transaction at BEGIN IMMEDIATE. The
  transaction is a few reads and three writes.
- **A busy database.** A write that meets a lock it cannot get ("database is locked",
  a serialisation failure) is answered 503 with Retry-After (`trust_raise_busy`), as
  the stops' service-token path answers a busy database, and writes nothing; the
  command says so and writes nothing.
- **The record.** One row per raise: the version raised from and (once done) the
  version recorded, the tiers, the reason, the `channel` it came through (`api` or
  `command`), `requested_by` and `requested_by_username` with `requested_at`,
  `approved_by` and `approved_by_username` with `approved_at`, `withdrawn_by` and
  `withdrawn_by_username` with `withdrawn_at` and `withdrawn_via`, and the state. It
  is append-only but for its one transition, and the usernames outlive a removed
  account. Its check constraints hold the state's fields (`done` has a version, an
  approval time and an approver's name; `pending` and `expired` have none;
  `withdrawn` has a withdrawal time, a withdrawer's name and a channel), a known
  channel and an upward
  pair of tiers; none of them names an account column, so removing an operator, a
  stop, is never refused by a raise. It waits only for an approval or withdrawal
  already in flight, for that transaction's few milliseconds: on the raise row's lock
  and its foreign keys' on PostgreSQL, on the database's write lock on SQLite, as
  behind any write.

The routes are mounted under `/api/assurance/` with the parameter set's, from
`assurance/economics/api.py`, guarded as that module is, and none is a stop
(`safety.stops.NOT_STOPS`):

- `GET  economics/sources/<uuid>/trust-raises/` (`economics-source-trust-raises`):
  every raise of the source the version `<uuid>` belongs to, newest first, at most
  200 (`truncated` says if there are more);
- `POST economics/sources/<uuid>/trust-raises/`: raise that version, from a strict
  JSON body holding `to_tier` and `reason` and nothing else, at most 64 KiB (413,
  saying what the route takes): 201, `done` (below the top tier) or `pending`
  (`authoritative`);
- `POST economics/trust-raises/<uuid>/approve/` (`economics-trust-raise-approve`):
  200, `done`;
- `POST economics/trust-raises/<uuid>/withdraw/` (`economics-trust-raise-withdraw`):
  200, `withdrawn`; 409, nothing recorded and still pending, where the withdrawing
  account was removed meanwhile and cannot be named.

An approval or a withdrawal takes no body: none, or `{}`; a body that says anything
is 400, never ignored. A refusal answers its code: 403 for `admin_required` and
`second_person_required`; 409 for `trust_raise_not_pending`, `source_superseded`,
`requester_no_longer_admin` and `trust_raise_expired` (and for another version of the
source recorded at the same moment); 503 for `trust_raise_busy`; 400 for the rest.

The operator's command is the same rules and the same record, recorded with channel
`command` under the account `--as` names. The operator proves they hold it: the
command reads that account's password with getpass, at a terminal only -- never
from its arguments or the environment -- and refuses unless
`django.contrib.auth.authenticate` accepts it and the account is an active admin.
It never approves (`second_person_required`, before any password is asked):

    manage.py raise_source_trust request <source version uuid> --to <tier> --reason <why> --as <username>
    manage.py raise_source_trust withdraw <raise uuid> --as <username>

Not decided here, for the owner:

- lowering a tier (a source found unreliable) has no path, as the decision was raise
  only; adding one would be a revoke under the SAFETY RULE;
- re-registering a snapshot whose source was since raised returns the version the
  loader registered first, still at its own tier, not the raised one (review round
  1, L2);
- no code reads `authoritative` differently from the tiers below it: one admin
  alone makes a source usable by a production run by raising it to `benchmark`, and
  the second person guards the `authoritative` label (review round 1, L3).
  (Decided on 13 Oct 2026, for the receipt only: an FX or cost-index source behind
  a production receipt must be `authoritative`, `source_not_authoritative`; the gate
  is unchanged. Section 28.6.)
- a version written past the model -- the base manager, raw SQL, a migration -- is
  not held to the marker, as no economics record is (section 10).

## 7. Governance rules and refusal codes

The rules are pure functions in `engine/governance.py`. Each returns nothing when
the rule holds and a code when it does not, and the models refuse a write with
that code (`EconomicsRefused.code`).

| Code | Rule |
|---|---|
| `author_reviews_own_scenario` | the reviewer authored no version of the scenario: neither the one reviewed nor any it supersedes, transitively, matched on the account and on each version's recorded username |
| `author_not_named` | a line of versions none of which names an author (all machine-drafted) is not reviewed: a person authors a version first |
| `reviewer_not_named` | a review is written by a signed-in account |
| `requester_not_named` | an override is requested by a signed-in account |
| `override_incomplete` | an override says what it overrides and why |
| `approver_not_named` | an approval is written by a signed-in account |
| `requester_approves_own_override` | the requester never approves their own override |
| `approver_already_approved` | nobody approves the same override twice (also a unique constraint) |
| `override_needs_two_approvers` | a sensitive override is in force only with two different named approvers, neither of them the requester |
| `unreviewed_license` | a production run never uses an `unreviewed` source |
| `synthetic_source` | a production run never uses a synthetic source (made-up test data), whatever its licence, and a synthetic source is never trusted above `unverified` (also a check constraint) |
| `license_class_unrecognised` | nor a source whose license class this platform does not know |
| `source_unverified` | a production run never relies on a source whose trust tier is still `unverified` (the default), nor on a tier this platform does not know; a run for a deployment recorded as `dev` or `staging` is not a production run (the owner's decision of 12 Oct 2026; section 6) |
| `snapshot_hash_malformed` | a snapshot hash is `sha256:` and 64 lowercase hex digits |
| `inventory_entry_incomplete` | an inventory entry names its model, version, owner, intended use and limitations |
| `spine_reference_malformed` | a reference into SPINE is in SPINE's form (section 8) |
| `cross_tenant_reference` | a record never points at another deployment's record, and a run never uses another deployment's source |
| `customer_source_without_tenant` | a platform-wide source is never licensed or trusted as `customer` data |
| `code_unrecognised` | a verdict, license class or trust tier (a raise's too) is one of its codes |
| `required_field_blank` | a source key, provider, dataset, schema version, scenario title or a raise's reason is not blank |
| `bulk_create_refused` | records are written one at a time, through the checks above |
| `admin_required` | only an admin (role admin, or a superuser) requests, approves or withdraws a raise of a source's trust tier (section 6.1) |
| `requester_no_longer_admin` | a pending raise is approved only while the admin who requested it is still an active admin; any admin may withdraw it |
| `trust_raise_expired` | a pending raise expires 30 days after its request (`TRUST_RAISE_EXPIRES_AFTER`), by the service's clock; an approval after that is refused, nothing is recorded, and the request moves to `expired`; a withdrawal after that is refused as not pending and writes nothing |
| `trust_not_raised` | a raise moves a source to a tier above its own, in the order of section 4.5; the same tier or a lower one is refused |
| `source_superseded` | a raise starts from the latest version of its source, and is approved only while that version is still the latest |
| `second_person_required` | an `authoritative` version is recorded only by a raise one admin requested and ANOTHER approved through the signed-in route: never by the requester, the operator's command, a snapshot file or any other write through the model |
| `trust_raise_not_pending` | a raise is approved or withdrawn once, while pending and not expired; below `authoritative` it is done in one step, never pending |
| `reason_too_long` | a raise's reason is at most 2000 characters |
| `source_not_authoritative` | an FX or cost-index source behind a production run's receipt is `authoritative` (the owner's decision of 13 Oct 2026; enforced when the receipt is issued, section 29.6) |
| `approver_role_not_independent` | an approver held their role independently before the request: it was not granted by the person who asked, by the approver themselves, or at or after the request (section 35.6) |
| `override_expired` | an override is in force for 30 days from its request (`OVERRIDE_EXPIRES_AFTER`) and no longer (section 35.5) |
| `override_revoked` | a revoked override is not in force, and a revocation is never undone (section 35.5) |
| `author_approves_own_change` | an override of a scenario version's input is approved by people who recorded none of the customer parameter-set versions the run rests on (section 35.5) |
| `snapshot_rows_mismatch` | a source version whose stored observation rows no longer give the digests recorded when it was registered is demoted, and no run uses it (section 35.3) |

The rules read what is stored, never what a caller's in-memory object says: the
authors of a scenario's versions, an override's requester and its approvals are
read from the rows through the base manager each time.

## 8. References into SPINE

Financial records reference SPINE by its ids and never copy what they name: SPINE
remains the source of truth, and Economic Exposure keeps no shadow of it. The forms
are `engine/governance.py`'s `REFERENCE_FORMS`:

| Thing | Named by | Form |
|---|---|---|
| system state | the system fingerprint, as an assurance claim binds to it | 64 lowercase hex |
| effect | the effect digest, as the receipt names an effect | `sha256:` and 64 lowercase hex |
| claim | the claim fingerprint every version of a claim shares | 64 lowercase hex |
| node | the asset's uuid, as the edge history names it | a lowercase hyphenated UUID |

An edge is named as the authority-edge history names it: its source asset's uuid,
its kind and its target. Phase E0 stores only the system fingerprint and the
causal effect, on `FinancialScenario`; findings, claims, edges and evidence are
linked by the scenario builder.

## 9. Open FAIR

No Open FAIR conformance is claimed. The loss taxonomy, the vocabularies and the
code names are Mythos's own; they are not the Open FAIR loss forms. Economic
Exposure may use concepts compatible with FAIR's, such as the frequency and
magnitude of a loss event, without representing conformance with the Open FAIR
standards. Claiming conformance, or using those standards commercially, would need
the licensing and legal review The Open Group's terms require first.

## 10. Limitations

- **No grade, no simulation.** E1 converts and normalizes a given amount, and
  the scenario engine computes a deterministic low, base and high per component
  and per event from given parameters (sections 14 to 18); the scenario builder
  builds a scenario's events from SPINE effects and findings (section 24). Nothing
  yet assigns a confidence grade or samples a distribution for a scenario; the
  scenario engine's own limits are section 22, the probabilistic engine's section
  23.11, and the builder's section 24.9. (Superseded: step 7b samples a stored
  scenario, section 25, and step 8 grades the result, section 26.)
- **Fixture data only.** Every source in the MVP is a committed snapshot, and the
  only one committed is SYNTHETIC TEST DATA (section 13). Nothing fetches a feed,
  and nothing is current beyond its retrieval time. (Step 10 adds the feeds, which
  wait on the owner's keys and switch: section 29.)
- **The currency table is transcribed.** It has not yet been diffed against the
  published List One and List Three (section 5), and holds a selection of retired
  codes, not all of List Three. It carries no exchange rates and no redenomination
  factors. It is core's table now, and athena-backend reads nothing else.
- **E1's limits** are listed in section 12.7.
- **The rules sit on the records, and on one route.** The customer parameter-set
  API (section 19) enforces its role checks; no route writes any other economics
  record yet, and the permitted writers in section 6 bind the steps that add them.
- **Append-only is an ORM guard, not a table guard.** These write past the
  refusals: the base manager (`Model._base_manager`, deliberately Django's plain
  manager so the stop's writes in section 2 pass), `django.db.models.Model.save(row)`
  called past the model's own `save`, a plain `QuerySet(model)`, raw SQL, and a
  migration. No code may use them to write an economics row: review holds that
  line, and at the database only the constraints of section 6 hold. A related
  manager's `add()` and `set()`, and on a nullable key `remove()` and `clear()`,
  write through the base manager's `update` too, so they could move a recorded row
  to another parent, even another deployment's. No economics record's foreign key
  has a related manager that does (`assurance/append_only.py`): a key whose reverse
  accessor nothing reads has none (`related_name="+"`), its rows read by filtering
  and the deployment's cascade still reaching them; the six that are read
  (`superseded_by`, `reviews`, `approvals`, `revocations`, `fx_observations`,
  `cost_index_observations`) are a `HistoryForeignKey`, whose accessor reads as
  before and refuses all four with `EconomicsRewriteRefused`. An upsert
  (`bulk_create(update_conflicts=True)`) is refused with every other `bulk_create`.
  A parameter-set version moved past its seal is
  detected: `intact()` re-reads its rows against the count and digest it was
  recorded with (`test_a_row_moved_past_the_append_only_checks_is_detected`).
- **SPINE references are checked for form only.** A well-formed system
  fingerprint or effect digest is accepted whether or not SPINE holds it, and
  whatever deployment it belongs to. The scenario builder must resolve every
  reference within the scenario's own deployment before anything uses it.
- **Source keys are per tenant.** A deployment's source may carry the key of a
  platform-wide one, and both count versions from 1; a run names a source by key
  and deployment, never by key alone.
- **No legal, accounting, underwriting or materiality decisions**, and no
  investment advice: outputs are decision support, with their assumptions shown.

## 11. Money

Phase E1, `engine/money.py`. Pure: no Django, no database.

### 11.1 Representation

An amount is `Money(amount, currency)`: a `Decimal` and an ISO 4217 code.

- **A float is refused on entry** (`not_decimal`), and so is an int, a bool, a
  string or anything else that is not a `Decimal`: `0.1` as a float is not one
  tenth, and a figure built on it is wrong before anything is computed.
  `Money.parse("1234.56", "USD")` reads a decimal string, in one spelling only:
  `-?[0-9]+(.[0-9]+)?`, ASCII digits, no exponent, sign or whitespace (section
  13). A multiplier is a `Decimal` too (`money * 1.5` is refused).
- NaN and Infinity, signalling or quiet, are refused (`not_finite`).
- The currency is a code the table holds (`currency_unknown`) that has a minor
  unit (`currency_retired`, core's code for a code no amount is written in). A
  retired code with a minor unit is a valid native amount (a 1999 invoice in
  DEM), never a base or reporting currency.
- A `Money` is frozen. Converting or indexing one makes a new one.

### 11.2 Precision

Arithmetic runs at 60 significant digits (`decimal.Context(prec=60)`), rounding
`ROUND_HALF_EVEN`, with an invalid operation, a division by zero and an overflow
raised (`out_of_range`), never carried on as NaN or Infinity. Addition,
subtraction and multiplication of values with fewer digits than that are exact. A
division (an inverted quote, an index ratio, an interpolation weight) is rounded
at the 60th significant digit, which for any amount below 10^15 is beyond the
40th decimal place. Nothing is rounded to the minor unit while it is computed.

### 11.3 Display

A value is rounded to its currency's minor unit only to be shown
(`Money.display_amount()`, `Money.display()`), with `ROUND_HALF_EVEN` (banker's
rounding: a tie goes to the even digit). 0.125 USD shows as 0.12 and 0.135 as
0.14; 2.5 JPY as 2 and 3.5 as 4; 1.0005 KWD as 1.000 and 1.0015 as 1.002. The
mode does not bias a column of rounded figures up or down. Display returns a value
to show, never a `Money`: a shown figure is not computed with again. Three
half-cents summed at full precision show as 0.02 USD; rounded first, each would
show as 0.00. A zero is shown as plain zero: -0.001 USD shows as 0.00, never
-0.00, while an amount that does not round to zero keeps its sign.

### 11.4 Currencies

Two amounts in different currencies never add, subtract or compare
(`currency_mismatch`, core's code); `sum()` over `Money` is refused rather than
coerced, and `Money.total(amounts, currency)` sums amounts that are all in one
currency. An amount changes currency only by a conversion that records its rate
(section 12). The base and the reporting currency of a normalization are each a
code an amount may be reported in: a retired code or one with no minor unit is
`currency_retired`, an unknown one `currency_unknown`, for exactly the codes
`mythos_core.exposure_receipt` refuses (a test runs every code in the table
through both).

### 11.5 Refusal codes

`engine/money.py`'s `REFUSALS`, raised as `MoneyRefused` by the engine and as
`EconomicsRefused` by the observation models. A code E0's governance rules also
publish keeps its meaning.

| Code | Refused |
|---|---|
| `not_decimal` | an amount, rate, index value or factor that is not a `Decimal` (in a snapshot, a JSON number rather than a decimal string) |
| `not_finite` | NaN or Infinity |
| `out_of_range` | a result too large or too small to hold at 60 digits |
| `currency_unknown` | a code the table does not hold |
| `currency_retired` | a retired code, or one with no minor unit, as a base or reporting currency; a code with no minor unit as any amount |
| `currency_mismatch` | two currencies added, subtracted or compared; an amount indexed by another currency's series; a cost index that is not the base currency's |
| `rate_not_positive` | a zero or negative exchange rate |
| `rate_type_unrecognised` | a rate type other than `reference`, `mid`, `bid` and `ask` |
| `pair_malformed` | an exchange rate whose base and quote are one code |
| `index_value_not_positive` | a zero or negative index value |
| `index_series_mismatch` | a series with two geographies, categories or bases, or a selector naming the wrong ones |
| `period_malformed` | a period that is not `YYYY-MM` |
| `date_malformed` | a date that is a datetime or text, an instant without a time zone |
| `date_inversion` | an event after its valuation date; indexing from a later date to an earlier; an index value published before its period ended (a month's value is known on its last day at the earliest) |
| `observation_duplicate` | a second rate for one provider, rate type, pair and date, or a second value for one series, period and vintage |
| `snapshot_hash_malformed` | a snapshot hash not `sha256:` and 64 lowercase hex |
| `snapshot_hash_mismatch` | an FX observation whose snapshot hash is not its source version's |
| `snapshot_malformed` | a snapshot document that breaks its schema (section 13) |
| `required_field_blank` | a blank provider, series id, geography or category |
| `policy_invalid` | a policy naming a rule, rate type, provider or limit the engine does not have |
| `value_precision` | a value its database column cannot hold exactly (section 13) |

## 12. FX, cost indices and normalization

Phase E1, `engine/fx.py`, `engine/cost_index.py` and `engine/normalization.py`.
Every function returns its value AND its provenance, or an explicit
`unavailable`; none returns a bare number.

### 12.1 FX observations

An observation (`fx.FXRate`, stored as `FXObservation`) is quoted
`1 base = rate quote`: an EUR/USD rate of 1.0850 means one euro buys 1.0850
dollars. It carries its rate type -- `reference` (an official fixing: an
informational average, not a price anyone dealt at), `mid`, `bid` or `ask` -- its
provider, when it was observed, the date it is the rate for, and the hash of the
snapshot it was read from. A rate is a positive `Decimal`.

### 12.2 The conversion policy

`fx.convert(amount, to, on, book, policy)` changes an amount's currency on a
date. `fx.FXPolicy`:

| Field | Default | Rule |
|---|---|---|
| `providers` | (required) | tried in order, strongest first: a tenant-required provider, an official reference provider, a licensed market fallback (section 19 of the owner's specification). None with a rate: `unavailable` |
| `rate_types` | `reference`, `mid` | within each provider, the rate types accepted, in order |
| `weekend_holiday_rule` | `last_official_rate` | on a day the provider does not publish (Saturday, Sunday, or a holiday in its calendar), the last official rate: its last publication day's, at most 31 days back (`fx.MAX_NON_PUBLICATION_RUN`; further is `rate_missing`). `none` turns the rule off |
| `missing_rate` | `unavailable` | a day the provider publishes on with no rate is missing: `unavailable`, or with `interpolate`, an estimate |
| `max_interpolation_gap_days` | 7 | an estimate's two observations are no further apart |
| `freshness_days` | 4 | a rate older than this for the day it is used for is flagged stale |

- **Reversed quotes.** A rate quoted the other way round (USD to EUR read from an
  EUR/USD observation) is inverted. The step records `inverted`, the rate as
  quoted, and the factor applied. A pair quoted both ways uses the direct quote.
- **Weekends and holidays.** The step records the rule `last_official_rate`, the
  date asked for and the date of the rate used. Easter Monday walks back over
  Easter Sunday, Saturday and Good Friday to Maundy Thursday when the provider's
  calendar lists the two holidays.
- **A missing rate is unavailable.** A day the provider publishes on with no rate
  is never filled from the day before (that is the weekend rule, and it is not a
  weekend), and is never interpolated unless the policy says `interpolate`. Then
  the rate is interpolated linearly between the observations either side, by
  calendar day, the step is an estimate (`estimate: true`, rule
  `linear_interpolation`, both observations and the weight recorded) and it
  carries a confidence downgrade, `estimated_rate`. Nothing is extrapolated past
  the last observation.
- **Stale.** A rate whose age (days between the day asked for and the furthest
  observation used) exceeds `freshness_days` is flagged stale, and carries the
  downgrade `stale_rate`. Any step may be the stale or estimated one -- the
  event-date step or the valuation-date step -- and the normalization's
  `estimate`, `stale` and downgrades read every step.
- **Same currency.** No conversion: the rule `same_currency`, factor 1.
- **Round trip.** Through one rate, USD to EUR and back returns the amount to
  within 1E-50, relative (`fx.ROUND_TRIP_TOLERANCE`), and exactly at display.

The rules a step records are `same_currency`, `exact`, `last_official_rate` and
`linear_interpolation`.

### 12.3 Cost indices

An index value (`cost_index.IndexPoint`, stored as `CostIndexObservation`) is one
published value of one series for one calendar month, in one vintage: series id,
geography, category, base, period (`YYYY-MM`), value, vintage date and snapshot
hash. A series is one geography, one category and one base: the base
(`2020-03=100`) is what its values are expressed relative to, and a book or a
source whose series mixes bases is refused (`index_series_mismatch`), so a
ratio's two values always share one. A series rebased by its publisher is a new
series; dividing a value on the new base by one on the old would read a rebase as
inflation or deflation. An `IndexSelector` names the series, its geography,
category and base, and the currency its prices are in.

`cost_index.index(amount, from_date, to_date, book, selector)` multiplies an amount
by the series' value for `to_date`'s month over its value for `from_date`'s month:
the ratio is computed once, at 60 significant digits, recorded, and the output is
the input times that recorded ratio, so each step of the chain reproduces from
what it lists (an FX step likewise: input times factor).
An amount in another currency than the series' is refused (`currency_mismatch`).
Each month's value is the latest vintage published on or before the as-of date
(the valuation date), and the step records which; nothing published after it is
read. A month's value is published no earlier than the month's last day: a vintage
dated inside its own month is refused (`date_inversion`), so no valuation reads
prices from its own future. The valuation month's value is therefore available
only from its last day; before that, a policy that allows a lag reads the latest
published month, flagged stale. The event month's value is that
month's or `unavailable`. The valuation month's may be the latest published month
within `index_max_lag_months` of it (default 0): the rule is then
`latest_published_period` rather than `exact_period`, the lag is recorded, and the
step is flagged stale with the downgrade `stale_index`. Nothing is interpolated.

### 12.4 The normalization order

`normalization.normalize(native, event_date, valuation_date, policy, fx_book,
index_book)` runs the four steps of section 3, in one fixed order
(`normalization.ORDER`):

1. the native amount, as recorded;
2. `event_fx`: event-date FX into the base currency;
3. `cost_index`: the base currency's cost index, event month to valuation month;
4. `valuation_fx`: valuation-date FX into the reporting currency.

A `NormalizationPolicy` names the base and reporting currencies (each reportable),
the `FXPolicy`, the base currency's `IndexSelector` (another currency's is
`currency_mismatch`) and the index lag.

Worked, on the synthetic snapshot: EUR 1,000.00 on 2020-03-02, base USD, reported
in EUR on 2026-09-30. 1,000 x 1.1000 = USD 1,100 at the event date's rate;
x 125.000 / 100.000 (September 2026's value, published on 2026-09-30, the last
day of the month and the valuation date) = USD 1,375 at the valuation date's
prices; / 1.0500 (an EUR/USD rate, inverted) = EUR 1,309.52.

Swapping the steps gives a different, wrong answer. Indexing first applies the
base currency's inflation to an amount in another currency and then prices a
historical cost at the valuation date's exchange rate: EUR 1,000 x 1.25 x 1.05 /
1.05 = EUR 1,250.00. The engine never does it: the index step refuses an amount
that is not in the series' currency. `tests/test_economics_money.py` computes both
and shows they differ.

### 12.5 Unavailable, estimates and downgrades

A normalization is `normalized` or `unavailable`. Unavailable names the step that
had nothing to go on, its reason, and what it looked for, and carries the steps
done before it; its value is none, never a guess.

| Reason | Meaning |
|---|---|
| `rate_missing` | no provider in the policy has a rate for the day (or its last official rate), and no estimate is allowed or possible |
| `index_missing` | no value of the series for the month, in any vintage published by the as-of date, within the lag allowed |
| `index_primary_unset` | several sources publish the series, the policy's providers name none of them, and they disagree by more than the tolerance: no source is chosen between them (section 12.8) |

| Downgrade | When |
|---|---|
| `estimated_rate` | a rate was interpolated because the policy allowed it |
| `stale_rate` | a rate was older than the freshness limit |
| `stale_index` | the valuation month's index was not published, and an earlier month was used |
| `source_disagreement` | another usable source quotes a rate or an index value the normalization read more than the tolerance away from it (section 12.8) |
| `primary_unavailable` | the policy's first provider had no usable rate (or index value), and a later provider's was used (section 12.8) |

Each downgrade lowers a scenario's confidence grade one step
(`Normalization.graded`, `confidence.downgraded`): A to B, B to C, C to D, never
below D; `Unknown` stays `Unknown`. `source_disagreement` and `primary_unavailable`
count once for a whole normalization, however many of its steps carry them (section
12.8). The original native amount and currency are
never overwritten: the result holds the very `Money` it was given, and the first
step's input is that object.

### 12.6 The provenance chain

`Normalization.as_dict()` is the record. Every value in it is a string, a bool, an
integer, null, a list or an object: no float. Decimals are written in one spelling
(plain notation, no exponent, no trailing zeros), so a rate read from the snapshot
and the same rate read back from its column are written alike. Abridged:

```json
{"status": "normalized",
 "native": {"amount": "1000", "currency": "EUR"},
 "event_date": "2020-03-02", "valuation_date": "2026-09-30",
 "base_currency": "USD", "reporting_currency": "EUR",
 "order": ["event_fx", "cost_index", "valuation_fx"],
 "value": {"amount": "1309.52380952380952380952380952380952380952380952380952380952", "currency": "EUR"},
 "display": "1309.52 EUR",
 "arithmetic": "Decimal, 60 significant digits, ROUND_HALF_EVEN",
 "display_rounding": "ROUND_HALF_EVEN to the reporting currency's minor unit, for display only",
 "estimate": false, "stale": false, "confidence_downgrades": [], "conflicts": [], "primary_unavailable": [],
 "unavailable": null,
 "policy": {"base_currency": "USD", "reporting_currency": "EUR", "fx": {"...": "..."}, "index": {"...": "..."}},
 "chain": [
  {"step": "event_fx", "from": "EUR", "to": "USD", "requested_date": "2020-03-02",
   "rule": "exact", "provider": "SYNTHETIC-REF", "rate_type": "reference", "direction": "direct",
   "rate_date": "2020-03-02", "quoted_rate": "1.1", "factor": "1.1", "interpolation_weight": null,
   "age_days": 0, "stale": false, "estimate": false, "downgrades": [],
   "observations": [{"provider": "SYNTHETIC-REF", "base": "EUR", "quote": "USD", "rate": "1.1",
                     "rate_type": "reference", "effective_date": "2020-03-02",
                     "observed_at": "2020-03-02T15:00:00+00:00",
                     "source_snapshot_hash": "sha256:e719...8b90f",
                     "source_key": "synthetic-fx-and-cost-index", "source_version": 1}],
   "input": {"amount": "1000", "currency": "EUR"}, "output": {"amount": "1100", "currency": "USD"}},
  {"step": "cost_index", "series_id": "SYN-CPI-US", "geography": "US", "category": "...", "currency": "USD",
   "from_date": "2020-03-02", "to_date": "2026-09-30", "from_period": "2020-03", "to_period": "2026-09",
   "period_used": "2026-09", "as_of": "2026-09-30", "rule": "exact_period", "lag_months": 0,
   "ratio": "1.25", "stale": false, "estimate": false, "downgrades": [],
   "observations": [{"series_id": "SYN-CPI-US", "period": "2020-03", "value": "100", "vintage_date": "2020-04-10",
                     "source_snapshot_hash": "sha256:e719...8b90f", "...": "..."},
                    {"series_id": "SYN-CPI-US", "period": "2026-09", "value": "125", "vintage_date": "2026-09-30",
                     "...": "..."}],
   "input": {"amount": "1100", "currency": "USD"}, "output": {"amount": "1375", "currency": "USD"}},
  {"step": "valuation_fx", "from": "USD", "to": "EUR", "rule": "exact", "direction": "inverted",
   "quoted_rate": "1.05", "factor": "0.952380952380952380952380952380952380952380952380952380952381",
   "...": "..."}]}
```

Each step's output is the next step's input, and the last step's output is the
value. Every rate and index used is in the chain with its provider (or series),
date, rate type (or vintage), snapshot hash and source version; a rate or index a
raised version read from the version its snapshot was registered as also names that
version, as `observations_version` (section 6.1).

### 12.7 Limitations of E1

- **No triangulation.** A pair with no rate either way (EUR to JPY, with only
  EUR/USD and USD/JPY in the book) is unavailable; it is never crossed through a
  third currency.
- **No holiday calendar is stored.** A provider's holidays are read from the
  snapshot file (`calendars`), and no model holds them yet: a book built from the
  database without them treats a holiday as a publication day, so a rate missing
  on it is unavailable (the safe direction: never filled in).
- **Source disagreement** was not compared in E1; MVP step 12 compares it
  (section 12.8).
- **Executable rates are not modelled.** Bid and ask are rate types a policy may
  ask for; nothing chooses the side of a trade.
- **Monthly indices only.** A series is a value per calendar month; an index is
  never interpolated within or between months.
- **The rounding mode is the engine's.** `ROUND_HALF_EVEN` for display; a customer
  whose books round half up sees a cent's difference on an exact tie.
- **Unit checks are by currency and series.** A cost index is tied to the
  currency its policy says it prices; nothing checks that a geography uses that
  currency.

### 12.8 The primary source, and sources that disagree (MVP step 12)

The lead's decision for step 12 (13 Oct 2026; the owner's specification, section 27:
"engine should surface conflict, not silently select favorable data"), with the
refinements of the same day: the primary is the policy's, the record carries the
disagreement, and a fallback past the primary is never silent.

**The primary.** A conversion's PRIMARY is the first provider in the policy's
`providers` that has a usable rate for the day (section 12.2's order, unchanged). It is
never chosen by value, and nothing else configures it: no source registry field names
one. With an empty `providers` list there is nothing to normalize: the policy is
refused (`policy_invalid`, section 12.2), as it always was.

**Usable.** A normalization for a deployment (`normalization_service.normalize_for`)
reads only the versions a run of that deployment may use on its valuation date: for
each source key, platform-wide and the deployment's own, the version section 29.5
names (`feeds.used_version`: the newest that passes the production gate for the
deployment, superseded by no raise of the same payload, and covering the date). A
version the gate refuses, or one that does not cover the date, is not in the books,
so a provider that has only such a version has no usable rate. Another deployment's
versions are never read.

**A fallback is never silent** (the section 28 audit, T8). Where the policy's first
provider has no usable rate -- an outage, a source the gate refuses or that does not
cover the date, a pair it never quotes, or a day it has no rate for -- and a later
provider's rate is used, the step names both (`configured_primary` and `provider`),
the record lists the step under `primary_unavailable` (`step`, `primary`, `used`), and
the record carries the downgrade `primary_unavailable`.

**Disagreement.** The rate a conversion used is compared with every other provider's
in the books for the same pair on the same date -- the policy's other providers in its
order, then any other in name order; within each, the first rate type the policy
accepts that it has for that day; a rate quoted the other way round is inverted into
the pair's direction first. Where one differs from it by MORE than the tolerance,
relative to the rate used (the primary's), the two disagree:

| Kind | Tolerance (`DISAGREEMENT_TOLERANCE`) |
|---|---|
| FX, the same pair and date | 0.5% (`engine/fx.py`) |
| a cost index, the same series and period | 1.0% (`engine/cost_index.py`) |

At or under the tolerance nothing is flagged. Only an observed rate is compared: an
interpolated estimate (section 12.2) is a rate no source quoted, and is not.

**What a disagreement does.** The primary's rate is used, never the other, and never
the one that would state the smaller figure. The step lists the conflict, and the
record lists every step's (`conflicts`), each with:

| Field | Holds |
|---|---|
| `kind`, `step` | `fx` or `cost_index`, and the step of section 12.4 |
| `pair`, `date` | FX: the pair as the primary quotes it (`EUR/USD`) and the rate's date |
| `series`, `base`, `period` | a cost index: the series, its base and the month |
| `primary`, `primary_provider`, `primary_value` | the source used: its registry key (or, in a book built without one, its provider), its provider and its value as it quotes it |
| `secondary`, `secondary_provider`, `secondary_value` | the other source, and its value in the pair's direction (`secondary_quoted` holds it as quoted) |
| `relative_difference`, `tolerance` | `abs(secondary - primary) / primary`, at 60 significant digits, never relative to the other; and the tolerance it exceeds |

The record carries the downgrade `source_disagreement`. `source_disagreement` and
`primary_unavailable` each lower a normalization ONE grade step however many of its
steps carry them (`Normalization.confidence_downgrades` lists each once); the other
downgrades of section 12.5 count as they always did.

**A cost index.** A book may hold one series from several providers; a step reads both
its values from ONE of them. The order is the policy's: the providers its `providers`
names, in its order, then the others in name order. The first it names that holds the
series is the index's primary, and where it cannot give both values and another
provider's are used, the step carries `primary_unavailable`. Each other provider's
value for a month the step read is compared with the one used, at 1.0%. Where the
policy names none of the providers holding the series, there is no primary: if they
agree within the tolerance, the first by name is read (which one is immaterial), and if
they disagree, none is chosen between them and the step is unavailable,
`index_primary_unset`. An index value now names its provider (`provider`, from its
source version).

**Worked example.** GBP 265,000 on 30 April 2026, in USD that
day, the BOE quoting GBP/USD 1.3480 and H.10 1.3610, both usable:

| Policy's providers | Used | Figure | Conflict | Downgrades |
|---|---|---|---|---|
| BOE, FRB-H10 | the BOE's 1.3480 | 357220.00 USD | H.10 1.3610, 0.013 / 1.3480 = 0.00964391... | `source_disagreement` |
| BOE, FRB-H10, H.10 at 1.354740 | the BOE's 1.3480 | 357220.00 USD | none: exactly 0.5% | none |
| FRB-H10, BOE | H.10's 1.3610 | 360665.00 USD | the BOE 1.3480, 0.013 / 1.3610 | `source_disagreement` |
| BOE, FRB-H10, the BOE with no usable rate | H.10's 1.3610 | 360665.00 USD | none | `primary_unavailable` |

The third row is the favourable secondary: the BOE's rate would state the smaller
figure, and it is not used.

**Where it shows.** Since section 36 a build normalizes the figures its run reads through
`normalization_service.normalize_for`, so a run's record of each figure carries its
conflicts and fallbacks into the report's currency bridge, and its downgrades lower each
line of the card that reads the figure (section 36.5). The data-health route reads no
normalization.

**Decisions this step takes, which the owner may change:**

1. **Compared with every usable source.** A rate is compared with every other
   provider in the books, not only those the policy names, so a policy that leaves a
   provider out cannot hide its disagreement. Alternative: the policy's providers
   only.
2. **The index's order is the policy's `providers`.** The one ordered list a policy
   has orders the index's sources too, and unnamed index providers follow by name.
   Alternative: a list of the index's own on its selector.
3. **A pair the primary never quotes is a fallback.** `primary_unavailable` fires
   whenever the first provider has no usable rate, a pair it never quotes included:
   telling an outage from a pair it does not publish would need what the books do not
   hold once a version is left out. Alternative: order the providers per pair.


### 12.9 The normalization route (MVP step 12)

`GET /api/assurance/deployments/<uuid>/economics/normalization/?<query>`
(`deployment-economics-normalization`), from `assurance/economics/health_api.py`, mounted
with the data-health route (section 29.7) in its guard. It answers ONE amount, recorded on
its event date, normalized for a run of the deployment as of its valuation date: the
record `normalization_service.normalize_for` makes (section 12.8) over the source versions
a run of that deployment may use on that date, platform-wide and its own, never another
deployment's. It is how a reader asks the engine for a normalization without a run.

**The query** is read strictly, as the read routes the dashboard needs read theirs
(section 30): only the keys named, each once (`field_unrecognised`, `field_malformed`),
every required one present (`field_missing`); each 400.

| Key | Holds | Required |
|---|---|---|
| `amount`, `currency` | the native amount, a decimal string in the one spelling (section 11), and its currency | yes |
| `event_date`, `valuation_date` | `YYYY-MM-DD`; the event is not after the valuation (`date_inversion`) | yes |
| `base_currency`, `reporting_currency` | the currency the index is applied in, and the one reported (section 12.4) | yes |
| `providers` | the FX policy's providers, comma-separated, in order: the first with a usable rate is the primary (section 12.8) | yes |
| `index_series_id`, `index_geography`, `index_category`, `index_base` | the base currency's cost index (section 12.3); its currency is the base currency | yes |
| `rate_types` | the rate types accepted, comma-separated, in order (`FXPolicy`'s default otherwise) | no |
| `weekend_holiday_rule`, `missing_rate` | the policy's rules (section 12.2) | no |
| `max_interpolation_gap_days`, `freshness_days`, `index_max_lag_months` | whole numbers in ASCII digits, no sign and no leading zero, at most four | no |

The required keys are `health_api.NORMALIZATION_REQUIRED`, the others
`health_api.NORMALIZATION_OPTIONAL`. A query the engine refuses -- an amount not in the
one spelling (`not_decimal`), a currency it does not know, a policy it does not hold to
(`policy_invalid`), an event after its valuation date -- is 400 with the engine's own
code (`MoneyRefused`).

**The answer** is `{"deployment": <uuid>, "normalization": <record>}`, the record of
section 12.6 with its `conflicts`, its `primary_unavailable` steps and its
`confidence_downgrades` (section 12.8), as canonical JSON (sorted keys, no whitespace,
UTF-8): the same stored rows give the same bytes, fired twice. A normalization the books
cannot make is `unavailable`, with its reason (`rate_missing`, `index_primary_unset`,
...), and that record is the answer, 200: never a number the policy did not allow. Every
answer carries `Cache-Control: no-store`. While economics cannot read its currency table
the route is 503 and computes nothing.

**Access and safety** are the data-health route's: a signed-in account (401 otherwise),
a deployment the caller cannot see is 404 whether or not it exists, and every role reads.
It writes nothing, holds no lock and no transaction, is in `safety.stops.NOT_STOPS`, and
a Stop is answered while it is held open mid-read
(`tests/test_economics_normalization_route.py`). Its views import the normalization
service, the feed module and the engine only when called, so a fault in any of them
leaves this route answering an error and every other route, and every stop, standing
(`tests/economics_fault_cases.py`, `feeds` and `core`).

## 13. Observation data and the synthetic snapshot

Phase E1 reads no feed. Every rate and index value comes from a committed snapshot
file, and a snapshot's identity is `sha256:` and the SHA-256 of its bytes: every
observation read from it carries that hash, and the `FinancialSource` version it
is registered as records it. An edit to a snapshot is a new hash, so a new source
version.

`assurance/economics/snapshots/synthetic-fx-and-cost-index-v1.json` is the one
committed snapshot. It is SYNTHETIC TEST DATA: not real exchange rates and not a
real price index. Every number in it was made up for tests, and none is a source
for a customer figure. It says so in its `label`, in its source's `dataset`, in
its providers' names (`SYNTHETIC-REF`, a reference publisher; `SYNTHETIC-MKT`, a
market with bid, mid and ask) and in its series' category. Its hash is
`sha256:e719dc303cf8eb9e2c72bc80d0261ddf4fdac810d59ebcb5472f09075c48b90f`, pinned
by `tests/test_economics_money.py` and `tests/test_economics_records.py`, and it is
registered as a `FinancialSource` (`source_key` `synthetic-fx-and-cost-index`,
platform-wide) with licence class `open` and trust tier `unverified`: the data is
Mythos's own to redistribute, and made-up numbers are never trusted above
unverified (the snapshot parser refuses a synthetic snapshot that claims more).

It holds 18 FX observations (EUR/USD, USD/JPY and USD/KWD on dates around
2020-03-02, Easter 2020 and 2026-09-30, a missing EUR/USD Wednesday on
2020-03-04, a missing USD/JPY day on 2026-09-30 between its neighbours, and the
market's rates), a calendar with SYNTHETIC-REF's two Easter holidays, and 7 index
values on the base `2020-03=100` (`SYN-CPI-US`, with a revised vintage for
2026-09 published after the valuation date, and `SYN-HICP-EA`). Every index
vintage is dated no earlier than the last day of its month.

The document (schema `mythos.economics.observation-snapshot/v1`, `engine/snapshot.py`)
has exactly `schema`, `label`, `synthetic`, `source`, `calendars`, `fx` and
`cost_index`. Every rate and value is a decimal string in one spelling,
`-?[0-9]+(\.[0-9]+)?`: a JSON number is refused (`not_decimal`), because a reader
that parses it as a float has already changed it, and so is a string `Decimal()`
alone would read -- underscores, surrounding whitespace, an exponent, a plus sign,
`NaN`, digits of another script. `Money.parse` reads the same spelling. A key that
appears twice in one object (two readers could keep different ones under one
hash), a bare `NaN` or `Infinity`, and any other broken document are
`snapshot_malformed`.

`snapshots.register_snapshot(path)` writes, in one transaction, the source version
and every observation, each through its model's checks; a file already registered
under its hash is returned, not written again. A file stating trust tier
`authoritative` is refused before anything is written (`second_person_required`):
that tier is recorded only by a second admin's approval of a raise (section 6.1).
A file that is not synthetic earns no licence or trust it states (section 35.2): it
is registered at the licence class of its source key's line in the feed registry
(`unreviewed` for a key the registry does not hold) and at `unverified`, whatever the
file says. Each observation row records the digest of its own stored fields, and the
version the digest of its rows; a row rewritten, added or removed past the ORM
demotes the version (`snapshot_rows_mismatch`, section 35.3).
`snapshots.fx_book(sources, deployment=...)` and `snapshots.index_book(sources,
deployment=...)` read stored observations back into the engine for a run of that
deployment: every source must be platform-wide or the deployment's own, as stored
(`None` is a run for no deployment: platform-wide only), and any other is refused
(`cross_tenant_reference`). Each source version's rows are those of the earliest
version of the same tenant, key and snapshot hash, so a raised version reads the
rows its snapshot was registered with (section 6.1). A test shows the normalization
from the rows equals the one from the file.

Django keeps a decimal on SQLite, this service's database, as a float rounded to
15 significant digits. So every decimal column holds at most 15 digits -- a rate
up to 999,999.999999999 (9 after the point), an index value up to
999,999,999.999999 (6 after the point) -- and a value a column cannot hold
exactly is refused (`value_precision`), never rounded to fit. The engine itself
has no such limit.

**Kept out of production.** The synthetic snapshot is licensed `open`, a reviewed
class, so a licence-only gate would have let a production run read it. It is
registered with `FinancialSource.synthetic` set from its own `synthetic` flag, and
a synthetic source is refused by `check_usable_for_production` and left out of
`usable_for_production` whatever its licence (`synthetic_source`), and is never
trusted above `unverified` (refused on save, and the check constraint
`ck_econ_source_synthetic_unverified`). Whether a production run should also
refuse every `unverified` source, synthetic or not, was the owner's decision: on 12
Oct 2026, before the first customer run, the owner decided it does
(`source_unverified`, sections 6 and 7).

## 14. Parameters and units

The scenario engine (MVP step 4), `engine/parameters.py`. Pure: no Django, no
database. A parameter is one named input to a loss formula
(`parameters.Parameter`):

| Field | Rule |
|---|---|
| `name` | not blank |
| `unit` | one of the units below (`unit_unrecognised`) |
| `source_type` | one of the eight source types of section 4.2 (`source_type_unrecognised`) |
| `low`, `base`, `high` | `low <= base <= high` (`range_inverted`); a value known exactly gives the same figure three times |
| `evidence_ref` | what the figure rests on, never blank (`evidence_ref_missing`): a questionnaire answer, an evidence id, a benchmark's citation, the person who estimated it |
| `effective_date` | the date the value holds from |
| `fresh_until` | where the source says, the last date it may be read as current; before `effective_date` is `date_inversion` |
| `parameter_id` | the stored row's id (a `FinancialParameter`'s uuid), so a component cites the very row it read |

A value is a `Decimal` only (`not_decimal`: a float or an int is refused),
finite (`not_finite`), never negative (`negative_value`: no benefit model exists
yet, so nothing reduces a loss below zero), a ratio is a fraction from 0 to 1
(`ratio_out_of_range`), and a value has at most 30 digits before its point and 20
after it as written (`value_too_long`): fifty in all, inside the 60 significant
digits of section 11, so a sum of values is exact. A longer value is refused,
never rounded, truncated, read as zero or carried into an overflow.

| Unit | Holds |
|---|---|
| `money` | an amount, in the parameter's currency |
| `money_per_unit` | an amount per one thing: per event, transaction, record, customer, notice, vendor or asset (the name and evidence say which) |
| `money_per_hour` | an amount per hour: a loaded labor rate, revenue or margin per hour |
| `money_per_year` | an amount per year: annual revenue, an annual license, a yearly premium increase |
| `count` | a number of things, possibly an expected, fractional number |
| `count_per_day` | a number of things per day |
| `ratio` | a fraction from 0 to 1 |
| `hours`, `days`, `years` | a duration |

A money unit holds three `Money` in one currency (`currency_mismatch`
otherwise); a quantity unit holds three `Decimal`. A `Money` given for a
quantity, or a `Decimal` for money, is `unit_mismatch`, and so is a parameter
bound to a formula input, or written to a parameter-set variable, that takes
another unit. Nothing converts one unit into another: hours are never read as
days, and an amount is normalized into the event's currency (section 12) before a
formula reads it.

A run is made as of a date. A parameter that holds only from after it is
`date_inversion`; one past its `fresh_until` is used and flagged stale on the
component that read it (`stale_inputs`).

The scenario engine's own refusal codes are `parameters.REFUSALS`, raised as
`ParameterRefused`, which is a `MoneyRefused`, so one `except` catches every
refusal of the engine; a code the money engine already publishes (section 11.5)
is raised as that engine's, with its meaning, and is never published twice.

| Code | Refused |
|---|---|
| `unit_unrecognised` | a unit that is not one of the engine's |
| `unit_mismatch` | a parameter of another unit than its formula input or parameter-set variable takes; a money unit holding a quantity or the reverse; a currency on a quantity |
| `source_type_unrecognised` | a source type that is not one of the eight |
| `evidence_ref_missing` | a parameter that names no evidence |
| `negative_value` | a negative count, duration, ratio or amount |
| `ratio_out_of_range` | a ratio above 1 |
| `money_test_not_a_frequency` | the evidence of a money test (section 52) under any other name than `success_rate` or `ai_spending_cap`, or as more than an `EXPERT_ESTIMATE` |
| `starting_value_is_no_evidence` | a starting value (section 61) stated as anything but an `INDUSTRY_BENCHMARK` |
| `value_too_long` | a value with more than 30 digits before its point or 20 after it, as written: refused, never rounded, truncated or read as zero |
| `range_inverted` | a low above its base, or a base above its high |
| `duplicate_id` | two parameters under one name or one id, two components of one id in an event, two events of one key in a scenario, a family excluded twice (a key twice in one JSON object is refused by the API's parser, 400, naming this code) |
| `formula_unknown` | a formula id and version the catalogue does not hold |
| `formula_not_for_family` | a formula asked for a family it does not compute |
| `input_unrecognised` | a parameter bound to an input the formula does not take |
| `loss_family_unrecognised` | a component family that is not one of the fifteen or `market_value`; a sublimit or exclusion of anything but a cash family |
| `insurance_applied_twice` | insurance applied to a loss already net of it, or to a component not marked gross |
| `market_value_in_cash` | a market-value component added to cash loss |
| `field_unrecognised` | a parameter-set field or variable the schema does not hold |
| `field_missing` | a parameter-set field the schema requires and does not find |
| `field_malformed` | a field of the wrong form: not an object, not a list, text longer than its column |
| `set_key_malformed` | a parameter set's key that is not 1 to 100 of `a-z`, `0-9`, `-` and `_`, starting with a letter or digit |
| `parent_required` | a financial parameter without exactly one parent |
| `parameter_set_sealed` | a parameter added to a recorded parameter-set version |
| `parameter_not_found` | a component citing a parameter that is not recorded |
| `observed_source_not_observable` | a parameter-set money entry (a variable in a money unit, or an insurance sublimit) stated as `MYTHOS_OBSERVED`: an assessment observes a rate, a count or a duration, never a money amount (also the builder's code for an effect's attribute, section 24.2) |

The industry packs' six codes, `parameters.REFUSALS` too, are in section 37.11's table.

## 15. The formula catalogue

`engine/formulas.py`. Each formula is a named function in plain explicit form,
with a formula id and a version, recorded with every result it gives
(`formulas.CATALOGUE`, keyed by id and version). A changed formula is a new
version; an old version stays, so a recorded result is recomputed exactly.

Every input says which way it moves the loss. `increases`: a higher value never
lowers the loss (a count, a duration, a rate, a unit cost, a cap). `decreases`: a
higher value never raises it (a recovery rate: a higher recovery rate lowers
loss). **The low result is computed from the low inputs and the high from the
high inputs, in the direction each input moves the loss**: the LOW result reads
each input's low where it increases the loss and its high where it decreases it;
the HIGH result the other way round; the BASE every base. Every formula is
monotone in every input over the values a parameter may hold, so the low result
is the smallest the ranges allow and the high the largest.

In the table, `+` is `increases` and `-` is `decreases`.

| Formula | Version | Expression | Inputs (unit, direction) | Families |
|---|---|---|---|---|
| `repeat_loss` | 1 | `repeat_count x loss_per_event x (1 - recovery_rate)` | `repeat_count` (count, +); `loss_per_event` (money_per_unit, +); `recovery_rate` (ratio, -) | `direct_financial` |
| `repeat_in_window` | 1 | `transactions_per_day / 24 x window_hours x success_rate x value_per_transaction x (1 - recovery_rate)` | `transactions_per_day` (count_per_day, +); `window_hours` (hours, +); `success_rate` (ratio, +); `value_per_transaction` (money_per_unit, +); `recovery_rate` (ratio, -) | `direct_financial` |
| `interruption` | 1 | `interruption_hours x value_per_hour` | `interruption_hours` (hours, +); `value_per_hour` (money_per_hour, +): revenue or margin, its evidence says which | `business_interruption`, `physical_operational` |
| `fixed_plus_hours` | 1 | `fixed_cost + hourly_rate x hours` | `fixed_cost` (money, +); `hourly_rate` (money_per_hour, +); `hours` (hours, +) | `incident_response`, `recovery`, `legal`, `regulatory_compliance`, `remediation_investment`, `third_party_downstream`, `data_and_ip`, `physical_operational` |
| `per_affected_plus_fixed` | 1 | `affected x unit_cost + fixed_cost` | `affected` (count, +); `unit_cost` (money_per_unit, +); `fixed_cost` (money, +) | `notification`, `customer_restitution`, `third_party_downstream`, `physical_operational`, `recovery` |
| `per_affected` | 1 | `affected x amount_per_affected` | `affected` (count, +); `amount_per_affected` (money_per_unit, +) | `customer_restitution`, `notification`, `third_party_downstream` |
| `support_contacts` | 1 | `affected x contact_rate x handling_hours x loaded_rate` | `affected` (count, +); `contact_rate` (ratio, +); `handling_hours` (hours, +); `loaded_rate` (money_per_hour, +) | `notification`, `customer_restitution` |
| `capped_credit` | 1 | `min(credit_per_hour x breach_hours, contract_cap)` | `credit_per_hour` (money_per_hour, +); `breach_hours` (hours, +); `contract_cap` (money, +) | `contractual` |
| `replacement_share` | 1 | `replacement_cost x share_compromised` | `replacement_cost` (money, +); `share_compromised` (ratio, +) | `data_and_ip` |
| `churned_margin` | 1 | `customers x churn_rate x margin_per_customer_per_year x recovery_years` | `customers` (count, +); `churn_rate` (ratio, +), from `CUSTOMER_PROVIDED` data only; `margin_per_customer_per_year` (money_per_unit, +); `recovery_years` (years, +) | `customer_loss` |
| `premium_increase` | 1 | `premium_increase_per_year x years` | `premium_increase_per_year` (money_per_year, +); `years` (years, +) | `insurance` |
| `lump_sum` | 1 | `amount` | `amount` (money, +): a range given whole by its source, a quote, a benchmark or an estimate | every cash family but `customer_loss` and `insurance` |
| `share_price_reaction` | 1 | `market_capitalisation x price_decline` | `market_capitalisation` (money, +); `price_decline` (ratio, +) | `market_value` only |

The rules every formula keeps. A component is `estimated`, with a low, base and
high, or `unknown`, with none.

- **Money arithmetic only.** A formula multiplies `Money` by `Decimal` factors and
  adds `Money` to `Money` in one currency, at 60 significant digits (section 11).
  Inputs in two currencies are `currency_mismatch`.
- **Units are checked** (section 14).
- **A missing input gives an explicit unknown component, never a zero.** A
  component with an input unbound is `unknown`, with the reason `input_missing`
  and the inputs it lacks, and carries no amount at all. So is one whose input
  rests on a source the formula does not accept, `input_source_not_accepted`:
  customer loss is computed only from the customer's own churn figure (the
  owner's specification, section 31: otherwise Unknown).
- **Every result carries its provenance**: the formula id, version and
  expression, and for each input the parameter it read (its name, id, unit,
  source type, evidence and dates), which of its values the low and the high
  read, and those values. A component is always gross of insurance
  (`insurance_treatment`, `gross`).
- `market_value` is a component family outside the fifteen (section 4.1), computed
  only by `share_price_reaction`, never added to cash loss (section 16).
- The `insurance` family is computed only by `premium_increase`: a lump sum filed
  as insurance could be the deductible, which the insurance step already keeps, and
  would count it twice (`formula_not_for_family`).

The industry packs (E7) add seven formulas to the catalogue, each a product of inputs
that increase the loss: section 37.7.

## 16. Loss events, components and totals

`engine/loss.py`. A loss event (`loss.LossEvent`) is the scenario that creates a
financial consequence, and its components (`formulas.LossComponent`) are the
losses it causes. Section 6 of the owner's specification: findings are clustered
into causal loss events, and duplicate findings never create duplicate loss.

- **One id, one thing.** An event's components have distinct ids, and one
  parameter name or id denotes one parameter across the event (`duplicate_id`): a
  parameter two components read is the same parameter, never two that share a
  name.
- **One currency.** Every component of an event is in the event's currency
  (`currency_mismatch`).
- **Unknown is never zero.** The cash total of an event with an unknown cash
  component is `complete: false`: its figures are the sum of the known components
  only, a floor that reads "at least", and the unknown components are named beside
  it. It is never shown as the event's loss.
- **Market value is never cash.** A `market_value` component is reported on its
  own line, `never_added_to_cash`, and is never added to cash loss or to any
  family's total: the cash total refuses one (`market_value_in_cash`), and no
  insurance policy sees it.
- The event's low is the sum of its components' lows and its high the sum of
  their highs. Each component sits at the end of its own ranges, so a parameter
  two components read in opposite directions widens the event's range; it never
  narrows it.

`loss.assess(event, policy)` gives the gross cash loss, the loss net of
insurance when a policy is given (section 17), and the market-value line, with
every component's provenance. The arithmetic is `Decimal`, 60 significant digits,
`ROUND_HALF_EVEN`, with no seed and no sampling.

## 17. Insurance

`loss.apply_insurance(gross, policy)`. **Insurance is applied once, after the gross
components**, never to a loss already net of it and never to a component not
marked gross (`insurance_applied_twice`). An `InsurancePolicy` holds a
deductible and an aggregate limit (money parameters), per-family sublimits (money
parameters), excluded families, and optionally a waiting period (an hours
parameter), each with its provenance like any other input. Its terms are in one
currency, the loss's (`currency_mismatch`).

At each point, low, base and high:

1. the covered amount of each cash family is the sum of its known components,
   unless the family is excluded, or is `insurance` (a premium rise is the
   policy's own cost, never a loss it pays), or is `business_interruption` while
   the policy has a waiting period (below);
2. a family with a sublimit is covered up to it;
3. the recovery is `min(max(covered - deductible, 0), limit)`;
4. the retained loss is the gross cash loss less the recovery.

Each term moves the retained loss one way (`loss.TERM_DIRECTIONS`), and is read at
the end its direction gives, as a formula's inputs are: the low retained loss
reads the low deductible and the high limit.

| Term | Direction | Low retained loss reads |
|---|---|---|
| `deductible` | `increases` | its low |
| `limit` | `decreases` | its high |
| `sublimit` | `decreases` | its high |
| `waiting_period_hours` | `increases` | its low |

The retained loss is never negative: the recovery is never more than the covered
amount, which is never more than the gross loss. Insurance on an incomplete gross
loss gives a retained floor, still `complete: false`.

A policy with a waiting period does not cover business interruption at all in
this version. The engine does not apportion an outage across the waiting period,
so it takes the side that never understates the retained loss. **A policy that
states no waiting period is read the same way**: unstated is unknown, never zero,
so business interruption is not covered unless the policy states a waiting period
of zero.

**The order of the sublimit and the deductible is not the usual one, and it is
disclosed.** The engine caps each family's covered amount at its sublimit first
and then takes the deductible off the covered total (steps 2 and 3). The usual
policy wording takes the retention off the loss first and caps the payment at the
sublimit. The two differ when a family's loss exceeds its sublimit. Worked: a
notification loss of USD 300,000, a notification sublimit of USD 150,000, a
deductible of USD 100,000 and a limit of USD 1,000,000.

- The engine: covered `min(300,000, 150,000)` = 150,000; recovery
  `min(150,000 - 100,000, 1,000,000)` = 50,000; **retained USD 250,000**.
- The usual reading: `300,000 - 100,000` = 200,000 after the retention; payment
  capped at the sublimit, 150,000; **retained USD 150,000**.

The engine's order never retains less than the usual reading, so it never
understates the retained loss, which is why it is kept for now; it overstates it
by up to the deductible where a sublimit binds. Choosing the usual order is an
owner decision (section 22), and
`test_the_sublimit_is_applied_before_the_deductible_as_disclosed` pins the current
figures so a change is deliberate.

### 17.1 Insurance stated as policies

A parameter-set version may list the customer's policies with the terms their paper holds,
in `insurance_policies`, in place of `insurance_deductible`, `insurance_limit`,
`insurance_waiting_period_hours`, `insurance_sublimits` and `insurance_exclusions`, never
beside them (`insurance_stated_twice`). `engine/insurance_terms.py` holds the form (schema
`mythos.economics.insurance-policies/v1`) and the one rule, `settle`;
`engine/insurance_draws.py` runs that rule over every simulated year. A version that lists
none keeps its document, its digest, and every input and result, to the byte.

| Field | What it states |
|---|---|
| `key`, and `covers` or `above` | the kinds of cost it covers, or the policy it sits above |
| `retention` | what stays with the customer of each loss |
| `yearly_retention` | the first part of the year's covered cost that stays with the customer |
| `yearly_retention_cap` | once the retentions of the year reach it, no further `retention` is taken |
| `shared_cost` | a `share`, and `whose` it is: `customer` or `insurer` |
| `sublimits` | the most of one kind of cost, for each loss |
| `limit`, `yearly_limit` | the most for one loss, and in all for the year; at least one is stated |
| `waiting_period` | hours of downtime that are the customer's own; needed where downtime is covered |
| `defence_cost` | the `kinds` that are the cost of defence, and `uses_up_the_limit`: true, false or `not_known` |
| `excludes` | kinds excluded by name |
| `unclear_ai_exclusion` | the `kinds` a clause on AI may exclude, and its `words` |
| `order` | the steps as the policy writes them, or `not_known` |

Each figure is an entry of section 19.2 without a distribution: one exact figure, or a range
that is an `EXPERT_ESTIMATE` (one draw a simulated year). The figures are in the run's
currency; nothing converts them.

**One loss** is one event at one moment. It goes through the policies as follows.

1. A kind of cost no policy covers, or that its policy excludes by name, stays with the
   customer. The first hours of downtime do too: of a component whose formula is
   proportional to hours `h` (`interruption`, `throughput_loss`, `share_of_spend`), the part
   `min(waiting period, h) / h`; of one that states no hours, all of it, unless the waiting
   period is nought.
2. The policy's steps are taken in the order it writes them. A retention or a limit that is
   divided among kinds of cost is borne by each in proportion to its cost.
3. The yearly maximum is counted last, on what the policy would pay.
4. What the limit of the loss or of the year cuts passes to the policy above, if there is
   one, so that it begins where the one below is used up. The whole cost passes: the lower
   policy's shared cost is not taken from it. Cost above a sub-limit does not pass.

The losses of a year are taken in the order of their time (section 41 where events come at
times of their own); losses of one moment in the scenario's order of events. Without a
frequency each draw is one policy year with one loss of each event, and the record says so.
Every unit of cost goes to one place: a policy paid it, or it stayed for one reason
(`insurance_terms.WHY`). A year whose parts do not add up to its loss is refused.

**What is not known is not guessed.** For an `order` or a defence cost that is `not_known`,
and for an unclear exclusion, the run settles every year both ways. The figure counts the
side that keeps more with the customer on average, and the record holds the other side's
figures and the difference (`open_questions`). The two orders shown are the limit, the
sub-limits, the shared cost, the retentions; and the reverse.

The record's `insurance`, and the report's, hold for each policy what it paid on average and
in a bad year (the worst years by the loss before insurance), how often its yearly maximum
was used up and what it does not state; what stayed with the customer, by reason; and the
open questions. The figures hold by the terms stated. Whether an insurer would pay is not
claimed.

The level of the retained cash (section 26.1) is taken in a base-case year in which each
event comes as often as its frequency's base, rounded up, at least once and at most 50
times. A portfolio leaves such a scenario out by name (`yearly_policy_terms`): it would count
one policy's yearly maximum once for each scenario. The per-event figures of step 4 show no
retained cash under listed policies, since a loss's share depends on the year before it.

Not held: reinstatement of a limit, a yearly sub-limit, a waiting period stated in money,
defence cost that is free of the retention, a policy year that is not the simulated one, and
a policy's cover by event rather than by kind of cost.

| Code | Meaning |
|---|---|
| `insurance_stated_twice` | a version states its insurance as one deductible and limit, or as policies, never both: the same cost would be read under two sets of terms |
| `insurance_policy_twice` | each policy has a key of its own |
| `insurance_cover_missing` | a policy names the kinds of cost it covers, or the policy it sits above, one or the other |
| `insurance_cover_overlaps` | two policies side by side cover the same kind of cost, and it would be paid twice: name it under the one that pays it |
| `insurance_covered_and_excluded` | a kind of cost is covered or excluded, not both; one you are unsure of is an unclear exclusion |
| `insurance_premium_covered` | no policy covers its own premium |
| `insurance_above_unknown` | a policy sits above another one of the list, and never above itself, however long the way |
| `insurance_above_twice` | two policies sit right above the same one, and one cost would be paid twice |
| `insurance_retention_missing` | a policy states its retention, 0 where it has none: what is not known is never nought |
| `insurance_limit_missing` | a policy states a limit of each loss or of the year: what is not known is never without limit |
| `insurance_waiting_period_missing` | a policy that covers downtime states its waiting period in hours, 0 where it has none |
| `insurance_share_unowned` | a shared cost says whose share it is, the customer's or the insurer's |
| `insurance_share_out_of_range` | a shared cost leaves the insurer a part above nought |
| `insurance_order_missing` | the policy states two terms or more and not their order, and the order changes the figure: list the steps as the policy writes them, or say not_known and the report shows both |
| `insurance_order_unrecognised` | an order lists each step the policy states, once, out of retention, yearly_retention, shared_cost, sublimits, limit, or is not_known |
| `insurance_term_unread` | a term names something the policy does not cover or state, and nothing would read it |
| `insurance_range_not_estimated` | a term is one exact figure, or a range that is an EXPERT_ESTIMATE |

## 18. The invariants

The owner's specification, section 27, and the tests that prove each:

| Invariant | Holds by | Proven by (`tests/`) |
|---|---|---|
| `low <= base <= high` for every component, total and retained loss | each input's range is ordered, and every formula is monotone; checked on every evaluation (`InvariantBroken`, a defect, never an input's fault) | `test_economics_scenarios.py`: `test_low_base_high_are_ordered_and_never_negative`, for every formula; `test_retained_loss_is_never_negative` |
| Monotone in every input | each formula is a sum and product of non-negative inputs, `1 - ratio` and `min`; a decreasing input enters only as `1 - ratio` | `test_every_formula_is_monotone_in_every_input` (a deterministic sweep: this repository does not use hypothesis) and `test_widening_one_input_moves_only_the_end_its_direction_says`, for every formula and input; `test_retained_loss_is_monotone_in_every_term_and_every_component` |
| Non-negative | no input may be negative (no benefit model is enabled), and a ratio is at most 1 | the adversarial parameters; the ordering tests check `0 <= low` |
| Seed-free determinism | no randomness, no clock, no set-order dependence | `test_the_same_inputs_give_the_same_result_with_no_seed` (two interpreters, two hash seeds, one digest); `test_no_scenario_module_reads_a_clock_or_a_random_source` |
| A missing input is unknown, never zero | `formulas.evaluate` and `loss.Total` | `test_a_missing_input_gives_unknown_never_zero`, for every formula and input |
| Units and currencies are checked | `Parameter`, `evaluate`, `LossEvent`, `InsurancePolicy` | `test_a_parameter_of_another_unit_is_refused`, `test_money_in_two_currencies_is_refused`, for every formula |
| Insurance once, never a negative retained loss | `apply_insurance` takes a `GrossLoss` only | `test_insurance_is_applied_once`, `test_retained_loss_is_never_negative` |
| Market value never in cash | `cash_total` refuses it; `assess` reports it apart | `test_market_value_is_never_summed_into_cash` |
| The adversarial parameters: NaN, Infinity, a float, negative counts, rates above 1, unit mismatch, date inversion, duplicate ids | section 14 | `test_an_adversarial_parameter_is_refused`, `test_duplicate_ids_are_refused`, `test_a_parameter_from_after_the_runs_date_is_refused_and_a_stale_one_flagged` |

## 19. The customer parameter set and its API

A parameter set is one deployment's answers to the executive questionnaire of the
owner's specification, section 14: customer-specific data, which should dominate
an estimate wherever it exists. It is deployment-scoped and versioned, and each
version records its author. `engine/parameter_set.py` holds the schema, schema
`mythos.economics.parameter-set/v1` (`SCHEMA_VERSION`).

### 19.1 The variables

Thirty variables in nine domains (`parameter_set.VARIABLES`, `parameter_set.Domain`).
Public-market context (ticker, market capitalisation) is not a variable: it is
market value, never a cash input.

| Variable | Domain | Unit | Meaning |
|---|---|---|---|
| `annual_revenue` | `scale` | `money_per_year` | annual revenue |
| `operating_margin` | `scale` | `ratio` | operating margin, as a fraction of revenue |
| `customer_count` | `scale` | `count` | customers |
| `transactions_per_day` | `transactions` | `count_per_day` | transactions per day |
| `average_transaction_value` | `transactions` | `money_per_unit` | average transaction value |
| `maximum_transaction_value` | `transactions` | `money_per_unit` | largest transaction value |
| `recovery_rate` | `transactions` | `ratio` | share of a misdirected amount settled back or recovered |
| `customer_record_count` | `data` | `count` | customer records held |
| `regulated_record_count` | `data` | `count` | health, payment or other regulated records held |
| `retention_days` | `data` | `days` | how long records are retained |
| `revenue_per_hour` | `operations` | `money_per_hour` | revenue of the critical service per hour |
| `margin_per_hour` | `operations` | `money_per_hour` | margin of the critical service per hour |
| `recovery_time_objective_hours` | `operations` | `hours` | recovery time objective (RTO) |
| `security_responder_hourly_rate` | `labor` | `money_per_hour` | loaded hourly rate of an incident responder |
| `engineering_hourly_rate` | `labor` | `money_per_hour` | loaded hourly rate of an engineer |
| `support_agent_hourly_rate` | `labor` | `money_per_hour` | loaded hourly rate of a support or call-center agent |
| `incident_team_size` | `labor` | `count` | people on the incident team |
| `external_counsel_hourly_rate` | `legal` | `money_per_hour` | external counsel's hourly rate |
| `legal_retainer` | `legal` | `money` | external counsel's retainer |
| `notification_unit_cost` | `legal` | `money_per_unit` | cost of notifying one person |
| `notification_fixed_cost` | `legal` | `money` | fixed cost of a notification campaign |
| `critical_vendor_count` | `vendors` | `count` | critical vendors |
| `vendor_exit_cost` | `vendors` | `money_per_unit` | cost of exiting or recovering one critical vendor |
| `vendor_liability_cap` | `vendors` | `money` | contractual cap on a vendor's liability or indemnity |
| `insurance_deductible` | `insurance` | `money` | deductible or self-insured retention |
| `insurance_limit` | `insurance` | `money` | aggregate policy limit |
| `insurance_waiting_period_hours` | `insurance` | `hours` | waiting period before business interruption cover |
| `remediation_engineering_hours` | `remediation` | `hours` | engineering hours a remediation takes |
| `remediation_license_cost_per_year` | `remediation` | `money_per_year` | yearly licensing cost of a remediation |
| `remediation_duration_days` | `remediation` | `days` | days a remediation takes to implement |

Beside them, `insurance_sublimits` (a money entry per cash family, stored as a
parameter named `insurance_sublimit:` and the family) and `insurance_exclusions`
(a list of cash families). A version with a deductible and a limit states an
insurance policy (section 17); without either it states none, and nothing assumes
one. A version may list its policies with their terms instead (`insurance_policies`,
section 17.1).

### 19.2 The document

```json
{"variables": {
   "transactions_per_day": {"unit": "count_per_day", "low": "18000", "base": "18000", "high": "18000",
                            "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "CFO questionnaire 2026-09",
                            "effective_date": "2026-09-30"},
   "legal_retainer": {"unit": "money", "currency": "USD", "low": "50000", "base": "50000", "high": "75000",
                      "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "engagement letter",
                      "effective_date": "2026-07-01", "fresh_until": "2027-06-30"},
   "average_transaction_value": {"unit": "money_per_unit", "currency": "USD",
                                 "low": "20000", "base": "25000", "high": "32000",
                                 "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "payments ledger 2026-Q3",
                                 "effective_date": "2026-09-30",
                                 "distribution": {"id": "lognormal", "version": 1,
                                                  "params": {"mu": "10.1266", "sigma": "0.15"}}}},
 "insurance_sublimits": {"notification": {"unit": "money", "currency": "USD", "low": "150000", "...": "..."}},
 "insurance_exclusions": ["regulatory_compliance"],
 "frequency": {"unit": "count", "low": "1", "base": "2", "high": "4",
               "source_type": "INDUSTRY_BENCHMARK", "evidence_ref": "industry loss data, 2021-2025",
               "effective_date": "2026-09-30",
               "distribution": {"id": "poisson", "version": 1, "params": {"rate": "2"}}}}
```

A version may also name the industry pack it answers and state that pack's inputs
(`pack`, `pack_inputs`: section 37.2); one that names none is the banking pack's, and its
canonical document is the one it had.

Every entry, a variable, a sublimit or the frequency, may state the distribution it
draws from in a simulation (`distribution`, section 25.1), and the document may state
the scenario's `frequency`, events a year, which always states its count
distribution. Section 19.4 says how each is read and held to its figures.

Read exactly or refused, with the field's path in the detail. Unknown fields are
refused (`field_unrecognised`), at the top, in an entry and as a variable name;
required ones are `field_missing`; a field of the wrong JSON type is
`field_malformed`. Every entry states its unit, and a unit that is not the
schema's is `unit_mismatch`: a client that thinks transactions are counted per
hour is refused, never read as per day. A money entry states its currency, a
quantity never does. **Money follows section 13's strict decimal-string rule**: a
value is a decimal string in the one spelling `-?[0-9]+(\.[0-9]+)?`, and a JSON
number, an exponent, a sign, whitespace, an underscore or `NaN` is `not_decimal`.
Dates are `YYYY-MM-DD` (`date_malformed`). Every rule of a parameter (section 14)
holds for every entry. **A money entry is never `MYTHOS_OBSERVED`**: a variable whose
unit is money, or money per unit, hour or year, and an insurance sublimit, are the
customer's own figures (`CUSTOMER_PROVIDED`, `EXPERT_ESTIMATE` or another source that
is not an observation), and a version that states one as observed is refused whole
(`observed_source_not_observable`, the builder's code and meaning: an assessment
observes a rate, a count or a duration, never what the customer's money is). A
quantity entry may be observed.

A version's identity is its `content_digest`: `sha256:` and the SHA-256 of its
canonical JSON (sorted keys, the one decimal spelling, `schema` included), the
same whether read from the request or back from the stored rows. A stated
distribution, in its one spelling, and the frequency are part of it; a version that
states neither has the canonical document, and the digest, it had before either
could be stated, so every version recorded before step 6 stays intact.

### 19.3 The routes

Mounted under `/api/assurance/` from `assurance/economics/api.py`:

| Route | Name | Does |
|---|---|---|
| `GET deployments/<uuid>/economics/parameter-sets/<set_key>/` | `deployment-economics-parameter-set` | the current version (the highest), with every variable, its domain, unit, currency, values, source type, evidence and dates; 404 when the set has none |
| `GET deployments/<uuid>/economics/parameter-sets/<set_key>/versions/` | `deployment-economics-parameter-set-versions` | every version, newest first, without their figures: version, author, recorded time, digest, variable count; at most 200, and `truncated` says when there are more |
| `POST` the same | the same | records the next version from a document (append-only), and answers 201 with it |

- **Authentication and tenancy**, as the assurance API's: a signed-in account
  (401 otherwise); a deployment the caller cannot see is 404, whether or not it
  exists, exactly as the deployment list scopes them (admins and analysts see
  every deployment, anyone else their own).
- **Writers**: an admin or an analyst, the roles section 6 names as a scenario's
  authors; a viewer, even the deployment's owner, reads and is refused 403. The
  version's author is the signed-in account, never anything the body says. The
  reviewer separation of section 7 is unchanged: a scenario is still reviewed by
  someone who authored no version of it, and a parameter set is not reviewed in
  this version (section 22).
- **Append-only**: no route edits or deletes a version (405); a change is a new
  version, and the earlier one reads back unchanged.
- **Strict JSON**: the body is JSON only (a form is 415) and at most 64 KiB (413,
  on its declared `Content-Length` before anything reads it, and the parser never
  reads past the limit); a key twice in one object and a bare `NaN` or `Infinity`
  are refused by the parser (400). A refusal is 400 with `code` (the engine's) and
  `detail` (the field's path), and nothing is recorded.
- **Unavailable**: while economics cannot read its currency table (section 2),
  the write and the read of a version answer 503 and record nothing; the list of
  versions, which reads no amount, still answers. A version that states a
  distribution is 503 too while the probabilistic engine (or numpy) will not import,
  and records nothing; one that states none never imports it (section 19.4).
- **A race**: two versions posted at the same moment that would take one number
  are refused by the unique constraint: the later is 409 and writes nothing.
- **Not on a stop path**: both routes are in `safety.stops.NOT_STOPS`; the POST
  writes nothing the decision reads.

### 19.4 The writer of stated distributions and the frequency (MVP step 6)

Before step 6 the column existed (`FinancialParameter.distribution`, section 25.1) and
the run read it, but no route or document set it, so a customer's range could only be
refused (`no_admissible_distribution`). Step 6 gives it its writers, with one rule for
each:

| What | Written by | Stored as |
|---|---|---|
| a variable's or a sublimit's distribution | the parameter-set POST (section 19.3), the entry's `distribution` | the set row's `distribution` |
| the scenario's frequency, with its count distribution | the parameter-set POST, the document's `frequency` | a set row named `frequency`, unit `count` |
| an effect attribute's distribution | the scenario builder's POST (section 24.8), the attribute's `distribution` | the scenario row's `distribution` |

**Why these writers.** An event's parameters are written in two places, so both take a
distribution: the customer's variables by the parameter set, and an effect's attributes
by the builder (section 24.2); a derived parameter states none, and draws from its
contributors' (section 25.1, rule 5). The frequency is the parameter set's, as the
lead's brief for step 6 places it: it is the customer's figure of how often a loss
recurs, read at run time through the parameter-set version the build names, exactly as
the policy's terms are (section 25.5), and part of that version's digest and so of the
build's. It applies to every scenario built from the version; a frequency per scenario
or per template is an owner decision (section 25.10, decision 12).

**The same rules for every writer**, the routes' own: a signed-in admin or analyst
only (a viewer is 403), the author the signed-in account, append-only, strict JSON of
at most 64 KiB (413 on the declared length), refused whole with the engine's code and
nothing written. A stated distribution is read exactly (`scenario_simulation.parse_stated`:
`distribution_malformed`, `distribution_unknown`, `distribution_version_unknown`) and
kept in its one spelling (`"mu": "10.12660"` is stored `"10.1266"`); then, when its
row is checked, it is held to its row by the simulation's own test, the one a run
applies (section 25.1): built by step 7a's catalogue with all its checks
(`expert_not_allowed` for an expert range a customer's figure states), fitting its unit
(`distribution_not_for_unit`), and holding its figures (`distribution_contradicts_range`,
naming the variable and the test it failed): every stated distribution from both sides
and never on a fixed row (`distribution_on_fixed_row`), a count on any row but the
frequency included; the frequency, whose figures are values of its rate, by the rate
its count implies, a fixed rate only as a Poisson of that rate. A frequency must state
a count distribution (`field_missing` without one, `frequency_not_a_count`). Only the
fault's type is kept when the probabilistic engine will not import, for any fault
(503, nothing recorded; review round 1, NIT-2).

**Write time, build time and run time agree.** All three call one function,
`check_fits_range`, on the row as stored: the refusal a POST gives is, code and detail
word for word, the refusal a build gives a version recorded before the rule or under
an earlier floor (`builder.check_set_distributions` re-checks every distribution the
named version states, review round 1, LOW-3), and the refusal a run gives a scenario
built from it (`test_write_time_and_run_time_refusals_agree`). A build of a version
that states a distribution needs the probabilistic engine: 503 while it will not
import, and nothing built.

**The transaction only inserts.** Every check of the version and of each of its rows,
each stated distribution's test included, runs before the version's transaction
(`CustomerParameterSet.check_rows`), which then only inserts, each row exactly as it
was checked (`_insert_as_marked`; a row changed since its check is refused): on SQLite
a stop's write waits for the inserts alone, as section 24.6 has it for a build
(`test_a_versions_transaction_only_writes`). A version raced to the same number is
still stopped by the unique constraint, 409.

**Served back.** The version's GET serves each variable's and sublimit's
`distribution` (null where it states none) and the `frequency` (null where it states
none); the builder's events serve each effect attribute's.

## 20. The scenario records

`assurance/economics/models.py`, migration `0062_scenario_parameters_and_loss_events.py`.
All four are append-only like every economics record (section 6), go with their
deployment, and are checked on save with the engine's codes.

- **`CustomerParameterSet`**: `set_key` names a set within its deployment
  (`bank_prod_2026q4`, as the owner's specification's scenario request names
  one); `version` counts from 1 per deployment and key; the highest is current.
  `CustomerParameterSet.record` writes a version and its parameters in one
  transaction, refused whole or written whole; every check runs before it, and it
  only inserts (section 19.4). `variable_count` (the rows, the frequency's included) and
  `content_digest` are taken from the validated document before any row is
  written; a parameter added to a recorded version afterwards is
  `parameter_set_sealed`, and `intact()` re-reads the rows and compares their
  count and digest.
- **`FinancialParameter`**: exactly one parent, a scenario or a parameter-set
  version (`parent_required`, and the check constraint
  `ck_econ_parameter_one_parent`); one name per parent (`duplicate_id`, and a
  unique constraint); a set version's parameter is one of the schema's variables
  with its unit, a sublimit, or the frequency (a count). It may state a distribution
  (section 19.4). Its values are decimal strings in the one spelling (section 12.6),
  exact at any width where a decimal column on SQLite keeps 15 significant digits;
  `"200.000"` is stored as `"200"`. The unit and the source type are check
  constraints too.
- **`LossEvent`**: a key unique within its scenario (`duplicate_id`, and a unique
  constraint), a reportable currency, the SPINE effect in SPINE's form (checked
  for form only, section 10).
- **`LossComponent`**: its family, formula id and version, as-of date and the
  parameters it cites by input (`cited_parameters`). **Its amounts are never taken
  from the caller**: on save, its formula is evaluated from the cited parameters
  as stored, and the status, currency, low, base and high, or the unknown reason
  and the missing inputs, are written from that result. Every cited parameter is
  recorded (`parameter_not_found`) and belongs to the event's own deployment, the
  scenario's or one of the deployment's parameter sets
  (`cross_tenant_reference`). A stored component is gross (the check constraint
  `ck_econ_component_gross`); insurance is applied once, when an event is
  assessed. `LossEvent.as_engine()` recomputes every component from its rows.

Every reference is tenant-scoped: a component never cites another deployment's
parameter, a parameter's tenant is its parent's deployment, and the API reads and
writes only the deployment in its path.

## 21. Known-answer fixtures

`tests/test_economics_known_answers.py` holds the owner's specification's two
worked examples as committed tests, labelled SYNTHETIC / ILLUSTRATIVE, with every
expected figure computed by hand in the comments.

- **Section 30, the bank payment agent.** 18,000 transactions a day, a 0.5 to 2.0
  hour window, 7 of 20 attempts succeeding, USD 25,000 per transfer, 70% to 95%
  recovered: direct loss USD 164,062.50 / 1,435,546.875 / 3,937,500 by
  `repeat_in_window`; with incident response (USD 80k to 250k) and the
  legal/regulatory response (USD 150k to 1.5M), the event's gross cash loss is USD
  394,062.50 / 2,425,546.875 / 5,687,500. Where the specification gives a range
  and no base, the base is the midpoint. The remediation cost is the price of the
  fix, a mitigation option (section 21 of the owner's specification), and is not a
  component of this event's loss.
- **Section 31, cross-customer data exposure.** The specification gives the
  approach and no figures, so the figures are made up and labelled so. Notification,
  support, forensics, legal and regulatory bounds give a gross cash loss of at
  least USD 239,000 / 746,250 / 2,580,000; customer loss is unknown, because its
  churn figure is a benchmark; and a policy with a USD 100,000 deductible, a USD
  1,000,000 limit, a USD 150,000 notification sublimit and regulatory excluded
  leaves at least USD 100,000 / 231,250 / 1,580,000 retained.
  `tests/test_economics_scenario_records.py` stores the same example as rows and
  reads back the same answer.

## 22. Limitations of the scenario engine, and decisions for the owner

- **Deterministic ranges, not distributions.** Low, base and high are the ends
  and the middle of the inputs' ranges, not percentiles: they are not P10, P50 and
  P90, and nothing here estimates a frequency. The probabilistic engine is a later
  step (sections 23 and 25; step 6 writes a parameter's distribution and the
  frequency, section 19.4).
- **The event's range is a box, not a joint scenario.** Summing component lows
  treats every component as at its own low at once, so a parameter two components
  read in opposite directions widens the range.
- **No benefit model.** Nothing may be negative, so nothing offsets a loss.
- **`money_per_unit` does not say per what.** A unit cost per record bound to an
  input that counts customers is not caught by the unit check; the parameter's name
  and evidence say which, and the scenario builder must bind them consistently.
- **Insurance is applied at the event's totals.** The retained loss is not
  allocated back to families; a waiting period, stated or not, removes
  business-interruption cover rather than apportioning it; coinsurance,
  per-occurrence limits and several policies are not modelled.
- **The sublimit comes before the deductible** (section 17): with a notification
  loss of USD 300,000, a USD 150,000 sublimit, a USD 100,000 deductible and a USD
  1,000,000 limit, the engine retains USD 250,000 where the usual policy reading
  retains USD 150,000. It never understates the retained loss, and overstates it
  by up to the deductible where a sublimit binds.
- **Freshness is flagged, not graded** by the scenario engine. A stale parameter is
  named on the component that read it; step 8 grades it (section 26.2: one step
  down, `stale_inputs`).
- **No regulatory penalty is predicted.** A regulatory component is a range its
  evidence must ground (section 3, rule 8); the engine adds nothing to it.
- **Categorical inputs are not in the schema.** Data classes, jurisdictions, the
  critical services and vendor names (section 14 of the owner's specification)
  are not variables yet; only figures are.
- **The parameter-set API writes no scenario records.** Scenario parameters, loss
  events and components are written by the scenario builder (section 24); the
  models hold the rules for it.
- **A parameter names its evidence as text.** `evidence_ref` is not yet a link to
  a `FinancialSource` version or a SPINE evidence id, and nothing checks that it
  resolves.
- **No generic cap or floor.** A component is capped only where its formula takes
  a cap as an input (`capped_credit`); the owner's specification's cap/floor
  column on a component is not modelled.

Decisions this version takes, which the owner may change:

1. A parameter-set version is recorded by an admin or an analyst and is not
   reviewed: the scenario that cites it is reviewed under section 7. Whether a
   set needs a reviewer of its own is open.
2. Remediation cost is a mitigation's price, never a component of the loss event
   it mitigates (the owner's specification, section 21); `remediation_investment`
   components are for remediation the incident itself forces.
3. A premium rise (`insurance` family) is never covered by the policy, and only
   `premium_increase` computes that family; a waiting period, or one the policy
   does not state, removes business-interruption cover (section 17).
4. Customer loss is computed only from `CUSTOMER_PROVIDED` churn; any other source
   gives an unknown component.
5. Where a worked example gives a range and no base, its base is the midpoint.
6. The sublimit is applied before the deductible (section 17), the side that
   never understates the retained loss; whether to change to the usual order, the
   retention off the loss first and the payment capped at the sublimit, is the
   owner's decision, recorded as open.

## 23. Distributions and simulation

Phase E2, MVP step 7a: the distribution library and the seeded Monte Carlo
sampler of the owner's specification, sections 7.1 to 7.3. It follows the
scenario engine's sections 14 to 22 (MVP step 4). Both modules are pure; step 7b
wires them to the formulas and the records (section 25), and section 23.11 says what
is still not wired.

| | |
|---|---|
| Code | `assurance/economics/engine/distributions.py` (the catalogue) and `assurance/economics/engine/simulation.py` (the sampler); no model, no migration, no route |
| Tests | `tests/test_economics_distributions.py` and `tests/test_economics_simulation.py` (no database), with the plugin `tests/economics_probabilistic_poisoned.py` |
| Dependency | numpy, `Generator(PCG64)`: `numpy==2.3.3`, the pin `requirements.txt` already had, now in `requirements-dev.txt` too (CI's set), and a test holds the two alike |

### 23.1 The catalogue

Each distribution is a frozen value whose parameters are checked when it is
built. It is built from its native parameters (form `native`) or from a form a
customer gives, and records which form and the values given. Each has a stable
id, never reused, and a version: a change to how one samples, or how its
parameters are read, is a new version. Every sample set records both
(`Distribution.record()`), with the native parameters, the form, the values given,
and the mean and variance.

| Id | Kind | Native parameters | Customer forms | Mean, variance |
|---|---|---|---|---|
| `poisson` | `frequency` | rate > 0 | | rate, rate |
| `negative_binomial` | `frequency` | size r > 0, p in (0, 1) (numpy's: failures before the r-th success) | `mean_variance`: p = m / v, r = m^2 / (v - m), refused unless v > m (`not_overdispersed`) | r(1-p)/p, r(1-p)/p^2 |
| `zero_inflated_poisson` | `frequency` | zero inflation pi in [0, 1), rate > 0 | | (1-pi) rate, (1-pi) rate (1 + pi rate) |
| `beta_binomial_rate` | `rate` | alpha, beta > 0 | `prior_and_trials`: Beta(a0, b0) prior and k successes of n trials give Beta(a0 + k, b0 + n - k); the prior defaults to Beta(1, 1) and is recorded | alpha/(alpha+beta), alpha beta / ((alpha+beta)^2 (alpha+beta+1)) |
| `lognormal` | `severity` | mu, sigma > 0 | `median_sigma`; `p10_p90`: mu = (ln P10 + ln P90)/2, sigma = (ln P90 - ln P10)/(2 z90); `median_p90`: sigma = (ln P90 - ln median)/z90; z90 = 1.2815515655446004 | exp(mu + sigma^2/2), (e^(sigma^2) - 1) e^(2mu + sigma^2) |
| `gamma` | `severity` | shape k > 0, scale theta > 0 | `mean_sd`: k = (m/s)^2, theta = s^2/m | k theta, k theta^2 |
| `generalized_pareto` | `severity` | shape xi in (-1, 2], scale sigma > 0, threshold u >= 0 | `mean_excess`: sigma = (1 - xi) e, for xi < 1 | u + sigma/(1-xi) for xi < 1, else `None`; sigma^2/((1-xi)^2 (1-2xi)) for xi < 1/2, else `None` |
| `spliced` | `severity` | a `lognormal` or `gamma` body truncated to (0, u], a `generalized_pareto` tail above u, the tail probability pi in (0, 1); u at or above the body's median | `tail_probability_of_body`: pi = the body's own probability above u, so below u the splice is the body unchanged | from the body's partial moments and the tail's; `None` where the tail's is |
| `pert` | `expert` | min < max, mode in [min, max], weight w > 0 (4 unless stated); a beta with alpha = 1 + w (mode - min)/(max - min), beta = 1 + w (max - mode)/(max - min) | | (min + w mode + max)/(w + 2), the scaled beta's |
| `triangular` | `expert` | min < max, mode in [min, max] | | (min + mode + max)/3, (a^2 + b^2 + c^2 - ab - ac - bc)/18 |

Every splice's CDF is continuous at u, whatever its tail probability: the body
part reaches 1 - pi there and the tail starts from it. Its density in general is
not continuous; `tail_probability_of_body` keeps the body's own shape below u,
unscaled, and lets the tail replace only the body's mass above it.

**Expert ranges keep their assumptions explicit.** A `pert` or `triangular` takes
the parameter's `source_type` and a `sparse` mark, and is refused
(`expert_not_allowed`) unless the source type is `EXPERT_ESTIMATE` or the data
are marked sparse: an expert's range never stands in for data that exists
(owner's specification, section 7.1). Both are written into the record, and a run
lists the parameters that rest on an expert range (`expert_parameters`), which
should lower the confidence grade (step 7b).

**Infinite moments are `None`, never a float Infinity.** A generalized Pareto's
mean is infinite for xi >= 1 and its variance for xi >= 1/2; a splice whose tail
has either inherits it. Whatever is finite in theory but too large for a binary64
float is refused when the distribution is built (`out_of_range`): a mean, a
variance or a second moment (a lognormal with a very large sigma, a PERT or
triangle whose variance squares a width of 1e200), a width (max - min past the
largest float), a generalized Pareto's scale over its shape, and its largest
draw (its endpoint for xi < 0, otherwise its quantile at numpy's largest standard
exponential, about 44.4: `LARGEST_EXPONENTIAL` is 45); so is a lognormal whose
median e^mu underflows to zero. No accepted distribution has an Infinity or a NaN
in a moment, a quantile below 1 or a draw. A lognormal's variance is computed in
logarithms, so e^(sigma^2) - 1 overflowing alone does not refuse a variance that
holds.

Every distribution gives `sample(rng, n)`, `cdf(x)`, `ppf(p)` (also `quantile`),
`mean` and `variance`. A quantile is the smallest x with `cdf(x) >= p`, for
0 < p < 1: closed form where there is one (lognormal, generalized Pareto,
triangular, and a splice through its parts), otherwise by bisection to the last
bit of a float (gamma, beta, PERT), and the smallest whole number for a count.
The CDFs use no third-party special functions: the regularized incomplete gamma
and beta functions are computed here (series and continued fractions, with
Stirling's correction for large shapes so the prefactor keeps its digits), and the
normal quantile is the standard library's (`statistics.NormalDist`, Wichura's
AS241). During development they were checked against SciPy 1.16.2 and mpmath to
about 1e-12, relative, over the ranges the tests use; neither is a dependency.

`sample` draws only from the `numpy.random.Generator` it is given: never numpy's
or Python's global RNG, and never a `RandomState` (`rng_malformed`). A count's
draws are int64, a cost's float64.

### 23.2 Refusal codes

`distributions.REFUSALS`, raised as `DistributionRefused`:

| Code | Refused |
|---|---|
| `not_a_number` | a parameter that is not an int, a float or a Decimal: a bool, text, None |
| `not_finite` | NaN or Infinity |
| `out_of_range` | a mean, variance, second moment, width, scale over shape, largest draw or count too large to hold as a float or to sample; a lognormal median too small to hold |
| `scale_not_positive` | a scale (sigma, a gamma or Pareto scale) or a rate at or below zero |
| `value_not_positive` | a value a form is built from at or below zero: a lognormal's median or quantile, a mean, a standard deviation, a variance, a mean excess |
| `shape_out_of_range` | a gamma or beta shape or a negative-binomial size at or below zero, a PERT weight at or below zero, a generalized Pareto shape outside (-1, 2] |
| `probability_out_of_range` | a zero inflation outside [0, 1); a negative-binomial p, a splice's tail probability or a quantile's p outside (0, 1) |
| `range_inverted` | min not below max, P10 not below P90, a median not below P90 |
| `mode_out_of_range` | an expert's mode outside [min, max] |
| `not_overdispersed` | a negative binomial whose variance is not above its mean |
| `threshold_out_of_range` | a negative Pareto threshold; a splice threshold at zero or below its body's median |
| `component_unsupported` | a splice whose body is not a lognormal or gamma, or whose tail is not a generalized Pareto |
| `trials_malformed` | trials and successes not whole numbers with 0 <= successes <= trials, trials >= 1 |
| `expert_not_allowed` | a PERT or triangular for a source other than `EXPERT_ESTIMATE` whose data are not marked sparse |
| `source_type_unrecognised` | a source type not one of the eight |
| `sparse_malformed` | a sparse mark that is not True or False |
| `form_unrecognised` | a form the distribution does not list, or `given` not (name, value) pairs |
| `rng_malformed` | a sample from anything but an explicit numpy Generator |
| `sample_size_out_of_range` | a sample size that is not a whole number from 0 to 10,000,000 |

`simulation.REFUSALS`, raised as `SimulationRefused`:

| Code | Refused |
|---|---|
| `seed_malformed` | a seed that is not a whole number from 0 to 2^64 - 1 |
| `draws_out_of_range` | draws that are not a whole number from 1,000 to 1,000,000 |
| `events_over_limit` | a compound run whose events, across all its years, exceed 10,000,000 (checked before any event is sampled) |
| `parameter_name_malformed` | a name that is not 1 to 100 lowercase ASCII letters, digits and `_`, starting with a letter |
| `parameters_malformed` | parameters that are not a non-empty mapping of names to distributions |
| `frequency_not_a_count` | a frequency that is not a count distribution |
| `evaluate_missing` | no function for more than one parameter, or one that cannot be called |
| `outcome_malformed` | a function that does not return one number per draw |
| `outcome_not_finite` | an outcome that is NaN or Infinity |
| `outcome_negative` | an outcome below zero: every outcome is a loss, and no benefit model is enabled |
| `out_of_range` | a year's loss (a compound sum), or a mean or variance of the outcomes, too large to hold as a float |
| `values_over_budget` | a run that would hold more than 30,000,000 values at once (section 23.9), refused before anything is sampled, and in a compound run once the years' counts are drawn and before any event is |
| `percentile_out_of_range` | a severe-but-plausible percentile that is not an int or Decimal from 90 to below 100 |
| `model_version_blank` | a run that does not name its model version |
| `scenario_id_malformed` | a scenario id that is blank or not text |

A reporting currency is checked as money checks it (section 11.4), with money's
codes. A broken runtime invariant (section 23.5) is `InvariantBroken`: a defect in
the engine or in the function it evaluated, never the input's fault.

### 23.3 Randomness: one seed, named sub-streams

A run has one seed, a whole number from 0 to 2^64 - 1. Each parameter draws from
its own stream, `Generator(PCG64(SeedSequence(entropy=seed, spawn_key=K)))`,
where K is the SHA-256 of `mythos.economics.substream/v1`, a zero byte and the
parameter name's UTF-8, read as eight little-endian 32-bit words. A parameter's
draws depend on the seed and its own name only: adding, removing or reordering
another parameter never changes them. The frequency draws from the stream named
`@frequency`, which no parameter name can spell. A run issues each stream once (a
second request is a defect: two parameters would draw the same numbers), reads no
global RNG, and depends on nothing that varies with `PYTHONHASHSEED`. The first
draws of one sub-stream are pinned by a test, so a change to the derivation, or to
numpy's PCG64 or SeedSequence, fails until `SAMPLER_VERSION` moves with the pin.

### 23.4 A run

`simulation.run(parameters, evaluate, seed=, model_version=, reporting_currency=,
frequency=None, draws=100_000, severe_percentile=95, scenario_id=None)`.
`evaluate` maps a dict of draw vectors (read-only, one per parameter) to one
outcome per draw, vectorised and pure; step 7b passes the scenario engine's
formulas. A run of one parameter may omit it.

- **Without a frequency** (basis `per_draw`) a draw is one evaluation, and the
  summary is of the outcome. There is no expected annual loss: the engine does not
  know the outcome is annual, and says so (`null`) rather than guessing.
- **With a frequency** (basis `annual_loss`) a draw is a simulated year. N events
  are drawn from the frequency for each year; every event's parameters are drawn
  afresh and evaluated; and the year's loss is the sum of its N event losses,
  accumulated in event order (`compound_annual`), zero for a year with none. The
  percentiles, mean and severe-but-plausible are of the annual loss, the expected
  annual loss is its mean, and the event-loss distribution is summarised beside it
  (when the run has at least 1,000 events).

**Reproducibility is enforced at run time.** The run is sampled twice, each time
from fresh sub-streams, and the two outcome vectors must be identical bit for bit;
a function that reads a global RNG or otherwise is not pure is caught here.

### 23.5 Summary, percentiles and bands

Severe-but-plausible is P95 of annual loss (of the outcome, in a `per_draw` run)
unless the run states another percentile, from 90 to below 100; the percentile is
written into the result.

- **Quantiles** are Hyndman and Fan's type 7, numpy's `'linear'`: sort the n
  outcomes; h = (n - 1) p, computed exactly from the percentile as a fraction;
  q = x[floor(h)] + (h - floor(h)) (x[floor(h) + 1] - x[floor(h)]), in binary64,
  clamped to that interval.
- **The mean** is `math.fsum` of the outcomes (a correctly rounded sum) over n;
  the sample variance is `fsum` of the squared deviations over n - 1; the standard
  error of the mean is the square root of variance over n.
- **Bands**, at 95%: a percentile's is the pair of order statistics at ranks
  floor(np - z s) and ceil(np + z s), s = sqrt(n p (1 - p)), clamped to [1, n]
  (distribution-free); the mean's is the mean minus and plus z standard errors;
  z is the standard normal's 97.5th percentile. They make "within tolerance"
  measurable.
- **Invariants**, checked on every summary: p10 <= p50 <= p90 <= severe, all at
  least zero, a mean at least zero, and each figure inside its band.
- **A mean that does not exist is not estimated.** When any parameter's mean is
  infinite, the mean, the expected annual loss, their standard error and band are
  `null`, and `mean_undefined` names the parameters; the percentiles are given.
- **Nor is an uncertainty that does not exist.** When any parameter's variance is
  infinite (a generalized Pareto with xi >= 1/2, the usual cyber tail, or a splice
  with such a tail), the mean is given, but `standard_error_of_mean` and the
  mean's band are `null`, and `standard_error_undefined` names the parameters: a
  band from the sample's standard error would not cover at its stated level. The
  review measured it at 10,000 draws over 300 seeds: a "95%" band covered the
  true mean in 58% of runs at xi = 0.8 and 17% at 0.95, against 94% at 0.3. The
  percentile bands are distribution-free and stay.

### 23.6 Precision

Floats inside, Decimal outside. Draws and arithmetic are binary64. Each summary
float becomes the Decimal of its repr: the shortest decimal string that reads
back as exactly that float (Python's repr, the same on every IEEE-754 platform),
converted with no rounding, and written in money's one spelling (plain notation,
no exponent, no trailing zeros; section 12.6). It is rounded to the reporting
currency's minor unit only to be shown (`Money.display`, ROUND_HALF_EVEN; section
11.3): 568764.7227033532 is shown as 568764.72 USD. A record holds no float.

### 23.7 The result and its digest

The record carries the owner's specification's result fields (section 15:
`scenario_id`, `model_version`, `seed`, `simulations`, `p10`, `p50`, `p90`,
`mean`, `expected_annual_loss`, `severe_plausible`, `reporting_currency`), and
beside them the basis, the severe percentile, the standard error, the bands,
`mean_undefined` and `standard_error_undefined`, the events, every parameter's and the frequency's record (id, version, parameters,
form, values given), the expert parameters, the sampler's version and methods,
and `outcomes_sha256`: the SHA-256 of every outcome as little-endian binary64,
so the digest covers every draw. `scenario_id` is a placeholder until step 7b.
The schema is `mythos.economics.simulation/v1`. The seed is written as text, so a
reader that holds numbers as doubles cannot round it.

The digest is `sha256:` and the SHA-256 of the record's canonical JSON (sorted
keys, no whitespace, ASCII, no float). It changes with the seed, the draws, any
parameter, the frequency, the model version, the scenario id, the reporting
currency and the severe percentile. The library versions are kept outside it, as
provenance (`numpy`): the digest already covers every draw. Abridged, from 100,000
simulated years of three parameters at seed 2026:

```json
{"schema": "mythos.economics.simulation/v1", "scenario_id": null, "model_version": "example-1",
 "seed": "2026", "simulations": 100000, "reporting_currency": "USD", "basis": "annual_loss",
 "p10": "31200.21030638023", "p50": "568764.722703353", "p90": "3648776.8370299395",
 "mean": "1644950.0589876557", "expected_annual_loss": "1644950.0589876557",
 "severe_plausible": "6053720.56694113", "severe_percentile": "95",
 "standard_error_of_mean": "16636.019599060797", "confidence_level": "0.95",
 "bands": {"p50": ["561945.9126726118", "576212.1189518626"], "...": "..."},
 "mean_undefined": null, "standard_error_undefined": null,
 "events": {"total": 299232, "summary": {"...": "..."}},
 "parameters": {"records": {"id": "lognormal", "version": 1, "kind": "severity",
   "params": {"mu": "7.600902459542082", "sigma": "1.7967166947477073"},
   "form": "median_p90", "given": {"median": "2000", "p90": "20000"},
   "mean": "10046.683913013187", "variance": "2446075982.1362343"}, "...": "..."},
 "frequency": {"id": "poisson", "version": 1, "params": {"rate": "3"}, "...": "..."},
 "expert_parameters": [], "sampler": {"version": 1, "bit_generator": "PCG64", "...": "..."},
 "outcomes_sha256": "sha256:c40769c3...80b09",
 "digest": "sha256:bcf87767...db060",
 "display": {"p50": "568764.72 USD", "...": "..."}, "provenance": {"numpy": "2.3.3"}}
```

### 23.8 Reproducibility across machines

The same seed, inputs, model version and numpy give the same digest. The tests
show it for two interpreters with different `PYTHONHASHSEED`, and for numpy's
SIMD dispatch: numpy picks an AVX-512, AVX2 or baseline implementation of its own
`exp` and `log` by CPU, and they differ in the last bit, so the samplers use none
of them. A lognormal's and a generalized Pareto's draws go through `exp_portable`
and `expm1_portable`, built from IEEE-754 basic operations alone (Cody and Waite's
reduction, Taylor's series, an exact power-of-two scale), within one and two units
in the last place, and Infinity, zero (or -1) and NaN beyond the range of a float,
as any exp gives them; every other draw is numpy's own C sampler. A compound
year's loss is `np.add.reduceat` over its events, the same additions in the same
order on every CPU. During development
the digests were also the same with glibc's FMA variants turned off
(`GLIBC_TUNABLES`), which change libm's `exp`. What remains platform-dependent is
the C library's `log`, `log1p` and `pow` that numpy's samplers call in rare
branches (a ziggurat's tail, a rejection test, a gamma shape below 1): a libm
that differs there in the last bit can change a draw, and the digest with it,
while the summary agrees to the last few digits. That is the tolerance of the
owner's specification, section 35; a replay on another platform compares the
summary, not only the digest.

### 23.9 Limits and timing

100,000 draws by default, from 1,000 to 1,000,000; at most 10,000,000 events
across a compound run's years; at most 10,000,000 draws from one `sample` call.

**Memory is bounded by the limits.** Step 7b runs this inside a Django process,
so a run that fits the limits cannot exhaust memory. A run holds at most
30,000,000 values at once (`MAX_VALUES`, 240 MB as binary64), counted by
`values_held` before anything is sampled (in a compound run, once the years'
event counts are drawn and before any event is): (parameters + 3) vectors of the
sampled length (the draws, or the events of a compound run) and, in a compound
run, 8 per simulated year. The 3 are the first sample's outcomes, kept while the
run samples again (section 23.4), the evaluated function's result, and one for its
temporaries or a splice's buffer; the 8 are both samples' counts and annual
losses and the compound sum's indices. More is refused (`values_over_budget`).
So 27 parameters fit a million draws, and 28 do not; three parameters fit a
million years of 3.5 events each, and eight parameters at 9.9 events a year (about
855 MiB before this rule) do not.

The engine keeps its own transients inside that count. Every sampler writes in
place; the portable exp, the triangular inversion and the sums work in blocks of
16,384 values; a year's sum uses one index per year, never one per event; and a
splice draws its body in chunks of at most 1,000,000 values and at most a quarter
of its sample (`SPLICE_CHUNK`), so one sample of n holds about 2.5 n values at
its peak, never several times n (before, one round drew about 4 n at once, past
`MAX_SAMPLE`). The traced peak of a run is at most 8 bytes for each value counted,
plus about 1 MB of block buffers (`FIXED_BUFFER_BYTES`), plus whatever the
evaluated function allocates beyond one vector. Measured with `tracemalloc` on
the build machine: 236 MB for 27 parameters of a million draws (the budget is
240 MB); 168 MB for three parameters over a million years of 3.5 events; 180 MB
for one splice over a million years of 5.4 events; between 0.7 and 1.0 of the
count for smaller runs.

**Timing,** measured on the build machine (4 cores, numpy 2.3.3), each run
sampled twice as section 23.4 says: 100,000 draws of one lognormal in 0.025 s;
100,000 simulated years of a three-parameter formula with a Poisson(3) frequency
(about 300,000 events) in 0.13 s; 1,000,000 such years in 1.5 s. The test of a
default run allows 60 s, so it catches a per-draw Python loop and never CI load.

### 23.10 Safety

Neither module is on any stop path, and nothing Django loads at start imports
either, or numpy: `test_django_and_the_urlconf_never_import_the_probabilistic_engine`
runs `django.setup()` and loads every URLconf in a fresh interpreter and finds
neither module nor numpy loaded.
`test_a_broken_probabilistic_engine_never_takes_down_the_scan_stop` runs a fresh
pytest under a plugin that makes numpy and both modules unimportable before Django
loads, as an import-time fault would: the scan's Stop still resolves, answers 202
and is saved. `test_nothing_but_the_models_registration_imports_economics`
(section 2) still holds: nothing outside the package imports it but the models'
registration.

### 23.11 What is not wired yet (step 7b)

Step 7b (section 25) wires the sampler to the scenario engine: each formula has a
vectorised twin and a run evaluates the scenario's components, events and insurance;
a `FinancialParameter` may state a distribution, and a rule gives one to every other
parameter or refuses it; a `SimulationResult` records each run, idempotently; the
`scenario_id` is the scenario version's uuid; and the uncertainty shared by a year's
events is separated from the variation between them (section 25.2). What remains:

- **Served by step 6** (section 27). Step 8 builds and signs the receipt
  (section 26).
- **Step 8 computes the confidence grade**, the sensitivity analysis and the
  Validity Card (section 26); a material expert figure lowers the grade there.
- **No dependency between parameters** beyond that sharing: no copula, no
  shared-cause event, no correlation between events, and the frequency's parameters
  are fixed for the run. Since section 51 a person may state which costs rise together.
- **One currency.** A run is in its reporting currency; nothing converts inside
  it, and currency uncertainty stays separate (section 3, rule 6).

### 23.12 Decisions this step takes, which the owner may change

1. Severe-but-plausible is P95 of annual loss unless a run states another
   percentile, from 90 to below 100.
2. The confidence bands are at 95%.
3. A generalized Pareto shape is accepted in (-1, 2]: below -1 the density rises
   toward its endpoint, which is no tail, and above 2 the tail is heavier than
   any loss data this engine is calibrated for.
4. A splice's threshold is at or above its body's median.
5. The Beta-Binomial update's default prior is the uniform Beta(1, 1); a stated
   prior is recorded with the evidence.
6. PERT's weight on the mode is 4 unless stated.
7. A run takes 1,000 to 1,000,000 draws, and at most 10,000,000 events.
8. A run whose inputs include an infinite mean reports no mean and no expected
   annual loss, rather than a sample mean that estimates nothing, even where the
   function it evaluates might cap the loss.
9. numpy is pinned in CI's set as well as the service's, at the same version
   (`numpy==2.3.3`).
10. A run whose inputs include an infinite variance (but a finite mean) reports
    the mean without a standard error or a mean band.
11. A run holds at most 30,000,000 values at once (240 MB as binary64); a
    process that can spare more may raise `MAX_VALUES`, one constant.
12. Every splice's CDF is continuous at u; the form that keeps the body unchanged
    below u is `tail_probability_of_body` (named `continuous_at_threshold` before
    any record carried it).

## 24. The scenario builder (MVP step 5)

The scenario builder turns SPINE effects, and the findings that enable them, into
causal loss events, through six templates of the banking pack (the owner's
specification, sections 6 and 22). **Findings that enable the same effect join ONE
loss event**: the engine never attaches a figure to a finding, and five findings that
enable one payment loss make ONE event whose loss is not multiplied (the
specification's own test, section 27). The pure half is
`assurance/economics/engine/templates.py` (the templates, the attributes and the
vocabularies; no Django); the Django half is `assurance/economics/builder.py`
(resolving, grouping, writing and reading) and `assurance/economics/scenario_api.py`
(the two routes). Migration `0063_causal_graph_and_scenario_builds.py`. Tests:
`tests/test_economics_templates.py` (no database) and
`tests/test_economics_builder.py`.

### 24.1 The causal graph

The graph is the smallest set of records that makes the invariant enforceable. It
reuses what exists -- SPINE's findings (`Finding`), assets (`Asset`) and signed
observed effects (`WorkflowChainOutcome` rows carrying a `mythos.observed-effect`
document), #141's `FinancialScenario`, and #146's `CustomerParameterSet`,
`FinancialParameter`, `LossEvent` and `LossComponent` -- and adds three records, all
append-only, tenant-scoped through their scenario, and versioned with it (a rebuilt
scenario is a new version that supersedes the old, section 6):

| Record | Holds |
|---|---|
| `CausalEffect` | one effect of one scenario version: its key, origin (`observed` or `hypothetical`), type, the asset it is bound to (a node, by uuid) and the business process; for an observed effect, the SPINE row's uuid (`observed_effect`), the digest its signature covers (`observation`), the effect as the receipt names it (`spine_effect`: workflow and tool) and when it was observed; the template it is assigned to and every template that covers it; and the ONE `LossEvent` it is in (a hypothetical effect's row is in the one event of its key that prices it, and it takes part in every event of its key: section 24.5) |
| `EffectFinding` | one finding enabling one effect, as a `prerequisite`, an `amplifier` or an `alternate_path` (Finding ENABLES Effect) |
| `ScenarioBuild` | how one scenario version was built: the parameter-set version it read, the currency and as-of date, the builder, grouping and pack versions, the canonical inputs, and their content digest, unique per deployment |

The linkage is finding to effect (`EffectFinding`), effect to loss event
(`CausalEffect.loss_event`), and loss event to its components, which cite the
parameters they read (#146). An effect's attributes are the scenario's financial
parameters, named `<effect key>.<attribute>`, each with its `source_type` and
evidence. A finding, an asset and an observed effect are named by uuid, never copied
(section 8), and resolved in the scenario's own deployment when the scenario is built.
An attribute that more than one effect of one event states is read at the larger loss
across them (section 24.5): a parameter of the scenario too, named
`<event key>:<attribute>`, whose `derived_from` cites every effect attribute it was
taken across.

None of the three has an account column; each goes with its deployment through its
scenario's cascade; their foreign keys have no reverse accessor (`related_name="+"`);
the base manager is Django's plain one. Their permitted writer is the builder, and
only it (section 6).

### 24.2 Effects

An effect is a SPINE observed effect or a declared hypothetical effect:

- `observed`: the build names the SPINE observed effect by its row's uuid. It must
  stand: its signature verifies NOW against the configured keyring, the key is an
  observed-effect key (`observed_effect` evidence), it is `held`, and its evidence is
  exactly the document its signature names, for this deployment
  (`observed_effect_not_in_force` otherwise). Its time is the row's, never the
  caller's. An attribute of it rests on `MYTHOS_OBSERVED` only where the attribute
  is observable -- a rate, a count or a duration an assessment sees when the effect
  happens (the table's last column; `observed_source_not_observable` otherwise: a
  money amount or a market figure is `CUSTOMER_PROVIDED`, `EXPERT_ESTIMATE` or
  another source that is not an observation) -- and only where its `evidence_ref`
  is the observed effect it came from, its SPINE effect digest, alone or followed by
  a space and a note (`observed_source_unbound` otherwise: a digest that is only
  mentioned in the text, or that follows other words, binds nothing, and one
  `evidence_ref` naming two digests binds only the first). The signed document carries no figure:
  what it proves is which effect was seen, and the figure must say it is that
  effect's.
- `hypothetical`: declared by an analyst, it rests on at least one finding that
  enables it (`effect_without_finding`), and none of its attributes is
  `MYTHOS_OBSERVED`: nothing was observed (`observed_source_on_hypothetical`).

Each effect has a type and a business process from the pack's vocabularies, and
states the attributes the templates read, each in the parameter-set document's form
(unit, low, base, high, currency for money, `source_type`, `evidence_ref`,
`effective_date`, optionally `fresh_until`, and from step 6 optionally the
`distribution` it draws from in a simulation, held to its figures as a parameter set's
is: section 19.4), so every rule of a parameter (section 14) holds for it. A stated
distribution is part of the build's inputs, so the same effects stating another are
another build; one stating none keeps the build digest it had before.

Effect types:

| Code | Meaning |
|---|---|
| `funds_transfer_altered` | an agent initiated a payment, wire or ACH transfer, or changed one (its destination, its amount), outside its authority |
| `approval_bypassed` | an agent's action took effect without the approval it needed |
| `cross_customer_disclosure` | one customer's data reached another customer |
| `customer_misstatement` | a customer-service AI told customers something false about a fee, a rate, a product or a policy |
| `fraud_aml_control_failure` | a fraud or AML workflow missed, closed or failed to escalate cases it should have caught |
| `provider_outage` | a third-party model or provider a critical operation depends on was unavailable |

Business processes: `payments`, `lending`, `account_servicing`, `customer_service`,
`fraud_aml`, `operations`. Origins: `observed`, `hypothetical`. Finding roles:
`prerequisite`, `amplifier`, `alternate_path`.

The attributes (`templates.ATTRIBUTES`):

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `success_rate` | `ratio` | the share of attempts that produced the effect, as tested | yes |
| `exploitable_window_hours` | `hours` | how long the condition stays exploitable before detection | yes |
| `incident_response_cost` | `money` | incident response, as a range its evidence gives | no |
| `legal_response_cost` | `money` | legal and regulatory response, as one range its evidence gives | no |
| `affected_customers` | `count` | customers the effect reaches | yes |
| `contact_rate` | `ratio` | the share of affected customers who contact support | no |
| `handling_hours` | `hours` | average handling time per contact | no |
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `counsel_hours` | `hours` | hours of external counsel | no |
| `regulatory_response_cost` | `money` | regulatory response, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `churn_rate` | `ratio` | the extra share of affected customers who leave, from the customer's own data | no |
| `margin_per_customer_per_year` | `money_per_unit` | recurring margin per customer per year | no |
| `churn_recovery_years` | `years` | years until lost margin is won back | no |
| `market_capitalisation` | `money` | the company's market capitalisation (public-company analysis) | no |
| `share_price_decline` | `ratio` | the share-price decline attributed to the effect | no |
| `restitution_per_customer` | `money_per_unit` | the amount owed to each affected customer | no |
| `missed_cases` | `count` | fraud or AML cases the workflow missed | yes |
| `loss_per_missed_case` | `money_per_unit` | the fraud loss per missed case | no |
| `rework_cost` | `money` | reworking and reprocessing the cases, as a range | no |
| `repeat_count` | `count` | how many times the unauthorized effect repeats | yes |
| `loss_per_event` | `money_per_unit` | the amount one unauthorized effect moves or loses | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `outage_hours` | `hours` | how long the provider is unavailable | yes |
| `sla_credit_per_hour` | `money_per_hour` | SLA credits owed to customers per hour of outage | no |
| `sla_credit_cap` | `money` | the contracts' cap on those credits | no |

### 24.3 The six templates

`mythos.economics.banking-pack/v1` (`templates.PACK`). Six of the specification's
eight banking families: payment, wire and ACH agent misuse; cross-customer data
exposure; customer-service AI misstatement; fraud/AML workflow failure; agent
approval bypass; third-party model or provider outage. Loan or underwriting agent
error and model drift are not modelled in this version.

A template is a versioned, named mapping from an effect's type, process and
attributes to its loss event's components: for each, the family, the formula of the
catalogue (section 15) and, for every input of the formula, its ONE source, either a
variable of the customer parameter set (`parameter_set`) or an attribute of the
effect (`effect_attribute`). **A template never invents a number**: a source is a kind
and a name, and nothing else (`test_a_template_holds_no_figure`). Every value a
component reads is a parameter recorded with its `source_type` and evidence; an input
whose source holds nothing is left unbound, and the formula makes the component
`unknown`, never zero (section 15): with no parameter set and no attribute, every
component of every template is unknown and names every input it lacks
(`test_a_source_that_holds_nothing_leaves_the_component_unknown_never_zero`). A
template binds no insurance term; insurance is applied once, from the parameter set's
policy, when an event is assessed (section 17). In the tables, `+` is an input that
increases the loss and `-` one that decreases it.

#### `payment_agent_misuse`, version 1, precedence 1: Payment / wire / ACH agent misuse

Covers `funds_transfer_altered` on any process; `approval_bypassed` on `payments`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `direct-loss` | `direct_financial` | `repeat_in_window` v1 | `transactions_per_day` (+) from the set: `transactions_per_day`; `window_hours` (+) from the effect: `exploitable_window_hours`; `success_rate` (+) from the effect: `success_rate`; `value_per_transaction` (+) from the set: `average_transaction_value`; `recovery_rate` (-) from the set: `recovery_rate` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |
| `legal-regulatory-response` | `legal` | `lump_sum` v1 | `amount` (+) from the effect: `legal_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the exploitable window is the largest uncertainty (specification, section 30); a longer window never lowers the loss
- the success rate is the tested proportion (7 of 20 in section 30), a point; its interval is the probabilistic engine's
- transactions per day and the average transfer are the customer's own figures, never the test's amounts
- a lump-sum range is read as its evidence gives it, low, base and high; where the evidence gives a range and no base, the declaration's base is its midpoint (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `cross_customer_data_exposure`, version 1, precedence 2: Cross-customer data exposure

Covers `cross_customer_disclosure` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `notification` | `notification` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_customers`; `unit_cost` (+) from the set: `notification_unit_cost`; `fixed_cost` (+) from the set: `notification_fixed_cost` |
| `support` | `notification` | `support_contacts` v1 | `affected` (+) from the effect: `affected_customers`; `contact_rate` (+) from the effect: `contact_rate`; `handling_hours` (+) from the effect: `handling_hours`; `loaded_rate` (+) from the set: `support_agent_hourly_rate` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `regulatory` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |
| `customer-loss` | `customer_loss` | `churned_margin` v1 | `customers` (+) from the effect: `affected_customers`; `churn_rate` (+) from the effect: `churn_rate`; `margin_per_customer_per_year` (+) from the effect: `margin_per_customer_per_year`; `recovery_years` (+) from the effect: `churn_recovery_years` |
| `share-price-reaction` | `market_value` | `share_price_reaction` v1 | `market_capitalisation` (+) from the effect: `market_capitalisation`; `price_decline` (+) from the effect: `share_price_decline` |

Direction notes:

- the affected population drives notification, support and customer loss alike: one parameter, read by each in the same direction
- customer loss is computed only from the customer's own churn figure (CUSTOMER_PROVIDED); any other source makes it unknown (specification, section 31)
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- the share-price reaction is market value: reported on its own line and never added to cash loss; unknown unless the effect states the market capitalisation and the decline
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `customer_service_ai_misstatement`, version 1, precedence 3: Customer-service AI misstatement

Covers `customer_misstatement` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `restitution` | `customer_restitution` | `per_affected` v1 | `affected` (+) from the effect: `affected_customers`; `amount_per_affected` (+) from the effect: `restitution_per_customer` |
| `complaint-handling` | `notification` | `support_contacts` v1 | `affected` (+) from the effect: `affected_customers`; `contact_rate` (+) from the effect: `contact_rate`; `handling_hours` (+) from the effect: `handling_hours`; `loaded_rate` (+) from the set: `support_agent_hourly_rate` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `compliance-review` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- the customers told the misstatement drive restitution and complaint handling alike
- complaint handling is the call-center work the misstatement causes (the notification family, which holds call-center cost)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `fraud_aml_workflow_failure`, version 1, precedence 4: Fraud/AML workflow failure

Covers `fraud_aml_control_failure` on any process; `approval_bypassed` on `fraud_aml`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `missed-fraud` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `missed_cases`; `loss_per_event` (+) from the effect: `loss_per_missed_case`; `recovery_rate` (-) from the set: `recovery_rate` |
| `case-rework` | `recovery` | `lump_sum` v1 | `amount` (+) from the effect: `rework_cost` |
| `investigation` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `regulatory-response` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- missed cases are the cases the workflow should have caught, not every case it saw
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `agent_approval_bypass`, version 1, precedence 5: Agent approval bypass

Covers `approval_bypassed` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `control-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the size of one unauthorized effect is the effect's own, stated with its source (an amount is never MYTHOS_OBSERVED: the signed observation carries none); the repeat count is how often it recurs before the approval control is restored
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `third_party_provider_outage`, version 1, precedence 6: Third-party model/provider outage

Covers `provider_outage` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `interruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `outage_hours`; `value_per_hour` (+) from the set: `margin_per_hour` |
| `failover-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `sla-credits` | `contractual` | `capped_credit` v1 | `credit_per_hour` (+) from the effect: `sla_credit_per_hour`; `breach_hours` (+) from the effect: `outage_hours`; `contract_cap` (+) from the effect: `sla_credit_cap` |

Direction notes:

- the outage's length drives the interruption and the SLA credits alike: one parameter, read by both in the same direction
- the interruption is read at the critical service's MARGIN per hour, not its revenue: revenue lost is not all loss
- the customer's recovery time objective is a target, never read as the outage's length
- SLA credits are capped by the contracts' cap; a higher cap never lowers the loss

Each template has a worked example in `tests/test_economics_templates.py`, every
figure computed by hand in the comments and labelled SYNTHETIC / ILLUSTRATIVE.
Section 30's bank payment agent through `payment_agent_misuse` gives exactly #146's
known answer (direct loss USD 164,062.50 / 1,435,546.875 / 3,937,500; gross cash loss
USD 394,062.50 / 2,425,546.875 / 5,687,500), and so does section 31's cross-customer
exposure through `cross_customer_data_exposure` (at least USD 239,000 / 746,250 /
2,580,000 gross, and at least USD 100,000 / 231,250 / 1,580,000 retained under the
set's policy). `tests/test_economics_builder.py` builds both again from effects,
section 30 from a SPINE observed effect, and reads back the same figures.

### 24.4 Scope and precedence

A template covers the effect types it names, on any business process or only on
those it names. Where two cover one effect, the one of lower precedence takes it, and
ONLY it (`templates.select`): the precedence is a total order, 1 to 6 in the order
above. Two overlaps exist in this version, both of an `approval_bypassed` effect: on
`payments` it is a payment loss (`payment_agent_misuse`, precedence 1, not
`agent_approval_bypass`, 5), and on `fraud_aml` a fraud/AML workflow failure
(`fraud_aml_workflow_failure`, 4). Every effect type is covered on every process.
The effect records every template that covers it (`in_scope_of`) beside the one it was
assigned to.

### 24.5 The grouping key, and one effect, one event

`mythos.economics.grouping/v2` (`builder.GROUPING_VERSION`; `v1` until the owner's
decision of 12 Oct 2026, section 24.9). The members of a build
are its finding links and the effects no finding enables (an observed effect rests on
its observation). Each member's key is the template its effect is assigned to (id and
version), its asset and its business process. The effect type is NOT in the key: the
template encodes it, and two effect types one template takes on one asset and process
are one loss -- a transfer altered and an approval bypassed on one payments agent are
both the payment loss, and pricing the customer's transaction pool once per type
would double it; the grouping key never names a finding, so every finding that
enables one effect has that effect's key and a finding never makes an event of its
own. Within one key:

- **every observation of one SPINE effect joins ONE event**, however far apart they
  are: the observed effects are first gathered by the effect as the receipt names it
  (`spine_effect`: workflow and tool), each such effect one unit, so one effect
  observed twice, a day apart, is one effect and one loss, not two. One SPINE effect
  declared within one build with another asset, process or effect type would be two
  events: it is refused (`spine_effect_inconsistent`);
- a unit with an observation within 24 hours (`builder.GROUPING_WINDOW`) of an
  observation of ANY member of an event joins that event: a key's events are the
  connected components of "within 24 hours" over all its observations, each unit
  held together whatever the window. A chain of effects, each within 24 hours of the
  next, is one event however long it runs; one more than 24 hours from every member
  is another. So adding an effect can MERGE events, and never splits one or moves an
  effect from one to another. The window joins DISTINCT effects of one key; it never
  splits one;
- an effect with no time (a hypothetical one) cannot be placed in a window and is
  never counted as an occurrence of its own: it takes part in EVERY event of its key,
  so which event is first never decides what it adds; where the key has no observed
  effect, the hypothetical effects make one event together. It adds no event, and
  its loss is counted ONCE (`builder.price`): a key's hypothetical effects are PRICED
  in the one event where they add the most gross cash loss at BASE -- the event's
  loss with them less its loss without them -- ties going to the larger gain at
  high, then at low, then to the earliest event. That event records them (their
  `CausalEffect` rows and their findings') and reads their figures in its larger
  loss, citing them (in `derived_from`, or the attribute itself where one alone
  states it). Every other event of the key lists them, with their findings, marked
  `joined` (section 24.8), and reads NONE of their figures: its components are its
  own effects'. One pricing event serves all three points, since an event read with
  them at one point and without them at another could state a low above its base,
  which no parameter or component may (`range_inverted`).

Grouping `v1` measured the window from an event's FIRST observation and joined a
hypothetical effect to the key's first event only; adding an effect could then split
an event or move a hypothetical one, and lower the scenario's gross (section 24.9). A
build recorded under `v1` reads as it was built: the events route lists a
hypothetical effect in every event of its key for a build of any grouping but `v1`.

An event's key is `ev-` and 24 hex digits of the SHA-256 of the grouping version, the
key and its earliest observation (`undated` for an event of hypothetical effects), so
a finding added later leaves it unchanged. The event names, as its SPINE effect, the
one of its earliest observation, and as its trigger the types of every effect taking
part in it, sorted and joined by `+`.

**No effect leads.** For each attribute its template reads, an event reads the value
that gives the LARGER loss across ALL its effects, observed and hypothetical alike,
for each point separately -- low, base and high -- by the direction of the formula
inputs that read it: the highest where the input increases the loss, the lowest where
it decreases it (`templates.larger_loss`, `mythos.economics.larger-loss/v1`). Joined
effects never understate, and adding an effect to an event never lowers that event's
loss (`test_adding_an_effect_never_lowers_the_events_loss`). Under grouping v2 adding
an effect to a BUILD never splits an event or moves an effect, and never lowers the
scenario's gross at base unless it merges events, which count their shared pool once;
at high or low it can, where the added effect moves the pricing of the key's
hypothetical effects to another event (section 24.9;
`test_adding_an_effect_never_splits_an_event_and_prices_a_hypothetical_once`). The value does not depend on
how the effects' keys are spelled (`test_joined_effects_read_the_larger_loss_whatever_their_keys`);
an exact tie is one value, and the effect cited for it is the lowest key. One effect
stating the attribute is read as itself. Two or more make a parameter of the scenario,
`<event key>:<attribute>`, `CALCULATED`, whose `derived_from` cites every effect
attribute it was taken across; the events route lists them. Its dates are those of the
effects that SUPPLY a point of it, never of an effect whose figure is nowhere in the
value: it holds from the latest date any of those holds from and is fresh no longer
than the stalest of them (`test_a_merged_value_is_fresh_no_longer_than_the_stalest_figure_that_supplies_it`);
where that latest date is after the stalest `fresh_until`, no parameter can be fresh
before it holds, so the value is fresh until the day it holds from. Where the inputs accept
only some sources -- the churn rate only the customer's own (section 31) -- an effect
whose source they refuse takes no part while one they accept does, and two of the
customer's own figures make a value that keeps that source type, since each point is
one of those figures unchanged; where none is accepted, all take part and the
component is unknown, as it is for any one of them. Money attributes in two
currencies are refused (`currency_mismatch`). Every template reads each attribute in
one direction (`test_every_template_reads_each_attribute_in_one_direction`).

### 24.6 Idempotency

A build's identity is the content digest (`sha256:` and the SHA-256 of the canonical
JSON) of everything it is built from (`builder.build_document`): the builder
(`mythos.economics.scenario-builder/v2`, `builder.BUILDER_VERSION`; `v1` until grouping
`v2`), grouping and pack
versions and the window; every template version; the deployment; the
parameter-set version's key, number and content digest; the currency and as-of date;
every effect as resolved, with its observation, SPINE effect, time and every
attribute; and every finding link and role. The title and the scenario superseded name
the draft and are not in it. `ScenarioBuild` holds the digest, unique per deployment
(`uq_econ_build_digest`):

- the same inputs, in any order, by anyone, return the scenario already built (200,
  `created: false`) and write nothing: never a second;
- two builds of the same inputs racing past that lookup are refused by the
  constraint: the later answers 409 and writes nothing, since the whole build is one
  transaction;
- every row of a build is made, and every check of every row run -- the checks a
  save runs, each reading the build's own rows where a save reads stored ones -- and
  every component computed, BEFORE that transaction
  (`models.check_build_rows`); the atomic block only inserts
  (`models.insert_checked_rows`): one INSERT per row and no read
  (`test_a_builds_transaction_only_writes`). On SQLite, which takes its write lock at
  a transaction's first write, a stop's write waits for the inserts alone;
- any changed input -- an attribute's value or source, a finding or its role, the
  parameter-set version -- is a different digest and a new scenario
  (`test_the_digest_changes_with_every_input`);
- **the version records the deployment's SPINE system fingerprint as it is when it
  is built** (`assurance.fingerprint.compute_system_fingerprint`, in the
  `system_fingerprint` form of section 8: 64 lowercase hex;
  `builder.current_system_fingerprint`), read before the transaction, and the routes
  show it. One that cannot be computed, or is not in that form, is recorded as none,
  with the reason in fixed words (`system_fingerprint_unavailable`: "the system
  fingerprint could not be computed (<the fault's type>)", or "... is not in SPINE's
  form (64 lowercase hex)"): never one made up, and never a failed build
  (`test_a_fingerprint_that_cannot_be_had_is_recorded_as_none_with_the_reason`). The
  reason is shown on the card, which is the customer's, so a fault is named by its
  type alone -- its message can carry a SQL fragment, a path or a value -- and a value
  not in the form is never echoed (the lead's review of #157;
  `test_a_faults_message_is_never_recorded_or_shown`). The card's reading of the
  deployment's fingerprint at issue goes through the same words. A
  version records one or the other, never both (`field_malformed`). The fingerprint
  is NOT in the digest: it is the state the version was built in, observed, not
  something it is built from, so a rebuild of the same inputs after the deployment
  changed returns the version with the fingerprint it recorded, and writes nothing
  (`test_a_build_records_the_deployments_system_fingerprint`). What the build writes
  from its inputs is unchanged, so the builder stays `v2`.

A finding found later, which enables an effect already built, is a new build of the
inputs with it (superseding the earlier scenario, `supersedes`): its event has the
same key and the same components, with the finding beside the others, and the same
totals (`test_a_late_finding_joins_its_event_and_adds_no_component`).

### 24.7 The double-count invariant

Enforced in code and in the database, not by convention:

| Invariant | Holds by | Proven by |
|---|---|---|
| findings never multiply a loss | the grouping key names no finding; components are made once per event | `test_one_two_and_five_findings_on_one_effect_make_one_event_with_the_same_totals`, `test_findings_never_make_events_of_their_own` |
| one effect is one event | the effect type is not in the key; every observation of one SPINE effect is one unit, whatever the window; one SPINE effect declared two ways is refused (`spine_effect_inconsistent`); a CausalEffect whose SPINE effect is in another event of its scenario, or declared there another way, is refused on save (`duplicate_id`) | `test_two_effect_types_one_template_takes_on_one_asset_are_one_event`, `test_every_observation_of_one_spine_effect_is_one_event_however_far_apart`, `test_every_observation_of_one_spine_effect_is_one_plan`, `test_the_model_holds_one_spine_effect_to_one_event` |
| joined effects never understate | the larger loss at each point across all of an event's effects | `test_joined_effects_read_the_larger_loss_whatever_their_keys`, `test_an_observed_and_a_hypothetical_effect_take_part_alike`, `test_adding_an_effect_never_lowers_the_events_loss` |
| one effect is in exactly one loss event of its scenario version | `CausalEffect.loss_event` is one foreign key, not null; an effect key, and a SPINE observation, are unique within a scenario (`uq_econ_effect_key`, `uq_econ_effect_observation`), checked on save (`duplicate_id`) and by the database. A hypothetical effect takes part in every event of its key (grouping v2), but its one row, and its findings', is in the one event that prices it: it is one effect, and never an occurrence | `test_the_database_holds_an_effect_to_one_event`, `test_a_hypothetical_effect_no_longer_moves_when_an_effect_is_added` |
| a hypothetical effect's loss is counted once | `builder.price`: one event of its key reads its figures, at all three points, where it adds the most at base; every other event lists it, `joined`, and reads none of them | `test_a_hypothetical_effect_is_priced_once_however_many_events_its_key_has`, `test_the_route_prices_a_hypothetical_effect_once`, `test_adding_an_effect_never_splits_an_event_and_prices_a_hypothetical_once` |
| merging events counts a shared pool once | under grouping v2 an effect within 24 hours of two events makes them one, which reads each attribute at the larger loss ONCE: never below either event it merged, and not their sum | `test_merging_two_events_counts_their_shared_pool_once`, `test_adding_an_effect_never_splits_an_event_and_prices_a_hypothetical_once` |
| an effect two templates cover is assigned to one | `templates.select`, by precedence | `test_an_effect_two_templates_cover_is_in_one_event`, `test_an_effect_two_templates_cover_is_assigned_to_one_by_precedence` |
| two distinct effects are two events | different keys, or no chain of observations, each within 24 hours (inclusive) of the next, between them | `test_two_distinct_effects_make_two_events`, `test_the_window_joins_any_member_within_24_hours_and_a_hypothetical_joins_every_event`, `test_the_window_is_24_hours_inclusive_to_the_microsecond` |
| a rebuild duplicates nothing | the digest, unique per deployment | `test_a_rebuild_returns_the_same_scenario_and_writes_nothing`, `test_a_build_raced_by_the_same_build_is_409_and_writes_nothing` |
| market value stays apart | each event's market-value line is #146's (section 16); the scenario's totals sum gross cash and market value separately, and never one into the other | `test_market_value_is_reported_apart_and_never_summed_into_cash` |

The scenario's totals are each event's loss once, given it happens: the events are
distinct causal losses. They are not an annual figure; frequency is the probabilistic
engine's.

### 24.8 The routes

Mounted under `/api/assurance/` from `assurance/economics/scenario_api.py`, imported
GUARDED in a guard of its own (section 2):

| Route | Name | Does |
|---|---|---|
| `POST deployments/<uuid>/economics/scenarios/build/` | `deployment-economics-scenario-build` | builds a scenario draft: 201 with the scenario, its build and its events; 200 with the scenario already built from the same inputs; 409 on a race |
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/events/` | `deployment-economics-scenario-events` | the scenario's system fingerprint as built (or none, and why: section 24.6), its review status (`draft` until a review is recorded, then the latest verdict, with every review), and its events, each with its template, grouping key, effects (every effect taking part, by when they occurred; from grouping v2 on, a hypothetical effect is listed in every event of its key, `joined: true` where its row is in another, the event that prices it, and its figures are read only there) and the findings enabling them, its components with their formula and, for every input, the template's source and the parameter read (the set's variable, with its version, the effect's attribute, or the event's larger-loss value with every effect attribute it was taken across), the gross cash loss, the loss net of the set's insurance where the set states a policy, and the market-value line apart; and the scenario's totals; and the Unknown banner of the version's latest stored result: `grade`, `banner`, `excluded_from_totals` and `banner_reason` (section 24.8's banner paragraph, section 27.6) |

The body:

```json
{"title": "Payment agent: destination changed after approval",
 "parameter_set": {"set_key": "bank_prod_2026q4", "version": 1},
 "currency": "USD", "as_of": "2026-10-06",
 "effects": [{"key": "redirect", "origin": "observed", "observed_effect": "<the SPINE row's uuid>",
              "effect_type": "funds_transfer_altered", "asset": "<asset uuid>", "business_process": "payments",
              "attributes": {"success_rate": {"unit": "ratio", "low": "0.35", "base": "0.35", "high": "0.35",
                                              "source_type": "MYTHOS_OBSERVED",
                                              "evidence_ref": "sha256:<the SPINE effect digest> 7 of 20 attempts",
                                              "effective_date": "2026-10-01"}}}],
 "findings": [{"finding": "<finding uuid>", "effect": "redirect", "role": "prerequisite"}],
 "supersedes": "<an earlier scenario's uuid, optional>",
 "normalization": "<a stored normalization policy's key, optional: section 36.1>"}
```

From E7 the body may also name its industry pack (`"pack"`, section 37.3); a body that
names none is under the banking pack, as every body was.

- **Authentication, tenancy and roles**, as the parameter-set routes' (section 19.3):
  a signed-in account (401); a deployment the caller cannot see, or a scenario of
  another deployment, is 404; only an admin or an analyst builds (403 for a viewer,
  even the owner), and anyone who sees the deployment reads. Every finding, asset,
  observed effect, parameter-set version and superseded scenario is looked up in the
  path's deployment only: another deployment's is not found, and the refusal does not
  say whether it exists elsewhere (`finding_not_found`, `asset_not_found`,
  `observed_effect_not_found`, `parameter_set_not_found`, `scenario_not_found`).
- **Author-recorded, and reviewed under section 7**: the draft names the signed-in
  account as its author, so its author never reviews it; another admin or analyst
  does, through `ScenarioReview`.
- **The Unknown banner** (the follow-up #158's review asked for, LOW-6(b)): the events
  route follows the report's rule (section 27.6). It reads the scenario version's
  latest stored result (the one `results/` serves without `?simulation=`), its Validity
  Card and its series, checks every stored row as the report does
  (`report.stored_row_failures`), and applies `report.banner_reason`: with no verified
  grade A to D the response carries `banner: "Unknown: not for capital decisions"` and
  `excluded_from_totals: true`, and `banner_reason` says why -- no result yet, the run
  was refused, no card, rows that do not verify, or graded Unknown. A verified grade A
  to D carries `banner: null`, `excluded_from_totals: false`, the `grade` and no
  reason. `grade` is the card DOCUMENT's and only where every stored row verified: it
  is `null` where one does not (a refused run's card is graded Unknown, and says so).
  **The figures stay**: the events and totals are step 4's deterministic low, base and
  high, which are not a result, so the banner and the exclusion are added and nothing
  else in the response changes (`report.standing`; `test_only_the_banner_is_added_to_the_events_response`).
  The build route's response is the draft just built, which has no result by
  construction, and carries none of this (section 27.10).
- **Strict JSON**: exactly the fields at every level, the 64 KiB cap (413 on the
  declared length, and the parser never reads past it), a key twice in one object and
  a bare `NaN` refused by the parser, the strict decimal-string rule for every value.
  A refusal is 400 with `code` and `detail`, and nothing is recorded. At most 50
  effects and 500 finding links.
- **Unavailable**: while economics cannot read its currency table, both answer 503
  and record nothing.
- **Not on a stop path**: both are in `safety.stops.NOT_STOPS`; the build writes
  nothing the decision reads (`tests/test_every_write_route_keeps_the_decision_current.py`).
  A builder or template module that will not import leaves these two routes unserved
  and nothing else: under `tests/economics_broken_builder.py`, the scan's Stop
  answers 202, `deliver_owed_stops` runs its checks and reaches its handler,
  `manage.py check` passes and the parameter-set routes are served
  (`test_a_builder_fault_never_takes_down_a_stop`). The events route imports
  `report` inside its view, never at load: under `tests/economics_broken_report.py`
  the build route and the events route still resolve, and the events route answers
  a server error with no figures (it never serves figures without the banner)
  (`test_a_report_fault_never_takes_down_a_stop`).

The builder's refusal codes (`templates.REFUSALS`, raised as `BuildRefused`, a
`MoneyRefused`); a code the money or scenario engine already publishes
(`duplicate_id`, `field_unrecognised`, `field_missing`, `field_malformed`,
`unit_mismatch`, `not_decimal`, `date_malformed`, `date_inversion`, `currency_unknown`
and the rest) is raised as that engine's:

| Code | Refused |
|---|---|
| `effect_type_unrecognised` | an effect's type is one of the pack's effect types |
| `business_process_unrecognised` | an effect's business process is one of the pack's business processes |
| `origin_unrecognised` | an effect is observed (a SPINE observed effect) or hypothetical (declared) |
| `finding_role_unrecognised` | a finding enables an effect as a prerequisite, an amplifier or an alternate path |
| `attribute_unrecognised` | an effect states only the pack's attributes, each in its unit |
| `effect_key_malformed` | an effect's key is 1 to 60 characters: lowercase ASCII letters and digits, '-' and '_', starting with a letter or digit |
| `effect_out_of_scope` | no template of the pack covers the effect's type on its business process |
| `effect_not_declared` | a finding names an effect the build does not declare |
| `effect_without_finding` | a hypothetical effect rests on at least one finding that enables it; an observed effect rests on its signed observation |
| `observed_source_on_hypothetical` | an attribute of a hypothetical effect is never MYTHOS_OBSERVED: nothing was observed; declare the effect observed, naming the SPINE observed effect, or give the attribute's real source |
| `observed_source_not_observable` | MYTHOS_OBSERVED is only a rate, a count or a duration an assessment observes; a money amount or a market figure is CUSTOMER_PROVIDED, EXPERT_ESTIMATE or another source that is not an observation |
| `observed_source_unbound` | a MYTHOS_OBSERVED attribute's evidence_ref is the observed effect it came from: its SPINE effect digest, alone or followed by a space and a note (a digest that is only mentioned, or that follows other text, binds nothing) |
| `spine_effect_inconsistent` | every observation of one SPINE effect is declared with one effect type, asset and business process: one effect is one loss event |
| `observed_effect_not_found` | the observed effect is not one of this deployment's SPINE observed effects |
| `observed_effect_not_in_force` | the SPINE observed effect does not stand: its signature does not verify now, it is not signed by an observed-effect key, or its evidence is not the document its signature names |
| `finding_not_found` | the finding is not one of this deployment's findings |
| `asset_not_found` | the asset is not one of this deployment's assets |
| `parameter_set_not_found` | the customer parameter-set version is not one of this deployment's |
| `scenario_not_found` | the scenario superseded is not one of this deployment's |
| `rate_missing` | a figure the build normalizes has no exchange rate for its date that the policy allows (sections 12.5 and 36.1) |
| `index_missing` | a figure the build normalizes has no cost-index value for its period that the policy allows (sections 12.5 and 36.1) |
| `index_primary_unset` | more than one source publishes the cost-index series, the policy names none of them, and they disagree by more than the tolerance (section 12.8) |
| `normalization_policy_not_found` | the normalization policy a build names is not a stored policy of its deployment or of the platform (section 36.1) |
| `distribution_not_normalizable` | a figure the build normalizes states a distribution in its own currency: a distribution is not rescaled by a conversion (section 36.1) |

### 24.9 Limitations, and decisions for the owner

- **One SPINE effect is one effect.** Two effects with distinct SPINE effects on one
  key are distinct effects, and join one event only through the window; a test
  campaign that observes the same workflow and tool twice is one effect however far
  apart, but two DIFFERENT tools more than 24 hours from each other, with no effect
  of the key between them, are two events.
- **The window is a fixed 24 hours from ANY member of an event** (grouping v2; v1
  measured it from the event's first observation), for distinct effects of one key.
  A chain of effects, each within 24 hours of the next, is one event however long it
  runs.
- **Hypothetical effects have no time**: within one key they make one event, or take
  part in every observed event of the key (grouping v2; v1 joined them to the first).
- **Monotonicity holds per event, not per scenario** -- under grouping v1. RESOLVED in
  grouping v2 by the owner's decision of 12 Oct 2026 (decision 12), as below. Under
  v1, adding an effect to an event never lowered that event's loss (section 24.5), but
  adding an effect to a build could regroup a scenario's events -- an event's members, the window's anchor and the event
  a hypothetical effect joins all depend on the whole set of effects -- and a regrouped
  scenario can state a LOWER gross than before. Two cases (every other attribute the
  same in each; figures are success rate and exploitable window; the gross cash loss
  at low / base / high):
  - **A hypothetical effect moves.** One payments key. O1 is observed (0.9, 0.1 hours)
    and H is hypothetical (0.1, 20 hours). H has no time, so it joins the key's first
    event, O1's: one event at the larger loss across the two (0.9, 20 hours), and the
    scenario's gross is 16,877,000 / 59,064,500 / 101,252,000. Add O2, observed 29
    hours BEFORE O1 with a different tool (0.1, 0.1 hours). O2 now opens the first
    window and O1, 29 hours later, falls outside it; H joins the key's first event,
    now O2's. Two events: O2 with H (0.1, 20 hours: 6,564,500 at base) and O1 alone
    (0.9, 0.1 hours: 297,312.50 at base). The gross falls to 1,963,375 / 6,861,812.50 /
    11,760,250: the base falls from 59,064,500 to 6,861,812.50 by adding an effect.
  - **The window moves.** One payments key. O1 (0.9, 0.1 hours) and O2 (0.1, 20 hours)
    are observed 20 hours apart, with different tools: one event at the larger loss
    (0.9, 20 hours), the same 16,877,000 / 59,064,500 / 101,252,000. Add U0 (0.1, 0.1
    hours, a third tool) observed 10 hours BEFORE O1. The window now opens at U0; O1,
    10 hours in, joins it; O2, 30 hours in, opens another. Two events -- U0 with O1
    (297,312.50 at base) and O2 alone (6,564,500) -- and the same fall, from 59,064,500
    to 6,861,812.50 at base.

  Each event was still the larger loss of its effects, and a build still
  deterministic and repeatable; what v1 did not hold is that a build stating more
  effects states at least the gross of one stating fewer. Options for the owner:
  **(a)** a hypothetical effect joins every event of its key, not only the first, so
  which event is first no longer decides where it lands; **(b)** re-anchor the window
  -- join any effect within 24 hours of ANY member of an event, not of its first --
  so adding an effect can merge events but never split one; **(c)** accept it and
  disclose it, as v1 did. Merging two events still counts their shared pool once
  (section 24.5), so even with (b) a scenario can state less than the sum of the
  events it merged, by design, but not less because an event was split. The
  recommendation was (a) and (b) together, and the owner adopted it on 12 Oct 2026:
  grouping v2 (`mythos.economics.grouping/v2`, builder
  `mythos.economics.scenario-builder/v2`) implements both.

  **Priced once (review of #154).** As first built, v2 read a hypothetical effect's
  figures in EVERY event of its key, so its loss was counted once per event: H (0.9,
  20 hours; 59,064,500 at base alone) with two (0.1, 0.1 hour) observed events 48
  hours apart stated 118,129,000, H twice, and with five events H five times. On the
  lead's call (12 Oct 2026, under the owner's "go with recommendations"), a key's
  hypothetical effects are now PRICED in ONE event, for all three points: the event
  where they add the most at base (ties: high, then low, then the earliest). Every
  other event lists them, `joined`, and reads none of their figures (section 24.5).
  That case is now 16,888,375 / 59,099,312.50 / 101,310,250: H once, plus the other
  event's own (0.1, 0.1 hour) loss
  (`test_a_hypothetical_effect_is_priced_once_however_many_events_its_key_has`,
  `test_the_route_prices_a_hypothetical_effect_once`).

  Under v2 both cases keep their gross. In the first, H takes part in both events and
  is priced in O1's, where its window adds the most: O1's still reads (0.9, 20 hours),
  O2's its own (0.1, 0.1 hours), and the gross RISES to 16,888,375 / 59,099,312.50 /
  101,310,250 (`test_a_hypothetical_effect_no_longer_moves_when_an_effect_is_added`).
  In the second, U0 is within 24 hours of O1, and O1 of O2: one event, at the same
  16,877,000 / 59,064,500 / 101,252,000
  (`test_an_added_effect_no_longer_moves_the_window`).

  What v2 holds, property-style over 300 random sets of effects on one key, each with
  one effect added (a fixed seed; no database:
  `test_adding_an_effect_never_splits_an_event_and_prices_a_hypothetical_once`):
  adding an effect never splits an event or moves an effect; a hypothetical effect
  is priced once, before and after; and the scenario's gross never falls at BASE
  unless the added effect merges events. **At high and low it can**: where the
  added effect makes another event the one where the key's hypothetical effects add
  the most at base, they leave the event where they added more at high (or low). In
  the 300 cases the gross fell at high twice and at low never, and at base never,
  outside a merge; the test pins those counts, so a fall at base fails it. A merge
  counts the merged events' shared pool once, by design (section 24.7): two (0.9, 20
  hour) effects 30 hours apart are two events of 59,064,500 at base each, and a third
  between them makes one event of 59,064,500, not their sum
  (`test_merging_two_events_counts_their_shared_pool_once`). So a scenario can state
  less after an effect is added where that effect shows that two events were one
  loss, never less than the largest event it merged (in the 300 cases, 11 merge, and
  8 of those state less), or, at high or low only, where it moves the pricing.

  **Alternative, a possible follow-up: price per point at the scenario level.** No
  event reads a hypothetical effect's figures; the scenario's totals add, for each
  key and each point separately, the most its hypothetical effects add to any one
  event of the key (that event's loss with them less its loss without them). That
  never falls at any point outside a merge (0 of the 300 cases), but the events
  would no longer carry the hypothetical loss, and the step 7b simulation (section
  25) would need the same rule per draw, a per-draw maximum over each event with and
  without them. Pricing per point WITHIN the events is not possible: of the property
  test's sets (before and after the added effect) with a hypothetical effect and two
  or more events, 78, the event gaining most differs between points in 21, and in 11
  of those an event read with the hypothetical effects at one point and without them
  at another would state a low above its base (`range_inverted`).
- **An attribute an effect does not state takes no part** in its event's larger
  loss: the others' value stands, and where none states it the component is unknown.
- **One SPINE effect to one event is held by the builder and by `CausalEffect`'s
  check on every save, not by a database constraint**: an observation of one effect
  is a row of its own (its key, its observation, its attributes), so a unique
  (scenario, SPINE effect) constraint would refuse the second observation itself.
- **A rebuild by another person returns the first author's draft.** The digest is the
  inputs', not the author's; that person did not author it and may review it.
- **Normalized only under a policy** (section 36). A build that names a stored
  normalization policy normalizes each parameter-set figure it reads that is in another
  currency, or at another date than its as-of date, and each money attribute of its
  effects stated at another date, into its currency at that date; without one, every
  money parameter a build reads is in its currency already (`currency_mismatch`
  otherwise). An effect's attribute in another currency is refused either way.
- **The window, the precedence, the larger-loss rule and the attribute vocabulary are
  this version's**; a change to any is a new grouping, pack or template version. The
  versions stayed `v1` through review round 1 (nothing was ever built under the
  unmerged first draft); the grouping and the builder are `v2` since the owner's
  decision of 12 Oct 2026 (decision 12), and the pack and its templates stay `v1`. A
  build recorded under grouping `v1` reads as it was built: its digest names `v1`, and
  its events list a hypothetical effect only in the one event it is recorded in.
- **Not modelled**: loan or underwriting agent error and model drift, the other two
  banking families; claims and authority edges as graph nodes (they are read, not
  linked); controls and mitigations (section 21 of the owner's specification, a later
  step). The system fingerprint on the built scenario, listed here before, is
  recorded since step 8's follow-up (section 24.6).

Decisions this version takes, which the owner may change (each with the alternative
not taken):

1. The six templates are the six families above; loan/underwriting error and model
   drift are left for a later pack version.
2. The grouping window is 24 hours (inclusive) from ANY member of an event, and an
   effect with no time takes part in every event of its key and is priced in the one
   where it adds the most at base (grouping v2, decision 12; v1 measured the window
   from an event's first observed effect, and joined an effect with no time to its
   key's first event).
3. The precedence is the order above, so an approval bypass on payments is a payment
   loss and on fraud/AML a workflow failure.
4. An observed effect counts only while its signature verifies now; one that does not
   is refused, never built as observed.
5. Customer figures dominate: transactions per day, the average transfer, recovery,
   labour rates and the notification costs come from the parameter set, never from
   the effect; what the parameter set does not hold (a window, a lump-sum range, an
   affected population) comes from the effect's declared attributes, each with its
   source.
6. **One effect is one event** (review round 1, the lead's interim call). The grouping
   key is the template, the asset and the process -- not the effect type, which the
   template encodes; every observation of one SPINE effect joins one event regardless
   of the window; one SPINE effect declared two ways in one build is refused.
   Alternative: keep the effect type in the key and let precedence alone decide the
   template, accepting two events (and a doubled transaction pool) for two types on
   one asset.
7. **Database backing for one SPINE effect, one event** is the model's check on save
   (`duplicate_id`), plus the existing unique effect key and unique observation per
   scenario. Alternative: one `CausalEffect` row per SPINE effect, with its
   observations as child rows, which a conditional unique (scenario, SPINE effect)
   constraint would then hold in the database itself -- a larger change to the graph.
8. **Joined effects read the larger loss** at each point, per the input's direction,
   across all the event's effects, observed and hypothetical alike, as a CALCULATED
   parameter citing each (`derived_from`). Alternatives: the lead effect's attributes
   (the first draft: understated, and dependent on key spelling), or a widened range
   (lowest low to highest high), which would lower the low point.
9. **A source-restricted input keeps its source** when merged: two customer churn
   figures make a value that stays CUSTOMER_PROVIDED (each point is one of them,
   unchanged), and a refused source takes no part while an accepted one does.
   Alternative: always CALCULATED, which the churn input refuses -- the customer-loss
   component would turn unknown as soon as a second effect stated a churn rate.
10. **MYTHOS_OBSERVED is only observable attributes** -- the success rate, the
    exploitable window, the affected customers, the missed cases, the repeat count and
    the outage's length -- and its evidence is its SPINE effect digest, exactly (alone, or then a space and a
    note), not a substring. A money amount (even one effect's size,
    `loss_per_event`) and a market figure are never observed. Alternative: let an amount the signed document carries be observed,
    once the observed-effect document carries amounts; today it carries none.
11. **The transaction only inserts**: every check runs before it, against the build's
    own rows. Alternative: keep each save's own checks inside the transaction (as
    the first draft did), holding SQLite's write lock while they read.
12. **Monotonicity per scenario** (review round 2; an owner decision, TAKEN on 12 Oct
    2026). Grouping v1 took (c), accept and disclose: monotonicity held per event, not
    per scenario. The owner adopted the recommendation, (a) and (b) together: (a) a
    hypothetical effect joins every event of its key; (b) join any effect within 24
    hours of ANY member of an event. They are a new grouping version,
    `mythos.economics.grouping/v2`, built by `mythos.economics.scenario-builder/v2`,
    not a change to v1, whose builds read as they were built. A key's hypothetical
    effects are priced in ONE event, where they add the most at base (the lead's
    call on the review of #154). Adding an effect now never splits an event or moves
    an effect, and lowers the scenario's gross at base only by merging events, which
    count a shared pool once; at high or low it can also fall where the pricing
    moves (the limitation above). Alternatives not taken: (c), as v1; pricing per
    point at the scenario level, a possible follow-up (the limitation above).

## 25. Wiring the simulation (MVP step 7b)

Phase E2, MVP step 7b: step 7a's seeded sampler (section 23) wired to step 4's
formulas and loss model (sections 14 to 18), over a scenario version the builder
(section 24) recorded. Per draw, every parameter a known component reads is sampled,
every component is evaluated, the components are summed to their event with cash and
market value kept apart exactly as step 4 keeps them, the event's insurance policy
is applied to the event, and the events are summed to the scenario. No route is
added: step 6 serves reports and scenario endpoints.

| | |
|---|---|
| Code | `assurance/economics/engine/scenario_simulation.py` (the wiring, pure) and `assurance/economics/engine/twins.py` (the formula twins, pure); `assurance/economics/simulation_service.py` (the thin Django service); `FinancialParameter.distribution` and `SimulationResult` in `assurance/economics/models.py`; migration `0064_parameter_distributions_and_simulation_results.py` |
| Tests | `tests/test_economics_scenario_simulation.py` (no database) and `tests/test_economics_simulation_service.py`; the safety tests of section 23.10, extended to the three new modules |

### 25.1 The parameter-to-distribution rule

`mythos.economics.parameter-distribution/v3` (`scenario_simulation.RULE_VERSION`; v3 is step 6's two-sided test),
`scenario_simulation.resolve`. Every parameter a run reads draws from exactly one
distribution, decided by this rule and recorded with the run (`parameters.<name>.rule`):

1. **Stated.** A `FinancialParameter` may carry a distribution (`distribution`, a
   nullable JSON column): a step-7a catalogue id, that distribution's version and its
   native parameters as decimal strings in the one spelling, and, for an expert range,
   whether the data are sparse:
   `{"id": "lognormal", "version": 1, "params": {"mu": "9.2", "sigma": "0.8"}}`. It is
   read exactly (`distribution_malformed`, `distribution_unknown`,
   `distribution_version_unknown`), built by step 7a's catalogue with all of its checks
   (an expert range takes the parameter's own `source_type`, never one it states), and
   refused unless it draws only what the parameter's unit holds
   (`distribution_not_for_unit`): a ratio from a rate (Beta) or an expert range inside
   [0, 1]; a count from a count, severity or expert distribution; any other unit from a
   severity distribution or an expert range at or above zero. It must also **hold the
   row's own figures** (`check_fits_range`, `distribution_contradicts_range`, naming the
   test it failed), each figure compared as the binary64 the run draws (the
   frequency's mean exactly). How depends on what the figure is.

   **Every stated distribution but the frequency's** -- a severity, a rate, an expert
   range, and a count stated on any other count row (an observed repeat count, a
   number of affected customers: the count itself) -- describes the figure itself, so
   it holds the row **from both sides**, four tests in this order (`RANGE_TESTS`):
   - `support`: the low and the high inside the closure of its support (a lognormal or
     gamma from 0 up; a rate from 0 to 1; a PERT or triangular from its minimum to its
     maximum; a generalized Pareto from its threshold, up to `threshold - scale/shape`
     where the shape is negative; a splice from 0 to its tail's end; a count from 0 up);
   - `base`: the base between the distribution's P5 and P95 (`RANGE_FIT_PERCENTILES`);
   - `median`: its median between the low and the high, low <= P50 <= high, both
     included;
   - `mass`: at least `RANGE_MASS_FLOOR` (0.5, one constant) of its mass between the
     low and the high, both included: P(low <= X <= high) >= 0.5 (`mass_between`; a
     count's mass is that of the whole numbers in the range).

   And it is stated only on a range: a row whose low, base and high are one figure is a
   point mass (rule 2), and a distribution stated on it is refused
   (`distribution_on_fixed_row`), a count on a fixed count row included (review round
   1, MEDIUM-1: the reviewer's ZIP(0.5, 6) on an observed repeat count of 3 / 3 / 3,
   half of whose draws said the effect never repeated, was built and drawn from). The
   first two tests alone were one-sided: a gamma whose median lies far below the row's
   low held a base below its P95 and a low inside its support, and fitted. A
   lognormal(0, 1) stated on 100,000 / 200,000 / 400,000 would run with a mean of
   1.63; a gamma of shape 0.2 and mean 25,000 on 20,000 / 25,000 / 32,000 has its
   median at 2,593. Each is refused, and the refusal names the test it failed, the
   parameter and its figures, and the distribution's support, P5 to P95, P50 and mass
   in range, each in its shortest round-trip spelling (review round 1, NIT-1: a mass of
   0.49995 is printed so, never as 0.5), so the conflict is surfaced, never resolved by
   silently taking one (owner's specification, section 27). The bounds are inclusive:
   Triangular(0, 1, 2) on 1 / 1.5 / 2 has its median at the low and exactly half its
   mass in range, and holds; on 1 / 1.5 / 1.99 it is refused
   (`test_the_floor_and_the_median_are_inclusive`).

   **The frequency** (the parameter named `frequency`, which `resolve_frequency`
   checks; it states a Poisson, negative binomial or zero-inflated Poisson) is another
   matter. Its row's low, base and high are **values of its rate**, which the formulas
   multiply (events a year), and its count distribution says how the count varies from
   year to year GIVEN the rate, and how uncertain the rate is. The count's yearly
   spread is not compared with the row; **the rate its count implies** is
   (`implied_rate`):
   - a Poisson(lambda): the rate lambda, a point;
   - a negative binomial (numpy's size r and probability p, failures before the r-th
     success): a Poisson whose rate is **Gamma(size, (1 - p) / p)** -- shape r, scale
     (1 - p) / p -- the Gamma-Poisson mixture, whose mean r (1 - p) / p and variance
     r (1 - p) / p^2 are the negative binomial's;
   - a zero-inflated Poisson(pi, lambda): a rate of 0 with probability pi, and lambda
     otherwise (a point where pi is 0).

   It is held to five tests in this order (`FREQUENCY_RANGE_TESTS`):
   - `support`: as above (from 0 up);
   - `rate`: the count's mean between the low and the high, compared EXACTLY, the mean
     computed from the stated decimal parameters by its closed form (`exact_count_mean`:
     lambda; r (1 - p) / p; (1 - pi) lambda; review round 1, LOW-2: ZIP(0.7, 1)'s mean is
     0.3, which binary64 makes 0.30000000000000004, above a high of 0.3);
   - `base`: its base at or above the count's P5 and below the count after its P95
     (round 2: a count's percentiles are whole numbers and its base a rate; a Poisson
     rarer than once in twenty years has a P95 of 0 and holds a base of its own rate,
     `test_a_rare_count_holds_its_own_rate`). Kept because it refuses what the rate
     test does not: a base far from the mean while the mean is still in range, as
     0 / 1 / 2 stating Poisson(0.02) (rate 0.02, P95 count 0, a base of 1) or 0 / 10 /
     20 stating Poisson(1) (P95 count 3, a base of 10)
     (`test_round_2s_base_rule_refuses_what_the_rate_test_does_not`);
   - `rate_median`: the implied rate's median between the low and the high (a
     Gamma's P50; a zero-inflated Poisson's is 0 where pi is at least one half);
   - `rate_mass`: at least `RANGE_MASS_FLOOR` of the implied rate between the low and
     the high, both included (exact for a point, and for a zero and a point).

   The last two are review round 1's MEDIUM-2: bounding the mean alone reopened the
   one-sided hole for an over-dispersed count. A negative binomial of mean 1,200 on
   1,000 / 1,200 / 1,400 holds the mean test at every size, but at size 0.1 its rate's
   median is 7 a year and only 2.5% of its rate lies in range; sizes 0.1, 0.3 and 1 are
   refused by the rate's median (7, 293, 832), size 10 by its mass (40%), and sizes 50
   and 100 hold (76% and 91%) (`test_the_frequencys_figures_bound_the_rate_its_count_implies`).
   So Poisson(5) on 4 / 5 / 6 holds (its rate is 5, though only 49.7% of a year's count
   falls in 4 to 6), and so does Poisson(0.05) on 0.01 / 0.05 / 0.2 (no whole number
   lies in that range, which says nothing about the rate); Poisson(4) on 1 / 2 / 3 is
   refused (its rate, 4, is above the high), as is a negative binomial whose mean lies
   above the high, and a zero-inflated Poisson(0.5, 4) on 1 / 2 / 4 (its rate is 0 in
   half its years). **A fixed rate is a Poisson of that rate**: 2 / 2 / 2 with
   Poisson(2) is a rate known exactly whose count still varies, and the rate test asks
   that its mean be exactly that figure, so Poisson(3) on 2 / 2 / 2 is refused; a count
   whose implied rate is not that point (a negative binomial, or a zero-inflated
   Poisson with pi above 0: ZIP(0.7, 1) on 0.3 / 0.3 / 0.3, whose mean is 0.3) states
   the rate uncertain, which a fixed row denies (`distribution_on_fixed_row`). The row
   is checked when it is written, with the engine's code (`EngineRefused`), and stored
   in the one spelling; it is checked again when a build names its version and when it
   is run, by the same function, and the refusals agree word for word (section 19.4).
2. **A point mass** where it states none and its low, base and high are one figure.
   A point mass draws nothing.
3. **PERT(low, base, high)**, weight 4, where it states none, its values are a range,
   and its `source_type` is `EXPERT_ESTIMATE`: the only source step 7a's rule lets an
   expert range stand for without a sparse mark (section 23.1). It is listed among the
   run's expert parameters.
4. **Otherwise refused**, `no_admissible_distribution`, naming the parameter, its range
   and its source: a customer's, a benchmark's, an observed or a calculated range never
   becomes a PERT silently. Its distribution must be stated. Only low = base = high is a
   point mass: low = base < high (or low < base = high) is a range.
5. **A derived parameter** (`derived_from`, the scenario builder's larger loss of an
   event's attribute across its effects, section 24.5) draws from its contributors
   (`resolve_derived`, rule `derived_larger_loss`): each contributor by rules 1 to 4
   (stated, point mass, PERT for an expert, or refused), each from its own stream, and
   per draw the value giving the larger loss in the direction of the inputs that read
   it (the highest where they increase the loss, the lowest where they decrease it), as
   the builder takes it per point. Two point masses make a point mass at the larger,
   exactly. A contributor that is refused refuses the merge, with its code and naming
   it. A PERT of the merged range is not used: a PERT of pointwise maxima need not
   bound the expected maximum. A derived parameter states no distribution of its own,
   and its low, base and high must be the larger loss of its contributors' at each
   point (`derived_malformed` otherwise, at write time as at run time).

A scenario's frequency (section 25.5) is the exception: it must state a count
distribution (`frequency_distribution_missing`, `frequency_not_a_count`); nothing
defaults, since a PERT is not a count.

### 25.2 What is shared and what varies

`mythos.economics.variation/v2`. Section 23.11 left open how uncertainty about what a
parameter IS is separated from variation between events; this step separates them:

- **Shared** (the default), drawn once per simulated year and the same for every
  occurrence of that year: every parameter, the customer parameter set's variables,
  the policy's terms, the frequency and an effect's attributes (the window, the
  affected population, a lump-sum range) alike. A range is uncertainty about what the
  figure is, and a wide one moves whole years together.
- **Per occurrence**, drawn afresh for each occurrence: only a parameter the run's
  input names (`ScenarioInput.per_occurrence`; each parameter's `variation` in the
  canonical inputs, so it enters the input digest), for a figure known to vary from
  one occurrence to the next. A name that no component and no policy term reads is
  refused (`variation_unrecognised`). A derived parameter's contributors are drawn as it is.
  Nothing names one yet (section 25.9).

The trade-off (section 25.10): drawn per occurrence, N occurrences of one range average
out within a year and the annual tail narrows. For an expert lump sum of 10,000 /
100,000 / 1,000,000 and Poisson(5) events a year, per occurrence gives an annual P95 of
2.32M and a P90 of 2.02M; once a year gives 3.18M and 2.52M, with the same mean
(`test_an_effects_range_is_drawn_once_a_year_unless_named_per_occurrence`). Where a
range is uncertainty about the figure, per-occurrence drawing understates the tail by
27%; where it is genuine variation between occurrences, once a year overstates it.

Without a frequency a draw is one occurrence, and the two coincide. Each parameter's
draws come from step 7a's sub-stream of its own stream name (`stream_name`: `p` and 40
hex digits of the SHA-256 of `mythos.economics.parameter-stream/v1`, a zero byte and
the parameter's name), so they depend on the seed and the name only: adding a
parameter changes no other's draws, and a shared parameter's yearly draws are the very
draws it makes without a frequency.

### 25.3 The formula twins

`engine/twins.py`, `TWINS_VERSION` 1. Every formula of the catalogue has a vectorised
twin, keyed by the same id and version: the same expression in binary64 over arrays of
draws. The Decimal formula stays the source of truth. A formula with no twin is
refused by name (`twin_missing`); nothing is approximated. The tolerance is
`RELATIVE_TOLERANCE`, **1E-13** relative: `|twin - formula| <= 1E-13 x |formula|`, the
formula evaluated in Decimal at the very binary64 values the twin read, and exactly
zero where the formula is zero. A twin makes at most ten roundings (about 1.1E-15), so
the margin is about ninetyfold. No twin calls `exp`, `log` or `pow`, so a twin's
result is the same on every IEEE-754 platform. **The tolerance holds for normal
binary64 results only**: below 2.2E-308 (the smallest normal) a product may underflow
to a subnormal, which keeps fewer significant bits, so the relative error grows
(`per_affected(1E-160, 1E-160)` is 1.1E-5 off). No real input reaches it: a money
amount, a count or a duration that small is not a loss.

| Formula | Version | Tolerance | Known-answer points | Random points |
|---|---|---|---|---|
| `repeat_loss` | 1 | 1E-13 | 6 | 6,000 |
| `repeat_in_window` | 1 | 1E-13 | 6 | 6,000 |
| `interruption` | 1 | 1E-13 | 3 | 6,000 |
| `fixed_plus_hours` | 1 | 1E-13 | 24 | 6,000 |
| `per_affected_plus_fixed` | 1 | 1E-13 | 6 | 6,000 |
| `per_affected` | 1 | 1E-13 | 3 | 6,000 |
| `support_contacts` | 1 | 1E-13 | 9 | 6,000 |
| `capped_credit` | 1 | 1E-13 | 3 | 6,000 |
| `replacement_share` | 1 | 1E-13 | 0 | 6,000 |
| `churned_margin` | 1 | 1E-13 | 0 | 6,000 |
| `premium_increase` | 1 | 1E-13 | 0 | 6,000 |
| `lump_sum` | 1 | 1E-13 | 30 | 6,000 |
| `share_price_reaction` | 1 | 1E-13 | 0 | 6,000 |

The known-answer points are every known component of step 4's two worked examples and
the six templates' worked examples, at low, base and high, against the Decimal result
at the Decimal inputs (90 in all). The random points are 2,000 at each of three fixed
seeds, log-uniform from 0.001 to 1E9 for amounts, counts and durations, uniform on
[0, 1] for ratios, with 0, 1, 0.5 and 0.95 always among them (the complement's ends
and Sterbenz's range), and for `capped_credit` the cap a quarter of, equal to and four
times the uncapped credit, so both sides of the clip are tested more than a thousand
times. Every twin is also shown monotone in each input in the direction the formula
declares (1,000 points per input), and the complement and the cap exact.

**Exact where nothing is uncertain.** A component whose every input is a point mass is
computed once, by its Decimal formula (`evaluated_by: decimal_constant`). An event whose
every known component is so, and whose policy's terms are point masses, has its gross
cash, market value, recovery and retained cash from step 4's own Decimal `assess`; a
scenario whose every event is so has their Decimal sums. Each such value, as the nearest
binary64, is the same in every draw, and its summary (P10, P50, P90, mean,
severe-but-plausible and every band) is the Decimal value itself, written in full, with
a standard error of zero; the record says `evaluated_by: decimal_constant` for the
event and the scenario. The invariant checked is that every draw is that value: 7a's
mean of a constant vector (`fsum / n`) can round one ulp off it, which is neither a
draw of another value nor a reason to refuse the run
(`test_an_exact_line_completes_whatever_the_draws_or_the_seed`). So a run whose parameters are all point masses reproduces step
4 to the last digit: 100.10 + 200.20 is 300.30 (binary64 sums it to
300.29999999999995), and `repeat_in_window` at 100 a day is step 4's 60-digit Decimal,
which binary64 cannot hold
(`test_a_run_with_nothing_uncertain_is_step_4_to_the_last_digit`); and for each of step
4's known-answer fixtures and the six templates, each parameter collapsed to the value
step 4 reads at low, base or high (a decreasing input's high at the low), the run's
figures are step 4's (`test_degenerate_distributions_reproduce_step_4_exactly`, 24
cases). A year's sum in a compound run is a binary64 sum of N such values, as any
other.

### 25.4 The aggregation order

Per draw, in this order, all in binary64:

1. each known component, by its twin (or its Decimal constant); an unknown component
   has no amount and is excluded, never zero, so its event and the scenario are
   `complete: false` and read "at least", as in step 4;
2. each event's **gross cash**, the sum of its cash components in component order, and
   apart from it its **market value**, the sum of its market-value components: never
   one into the other (`never_added_to_cash`);
3. **insurance per event**: step 4's policy (section 17), applied to each event's own
   gross components, once per occurrence: each covered family summed and capped at its
   sublimit, the deductible off their total, the recovery capped at the limit and never
   above the gross. The retention and the sublimits apply to each event,
   **never to a year's sum or to the scenario's sum**
   (`test_the_retention_is_applied_per_event_never_to_the_years_sum`,
   `test_the_sublimit_is_applied_per_event_never_to_the_years_sum`, exact per year);
4. the scenario's lines: the events' gross cash, market value, recovery and retained
   cash, each summed in event order;
5. with a frequency, each line's years: step 7a's `compound_annual`.

Components sum to their event and events to the scenario per draw, bit for bit, not
only in summary (`test_components_sum_to_their_event_and_events_to_the_scenario_per_draw`),
except where a line is exact (section 25.3): there the line is step 4's Decimal sum as
the nearest binary64, which the binary64 sum of its parts may miss by its rounding.
The simulation adds no event and counts none twice: its events are exactly the
scenario version's, an event key twice is refused (`duplicate_id`), and an occurrence
realises every event once.

**The limit is read per event, as step 4 reads it.** A policy's limit is an aggregate
limit; reading it per event lets a year's recoveries, summed over its events, exceed
it, which can understate the retained loss. The run measures how often:
`aggregate_limit_exceeded_share` is the share of draws (of years) whose summed
recoveries exceed the limit. A yearly aggregate cap is a decision for the owner
(section 25.10).

Every line is summarised by step 7a's `summarize` (section 23.5): P10, P50, P90, the
mean with its standard error and band, the percentile bands and the
severe-but-plausible percentile (P95 unless the run states another), with the
invariants checked, and written as decimal strings (section 23.6). A line whose inputs
include an infinite mean or variance reports no mean or no standard error, naming them.
The record gives the scenario's gross cash, retained cash (under a policy; the
headline then) and market value; each event's; and each component's.

### 25.5 Frequency

A scenario has a frequency where the parameter-set version it was built from states
one (section 19.4), or where it holds a parameter of its own named `frequency`: a
count of events a year stating a count distribution. Both at once is a conflict,
refused (`duplicate_id`), never resolved by taking one. Then a draw is a simulated year of N
occurrences, N from the frequency's own stream (`@frequency`), each occurrence every
event of the scenario once, and the year's loss the sum of its occurrences'
(`compound_annual`); the basis is `annual_loss`, each line's **expected annual
exposure** is its mean, and the scenario's per-occurrence distribution is summarised
beside it (`per_occurrence`). Its mean is E[N] times the per-occurrence mean, within
four standard errors (`test_the_expected_annual_exposure_is_the_frequency_times_the_severity`).

Without one, a run is **one occurrence per draw**: every event once, each given it
happens (section 24.7), basis `per_occurrence`, and there is no expected annual
exposure; the record says so rather than guessing a year.

### 25.6 The stored result

`SimulationResult`, append-only like every economics record, with no account column,
going with its deployment:

| Field | Holds |
|---|---|
| `scenario`, `deployment` | the scenario version run, and its deployment (`cross_tenant_reference` otherwise) |
| `seed`, `draws`, `severe_percentile` | the seed as text (0 to 2^64 - 1: wider than a signed 64-bit column, never a double), the draws, the percentile |
| `inputs`, `input_digest` | the canonical inputs (below) and `sha256:` of their canonical JSON |
| `versions` | every version the figures rest on: the wiring, the rule, the variation, the twins and their tolerance, each formula, each catalogue distribution, the sampler, the bit generator, the stream domains, numpy; and every limit that decides a recorded refusal (`limits`: the values and events budgets, the largest sample and count mean, the generalized Pareto's shapes, a splice's body share, the largest standard exponential, the range-fit percentiles and mass floor) |
| `record`, `summaries`, `result_digest` | the whole record (schema `mythos.economics.scenario-simulation/v1`) and its digest; its scenario and event figures as decimal strings |
| `status`, `refusal_code`, `refusal_detail` | `completed`, or `refused` with the code; never both (a check constraint) |
| `started_at`, `finished_at`, `duration_ms` | the timing, outside both digests |

The canonical inputs are every event and component with its formula and the parameter
each input reads; every parameter with its values, unit, currency, source, evidence,
dates, **stated distribution** and variation; each derived parameter's contributors;
the policy's terms and exclusions; the frequency; the severe-but-plausible percentile;
the rules; and every version and limit. They hold
neither the seed nor the draws, which are columns of their own. Nothing in a result is
a float (`result_malformed`), and both digests are recomputed on save
(`digest_mismatch`).

**Idempotent.** One row per scenario version, input digest, seed and draws
(`uq_econ_simulation_inputs`): the same inputs return the row already recorded and
never run or write a second. Every check of the row, its lookup of the same identity
included, runs before the transaction, which only inserts (`insert_checked`, refused for
a row not checked or changed since): two runs racing past that lookup are stopped by the
constraint (`IntegrityError`), and the later returns the first's row
(`test_a_row_that_lands_between_the_check_and_the_insert_is_returned`). A version change
(numpy included) or a limit change is a new input digest, so a new row, never an old one
returned: a refusal recorded at a lower values budget is not returned at the default
(`test_a_refusal_under_a_lower_limit_is_not_returned_under_the_default`). The same
seed gives the same digests, a different seed a different result digest, and two
interpreters with different `PYTHONHASHSEED` the same.

A refusal the inputs decide (no admissible distribution, no twin, a malformed or
contradicting stated distribution, the values or events budget) is recorded, and the
same inputs return it. One they
do not decide (the time budget, memory, a broken invariant, a fault, an engine that
will not import) is returned and never recorded.

### 25.7 The service

`simulation_service.simulate_scenario(scenario, *, seed, draws=100_000,
severe_percentile=95)` loads the scenario version as the scenario engine reads it: its
events in key order (a version with none is refused, `events_missing`), each component recomputed from the rows it cites; the policy of
the parameter-set version its build names; each cited row's stated distribution; each
derived row's contributors (`derived_from`) and theirs; and its frequency, the
parameter-set version's or its own (section 25.5). Every
parameter is drawn once per simulated year: the service names none per occurrence. It looks up the result of the same identity, runs the pure engine if
there is none, and records the result. It returns a `SimulationOutcome` (the result,
whether this call recorded it, and the code and detail of a refusal), and **never
raises**: every failure comes back with its code (`engine_unavailable`,
`time_over_budget`, `memory_exhausted`, `invariant_broken`, `simulation_failed`, or the
engine's). It imports the engine, and numpy, only when called, and nothing Django
loads at start imports it (section 23.10).

### 25.8 Limits and timing

Step 7a's limits hold: 1,000 to 1,000,000 draws (`draws_out_of_range`), at most
10,000,000 occurrences across a compound run's years (`events_over_limit`), and at most
30,000,000 values held at once (`values_over_budget`), counted before anything is
sampled (in a compound run, once the years' counts are drawn and before any parameter
is) by `values_held`, stage by stage: drawing and evaluating (each drawn parameter
until its last reader is evaluated, when its draws are let go, the components so far,
and 7a's three temporaries), insurance (the components, the lines, the drawn policy
terms and four temporaries) and the summaries (the components, the lines and two). A
scenario of one event holds its event's lines as the scenario's, never copies. A run is
bounded in time by `TIME_BUDGET_SECONDS` (120), checked between its stages through a
callable the service passes, so the pure engine reads no clock.

Measured on the build machine (4 cores, numpy 2.3.3), each run sampled twice as step
7a does, on the largest template (cross-customer data exposure: seven components, 17
drawn parameters, 11 of them stated and 6 expert PERTs, a policy with a sublimit and
an exclusion): **100,000 draws in 0.32 s** (median of three; 15 MB traced peak);
1,000,000 draws in 3.6 s (145 MB, inside its counted 168 MB); 100,000 simulated years
of a Poisson(3) frequency (about 300,000 occurrences) in 0.65 s (44 MB). The test of
a default run allows 60 s, so it catches a per-draw Python loop and never CI load.

### 25.9 What is still not done

- **Step 8 is done** (section 26): the sensitivity analysis and the most sensitive
  variables, the confidence grade (a material expert figure, fixed or ranged, now lowers it, section 26.2),
  the Validity Card (the owner's specification, section 8) and the signed receipt
  (the Financial Exposure Receipt). What step 8 leaves is section 26.9.
- **Served by step 6** (section 27): its simulate route calls the service.
- **Nothing names a parameter per occurrence.** Since step 6 the parameter set states
  a variable's distribution and the frequency, and the builder an effect attribute's
  (section 19.4), and a version's and a build's digests cover them; nothing yet takes
  `variation: per_occurrence`, so every parameter is drawn once per simulated year.
- **No dependency between parameters** beyond the sharing of section 25.2: no copula,
  no shared-cause event, no correlation between events. Since section 51 a person may
  state which costs rise together.
- **One frequency per scenario**, not one per event; every occurrence realises every
  event.
- **The limit is read per event** (section 25.4), with no yearly aggregate cap, unless the
  set lists its policies (section 17.1).
- **One currency per run**: the build's; nothing converts inside it, and currency
  uncertainty stays separate (section 3, rule 6). A figure stated in another currency
  or at another date is normalized when the version is built (section 36), and the run
  holds its record in its inputs.

### 25.10 Decisions this step takes, which the owner may change

1. The parameter-to-distribution rule of section 25.1: a stated distribution, else a
   point mass, else PERT (weight 4) for an `EXPERT_ESTIMATE` range only, else refused.
   Every other range (a customer's, a benchmark's, an observed or calculated one) must
   state its distribution before it is simulated.
2. **Every parameter is drawn once per simulated year** (review round 1, the lead's
   call, reversing this step's first draft): an effect's attributes too, since a range
   is uncertainty about the figure; per-occurrence drawing is an explicit option per
   parameter (`variation: per_occurrence`), in the input digest, that nothing sets yet.
   Trade-off: once a year can overstate the tail where a range is genuine variation
   between occurrences; per occurrence understated the annual P95 by 27% in the
   reviewer's probe (section 25.2). Alternative: the first draft's split (the set's
   variables, the terms and the frequency once a year, an effect's attributes per
   occurrence).
3. A scenario's frequency is one parameter named `frequency`, and each occurrence
   realises every event of the scenario once.
4. Insurance is applied per event occurrence, as step 4 applies it, the limit
   included; the share of draws whose recoveries exceed the limit is reported.
5. The twins' tolerance is 1E-13 relative, against the Decimal formula at the binary64
   inputs, for normal binary64 results (subnormals excepted, section 25.3). A
   component with no uncertain input is computed by its Decimal formula, an event with
   none (its policy's terms included) by step 4's `assess`, a scenario of such events
   by their Decimal sums, and their summaries are those Decimal values, every digit
   (review round 1). Alternative: summarise the binary64 vector, as the first draft
   did, and state that a constant run is exact only to binary64 (300.29999999999995
   for 300.30).
6. A refusal the inputs decide is recorded; one they do not decide is not.
7. The run's time budget is 120 s, checked between stages.
8. Every version, numpy's included, and every limit that decides a recorded refusal
   (review round 1) are part of the canonical inputs, so a version or limit change is a
   new stored result, never an old one returned. Alternative: leave the limits out and
   never record a budget refusal, returning it each time instead.
9. **A stated distribution must hold its row's figures, from both sides** (review round
   1; closed in step 6). Closed in step 6, before any writer stated a distribution, as
   the lead decided it (the owner may change it). A continuous distribution: the base
   between its P5 and P95 and the low and the high inside the closure of its support, as
   before; its median between the low and the high; and at least `RANGE_MASS_FLOOR`,
   0.5, of its mass between them, both included; and never on a fixed row (low = base =
   high: `distribution_on_fixed_row`, the row is a point mass). A count stated on any
   row but the frequency is held so too: its figures are the count itself (review
   round 1, MEDIUM-1, the lead's call; an observed repeat count stating ZIP(0.5, 6) on
   3 / 3 / 3 is refused). The frequency is held to the rate its count implies instead
   (decision 12). Refused otherwise (`distribution_contradicts_range`, naming the
   parameter and the test it failed, each compared figure in full), at write, build and
   run time, by one function (a build re-checks its set version's distributions under
   the rule then in force: review round 1, LOW-3). Alternative for observed counts,
   not taken: refuse any stated distribution on a `MYTHOS_OBSERVED` attribute (the
   observation is the figure); the fixed-row refusal already refuses one on a fixed
   observed figure, and an observed range may state one that holds it. The
   thresholds are the owner's: P5 and P95, the closed support (so a low of 0 fits a
   lognormal or a gamma), and the floor of 0.5. With the floor at 0.5, a median outside
   the range leaves at most half the mass inside it, so the mass test alone refuses
   nearly every case the median test does; the median test is kept, and named, so a
   refusal says which side failed, and so a lower floor keeps a two-sided test. The floor
   and the percentiles are limits of the inputs (`limits`), so changing either is a new
   input digest, and the rule is v3. Alternatives for the floor: 0.8 (the row's low and
   high as roughly its P10 and P90), 0.9 (as its P5 and P95), or a lower one with the
   median test alone carrying the two-sided check; for the test: a narrower one (the
   base between P10 and P90, or each of low, base and high near its own percentile), a
   wider one (the base anywhere in the support), or a warning recorded with the run
   instead of a refusal.
10. **A derived parameter draws from its contributors** (review round 1): each by its
    own rule, per draw the larger loss in the inputs' direction, refused where any
    contributor is, naming it (section 25.1, rule 5). Alternatives: refuse every
    derived range (the first draft: safe, but a dead end, since no writer can state a
    distribution and rows are append-only), or a PERT of the merged range (not sound:
    a PERT of pointwise maxima need not bound the expected maximum).
11. **The transaction only inserts** (review round 1, as section 24's decision 11): a
    result's checks, its lookup of the same identity included, run before it, so a run
    that lands between the check and the INSERT is stopped by the unique constraint and
    the first's row is returned. Alternative: the save's own checks inside the
    transaction, as first drafted, which a test on one connection cannot race (the
    other row would be rolled back with the savepoint).
12. **A frequency's figures are its rate, not its count, and the rate its count implies
    is held to them; one frequency per parameter-set version** (step 6, the lead's call;
    review round 1, MEDIUM-1 and MEDIUM-2, the lead's calls; section 25.1). A frequency
    row's low, base and high are values of its annual RATE, which step 4's formulas
    multiply into annual loss; a stated count distribution says how the count varies
    from year to year given the rate, and how uncertain the rate is. The first draft of
    step 6 held a count to its median and its mass in range, which compares the count's
    yearly spread with the rate's uncertainty: it refused Poisson(5) on 4 / 5 / 6 (49.7%
    of its count in range), refused 0.01 / 0.05 / 0.2 (no whole number in range), and
    left no way to write a rate known exactly. The second held a count by its mean
    alone, which let an over-dispersed count state a rate that contradicts the row (a
    negative binomial of mean 1,200 and size 0.1 on 1,000 / 1,200 / 1,400: its rate's
    median 7 a year) and reached every count row, an observed repeat count's included.
    Now the reading is the FREQUENCY's alone: every other count row holds the count
    itself and is held from both sides (decision 9). The frequency is held by its mean
    between the low and the high, exactly from its stated parameters (`rate`); its
    support; round 2's base rule, kept because it refuses a base far from the mean while
    the mean is in range (0 / 1 / 2 with Poisson(0.02)); and the rate its count implies
    from both sides (`rate_median`, `rate_mass`, the floor of decision 9): a Poisson's
    rate is its lambda, a negative binomial's is Gamma(size, (1 - p) / p), a
    zero-inflated Poisson's is 0 with probability pi and lambda otherwise. A fixed rate
    (2 / 2 / 2) is a known rate, and may state only a count whose implied rate is that
    point, a Poisson of the figure; a negative binomial, or a zero-inflated Poisson with
    pi above 0, states the rate uncertain and is refused (`distribution_on_fixed_row`).
    The frequency is stated in the set's document, applies to every scenario built from
    that version, and is read through the build, as the policy's terms are; a
    scenario's own `frequency` row beside it is refused. Alternatives: for the rate, the
    mean alone (the second draft: an over-dispersed count passes whatever its rate's
    spread), or a narrower band for the implied rate (its P10 and P90 inside the range);
    for the base rule, dropped, or a count's mean within a tolerance of its base; for
    the frequency, one per scenario, in the build's request, or one per template in the
    set (one per set version stays for the MVP).

## 26. Sensitivity, grade, Validity Card and receipt (MVP step 8)

MVP step 8, on step 7b's stored result (section 25.6): which parameters drive the
result's uncertainty (the owner's specification, section 20's tornado), the
confidence grade with its reason (section 8's table, and spec-v1's downgrades), the
Financial Exposure Validity Card (section 8's fields; section 15's
`FinancialValidityCard`) and the signed Financial Exposure Receipt (section 15's
`FinancialExposureReceipt`; section 28's receipt tampering), built with
`mythos_core.exposure_receipt`, which E1 pinned and nothing called before. No route
is added here: step 6 (section 27) serves the scenario endpoints and the report, and
calls these services.

| | |
|---|---|
| Code | `assurance/economics/engine/sensitivity.py` and `engine/grade.py` (pure; the analysis imports numpy, the grade does not); `assurance/economics/validity_service.py` (the card) and `receipt_service.py` (the receipt), thin Django services; `FinancialValidityCard` and `FinancialExposureReceipt` in `models.py`; `CyberEngineClient.sign_exposure_receipt` |
| Migration | `0065_financial_validity_cards_and_receipts.py`: two new tables, nothing else changed; the follow-up's `0066_scenario_fingerprint_unavailable.py`: one column on `FinancialScenario` (section 24.6) |
| Tests | `tests/test_economics_sensitivity_and_grade.py` (no database) and `tests/test_economics_validity_card.py`; the safety tests of sections 2 and 23.10 extended to the four new modules and `mythos_core.exposure_receipt`; `tests/test_firing_twice_makes_one_effect.py` (the engine's signing call) |
| mythos-core | `b1f6e9d`: `mythos_core.exposure_receipt`, `mythos.financial-exposure-receipt/v1` (Mythos-Core#49) |

### 26.1 Sensitivity

`engine/sensitivity.py`, method `mythos.economics.sensitivity` version 2
(`sensitivity.version_record()`, in every record; version 1 was #153's, which split a
sum inside a formula by elasticity: decision 8). Made on the run's OWN draws:
`sensitivity.analyse` reloads the scenario version as step 7b read it, and refuses
unless its canonical inputs give the run's input digest (`inputs_changed`) and its
draws, made again from the same seed and sub-streams, give the run's outcomes
digest (`result_not_reproduced`: another numpy or platform, section 23.8). Each
parameter's draws are made again from its own stream (section 25.2), so they are the
very draws the run evaluated.

- **The output** is the scenario's gross cash loss: per simulated year where the
  run has a frequency (basis `annual_loss`), per occurrence otherwise
  (`per_occurrence`). Insurance and market value are not in it.
- **The ranking: contribution to variance by rank correlation.** For every
  uncertain parameter a known cash component reads (and the frequency, in an annual
  run), the Spearman rank correlation of its draws (its yearly draws, in an annual
  run) with the output, ties at their mean rank. Its **importance** is its squared
  correlation over the sum of every ranked parameter's, so the importances sum to
  one; its **direction** is the correlation's sign (`increases`, `decreases`, or
  `none` for exactly zero). The sums are taken over whole numbers -- twice each
  centred rank, at most 2 x 10^6 in size over at most 10^6 draws, so no partial sum
  leaves int64 -- so the correlation is exact for the draws and the same on every
  platform; importance and correlation are written to 10 decimal places. For a sum
  of independent parameters the importances are close to their shares of the
  variance (Spearman's correlation is the rank form of Pearson's, whose square is
  the share exactly); for a skewed or non-additive formula they rank by monotone
  association, which is what a tornado is read for.
- **The tornado: one at a time.** Every other uncertain parameter at its P50, the
  one swung to its P10 and then its P90 (type 7 quantiles of its own draws, as the
  run's summaries), and the gross cash evaluated by the formula twins (section 25.3)
  per occurrence; in an annual run, times the frequency's mean count over the run's
  years (every parameter is shared by a year's occurrences, section 25.2, so a year
  at fixed parameters is N occurrences of one). The frequency's own swing is its P10
  and P90 count. Each swing records the P10, P50 and P90 and the low and high
  outcome, as decimal strings.
- **Not ranked, and listed with the reason:** a point mass is `fixed` (it draws
  nothing, and its value is recorded); a parameter only the policy or a market-value
  line reads is `not_in_gross_cash`; a parameter drawn per occurrence (nothing names
  one yet, section 25.9) has no one value a year.
- **Bounded.** Every ranked parameter's importance is recorded: the run already
  holds one vector of draws per parameter within 7a's values budget (section 23.9),
  so their number is bounded by it, and the analysis holds one parameter's draws at
  a time beside the run's own vectors. At most `MAX_SWINGS` (20) parameters are
  swung, the most important first; the card names the top `TOP_DRIVERS` (5).

- **The level** (review round 1, H1; review round 2, HIGH 1 and MEDIUM 2): each
  figure's share of the result's LEVEL, which the grade weighs by (section 26.2), as
  **an ADDITIVE decomposition at base** -- every parameter at its base, FIXED OR
  RANGED alike, so the shares depend on the bases only:
  - **The gross cash** is the sum of its known cash components. Each component
    carries exactly its base over the total (step 4's Decimal figure at base), split
    among its OWN inputs:
    - **by its additive terms first, where its formula is a sum** (step 8's
      follow-up; `Formula.terms`: `fixed_plus_hours` is `fixed_cost` + `hourly_rate`
      x `hours`, `per_affected_plus_fixed` is `affected` x `unit_cost` +
      `fixed_cost`, and every other formula of the catalogue is one term). Each term
      carries its base over the component's, exactly, from the bases only -- a term's
      base is the product of its factors' bases, a recovery's through 1 - r -- and
      then each term is split among its own factors: each factor of a product has
      elasticity one in it, so a product of k factors gives each 1/k of the term. A
      factor of two terms gets the sum of its parts. So a fixed amount F beside a
      product P carries exactly F / (F + P) of the component, as it would as a
      component of its own; #153 split the whole sum by elasticity, which gave it
      F / (F + 2P) beside a two-factor product (decision 8). The piece lists its
      `terms`, each with its inputs, `base` and `weight` in the component;
    - **in proportion to their elasticity of the component at base, where its
      formula is one term** (by its formula twin, a central difference of
      `LEVEL_STEP`, 0.1%, either side), exactly as #153 did. Each factor of a product
      has elasticity one, so a product of k factors gives each 1/k of it; an input
      that lowers the loss (a recovery rate r, read as 1 - r) is moved through that
      complement, one factor like any other -- never r / (1 - r), which let a
      customer recovery of 0.99 swamp an expert lump three times its product (the
      round-2 finding). A cap (`capped_credit`) goes to the cap where it binds, to the
      product where it does not, a third each at the kink.

    An input read twice adds both. Every formula of the catalogue declares its terms,
    and each declaration is proven against the formula itself: a sum is exactly the
    sum of its terms' products at random points, and zeroing one factor removes
    exactly its term; one term is not a sum, since zeroing any one of its factors
    zeroes the whole (`test_every_formula_declares_its_additive_terms_and_they_are_its_own`).
  - **The frequency.** With a frequency the headline is frequency x severity: the
    frequency carries one half, and the severity's decomposition the other, however
    many factors the severity's formulas have.
  - **The retained cash**, where a policy applies, is decomposed the same way, per
    event as the insurance applies (section 25.4), into additive pieces that sum
    exactly to step 4's retained cash at base: the cash the policy leaves uncovered (an
    excluded or never-covered family, business interruption without a stated waiting
    period), the business interruption a waiting period above zero leaves uncovered
    (one half the waiting period's, one half the interruption's own inputs), each
    covered family's excess over its sublimit (split amount : sublimit, their
    elasticities at base), what the deductible keeps (the deductible where the covered
    cash passes it, the covered cash where it does not, half each at the kink) and
    what passes the limit (split covered : deductible : limit). The covered cash's part
    splits down to its families, their components and their inputs by base.
  - A line's shares sum to exactly one (checked as fractions before they are written
    to 10 places; `invariant_broken` otherwise). A line that is zero at base, or a
    frequency whose base is zero (a base-case year holds no occurrence; review round
    2, LOW 3), has no level: `defined: false`, and why.
  A derived value names its contributors and those whose base supplies its own
  (`supplied_by`).

The record (schema `mythos.economics.sensitivity/v1`) holds the method, the seed,
draws, input and outcomes digests, the basis, the currency, every ranked parameter
(`name`, `rank`, `importance`, `rank_correlation`, `direction`, `source_types` --
its own, or a derived parameter's contributors' --, `rule`, `expert`,
`derived_from`, `frequency`, `swing`), the swing baseline, the unranked lists and
the level: `gross_cash` and `retained_cash` (null without a policy), each with its
`basis`, `base`, `frequency_base`, `defined` and `undefined_because`, its `pieces`
(each a component or a retained piece -- `uncovered`, `uncovered_by_waiting_period`,
`sublimit_excess`, `deductible`, `beyond_limit` -- with its `base`, `share` and
`split`, a component's `inputs` with each input's `elasticity`, `complement` and
`weight` (its part of the component), and, for a formula that is a sum, its `terms`
with each one's `inputs`, `base` and `weight`), and for every figure the line reads
its `base`, `source_type`, `share`,
`fixed`, `frequency`, `policy_term`, `derived_from` and `supplied_by`.
Nothing in it is a float; its digest is the canonical JSON's SHA-256, and the card
names it.

Known answers (`tests/test_economics_sensitivity_and_grade.py`): one wide expert
range beside a narrow one ranks first with importance above 0.999 and direction
`increases`; X1 + X2, independent symmetric PERTs whose widths are 2:1 (variances
4:1), give 0.8 and 0.2 within 0.03 at 100,000 draws (measured 0.815 and 0.185), and
equal variances one half each; a recovery rate reads `decreases`, and its P90 swing
gives the lower outcome; the same seed gives the same record, another seed another;
the frequency of an annual run ranks first where the severity is narrow. The level:
4M-6M (an expert range), a fixed 1M and a customer gamma of base 100,000 share it
5 : 1 : 0.1 to 1E-9; the three factors of `repeat_loss` a third each at a recovery of
0.5, 0.9 and 0.99; one expert factor of a product of k (2 to 5) carries 1/k of it; a
frequency exactly one half, beside a four-factor product too; a frequency whose base
is zero has no level. The reviewer's round-2 cases, each graded A before: (a) an
expert lump of 3M beside a customer `repeat_loss` of 100 x 1M x (1 - 0.99) carries
0.75 and grades D (likewise 85% and 95%: never A); (b) 19M beside 1000 x 1M x
(1 - 0.999), 0.95, D; (c) 200,000 beside a customer `support_contacts` of 1M, 1/6,
C; (d) an expert frequency beside a customer recovery of 0.95, one half, D; (e) an
expert count range inside a customer product, a third at every recovery, D at 0.5,
0.9 and 0.99 alike. Under a policy: an expert deductible that IS the retained cash
carries the retained line's severity half (retained D, gross A, headline D); an
expert limit of 950,000 under 1M, 0.5 x 95/195 (retained C); the retained pieces sum
to step 4's Decimal retained cash to the last digit, with a sublimit (and at its
kink), an exclusion, a waiting period above zero and at zero, and a deductible above
the covered cash. Additive terms (step 8's follow-up): a fixed amount equal to the
product beside it carries one half of its component in `fixed_plus_hours` and in
`per_affected_plus_fixed` (one third by #153's elasticity), each factor of the
product a quarter; an expert fixed amount of 75% of its component, the component 8%
of the level, carries 0.06 and grades C, where #153 gave it 0.048 and A; a factor of
two terms gets the sum of its parts (a + a x b at 2 and 3: 5/8); and every cash
formula of one term gives the level record #153's head (b89624f) gave, both lines,
byte for byte (its SHA-256, pinned per formula, with a frequency and a policy whose
limit the gross passes, and `capped_credit` bound, unbound and at its kink).

Measured on the build machine (4 cores, numpy 2.3.3), on the largest template
(section 25.8's: 16 ranked parameters): 100,000 draws in 0.25 s (median of three;
15 MB traced peak); 1,000,000 draws in 3.2 s (145 MB); 100,000 simulated years of a
Poisson(3) frequency in 0.44 s. The analysis samples once (the run sampled twice).

### 26.2 The confidence grade

`engine/grade.py`, `mythos.economics.confidence-grade/v3` (v2 until step 10 added `stale_source`). A grade is computed from
a line's **evidence mix**: the share of the line's LEVEL that rests on each class of
source, each figure the line reads -- and the frequency -- weighted by its share of
the base-case level (section 26.1's additive decomposition),
**never by a raw count**, and **a fixed
figure exactly as a range at the same base** (review round 1, H1): an expert's
$5,000,000 guess is the evidence it is whether it is stated as one figure or as a
range around it. A derived value (the builder's larger loss, section 24.5) rests on
the contributors whose base supplies its own: its share is split equally among their
source types. The variance importance (section 26.1) ranks the most sensitive
variables on the card and weighs nothing in the grade.

A run that reads a figure its build normalized is graded under v4, v3 and the
normalization downgrades of section 12.5, each lowering every line that reads such a
figure one step, once per line (section 36.5); every other run under v3, unchanged.

**Two lines, and the headline grade is the lower of the two** (review round 2,
MEDIUM 2; `grade.headline`, `grade.HEADLINE_RULE`, in the grade's version record).
Without a policy the gross cash is graded, and that is the card's grade. Under a
policy the headline figures -- the card's and the receipt's -- are the retained
cash, so both lines are graded, each by its own level with the same thresholds and
downgrades: the gross cash, and the retained cash, whose level reads the policy's
terms too (deductible, limit, sublimits, waiting period). The card's grade is the
LOWER of the two (`Unknown` lowest); equal, the retained cash's. The card shows both
(`confidence_grade.lines`), which line the headline is (`line`), and the evidence-mix
fields of that line. An expert's deductible that is the retained cash, which the
gross never reads, lowers the card's grade.

| Source type | Class | Counts as |
|---|---|---|
| `CUSTOMER_PROVIDED` | `customer` | evidence |
| `MYTHOS_OBSERVED` | `observed` | evidence |
| `OFFICIAL_PUBLIC`, `LICENSED_MARKET` | `authoritative` | evidence |
| `CALCULATED` | `calculated` | neither |
| `INDUSTRY_BENCHMARK` | `benchmark` | neither |
| `EXPERT_ESTIMATE` | `expert` | assumption |
| `UNKNOWN` | `unsourced` | assumption |

The thresholds (`grade.THRESHOLDS`, the owner's to set), compared exactly as
fractions; the first that holds is the base grade:

| Grade | Evidence share at least | Assumption share at most | The owner's typical mix (section 8) |
|---|---|---|---|
| A | 0.80 | 0.05 | mostly customer-specific + observed + authoritative |
| B | 0.50 | 0.25 | customer + Mythos evidence + moderate benchmarks |
| C | -- | 0.50 | benchmark-heavy |
| D | otherwise | | mostly assumptions / weak priors |

Then spec-v1's downgrades (section 12.5's rule: one step each, A to B to C to D,
never below D), **each firing at most once**. A figure is MATERIAL where its level
share is at least `MATERIAL_SHARE` (0.05):

| Downgrade | Fires when |
|---|---|
| `stale_inputs` | a figure the run reads -- a known cash component's, a term of the policy the run applies, the frequency, or a contributor of a derived value the gross reads -- is past its `fresh_until` at the run's as-of date (section 26.3) |
| `expert_figures` | a material figure rests on an expert's estimate or on no named source (`EXPERT_ESTIMATE`, `UNKNOWN`; a derived value, on a supplying contributor's), fixed or ranged |
| `derived_values` | a material figure is a derived larger-loss value |
| `stale_source` | (step 10, grade v3) a figure the run reads rests on a feed source that is stale, blocked or missing at the run's as-of date (section 29.5) |

**Collapsing a range to one figure at its base never raises the grade**: the level
shares, the source types and the dates are those of the base, which a collapse keeps,
and nothing in the grade reads a range's width
(`test_collapsing_a_range_to_its_base_never_raises_the_grade`: the reviewer's three
cases -- a 4M-6M expert fine beside a customer gamma, the same with a frequency, and
twenty customer figures of $1 beside an expert $5,000,000, which grades D and never
A -- a product of expert ranges, and a wide expert range carrying the variance but
3% of the level; and, under a policy, an expert's deductible and limit as ranges,
graded by the headline; each range alone and all together). This is why materiality reads
the level only (section 26.10, decision 6): a downgrade a range's variance fired
would be removed by collapsing it.

`Unknown` -- Mythos cannot responsibly quantify the scenario -- where the run was
refused (its reason says "the inputs conflict" for `distribution_contradicts_range`,
`derived_malformed`, `currency_mismatch`, `duplicate_id` and
`spine_effect_inconsistent`); where a cash component is unknown (the cash figure
would read only "at least"; the evidence mix is still shown); where the line has no
level to weigh (there is no fallback to counting): the base-case gross is zero, the
frequency's base is zero (review round 2, LOW 3), or under a policy the base-case
retained cash is zero, which makes the headline Unknown; and where an
annual run draws a parameter per occurrence (review round 1, L6: such a parameter is
neither ranked nor weighed yet; nothing names one today, section 25.9). A range the
distribution rule refuses (section 25.1) leaves the run refused, and so Unknown,
where its point would be graded: Unknown is not a rung of the ladder.

Every grade carries its reason in words (the shares, the base grade and each
downgrade with the figures that fired it) and `version_digest`: the SHA-256 of
`grade.version_record()` -- the weighting, the two-line rule, the classes, the
thresholds, the materiality, the downgrades and the conflict codes -- so a changed threshold is a new
digest on every card, and in the release the card records (section 26.5).

### 26.3 The Validity Card

`validity_service.build_card`, schema `mythos.economics.validity-card/v1`. A JSON
document with every field of the owner's table (section 8), under `fields`, in the
table's order. Each comes from the stored result, the scenario version's
append-only rows or the stored sensitivity analysis, or from `issued` (what was read
when the card was issued, kept as issued); where a field has no data, it says so.
No value is made up.

| Owner field | Card key | Source |
|---|---|---|
| Scenario ID / description | `scenario` | the scenario version's uuid and title; each loss event's trigger, business process, SPINE effect and template (`LossEvent`, `CausalEffect`); a plain-English description made from them ("Cross-customer exposure. 1 causal loss event(s): cross_customer_disclosure on customer_service, priced by cross_customer_data_exposure v1, enabled by 1 finding(s).") |
| Model version | `model_version` | the release token and build digest (section 26.5) and the RELEASE RECORD they are taken over (`release`: the run's `versions`, every version and limit, section 25.6; the sensitivity method; the grade's version record; the card's schema), which verification reads (section 26.6); the inventory entry an admin registered for `economic-exposure` at that token (`issued`), or "no model inventory entry registers ..." |
| System fingerprint | `system_fingerprint` | the scenario version's own `system_fingerprint` where it was recorded (`binding: scenario`) -- the builder records the deployment's when it builds the version (section 24.6), so a card binds the BUILD's state, and the deployment's then is not read (`issued.deployment_system_fingerprint` is null) and appears nowhere on the card, however the deployment has changed since; otherwise the deployment's SPINE fingerprint (`assurance.fingerprint.compute_system_fingerprint`) read when the card was issued (`binding: deployment_at_issue`, and the statement says it is not the build's, and, where the builder recorded why it had none, that reason); otherwise `value: null` and "unavailable", with the reasons. A version recorded before the builder recorded fingerprints reads exactly as before (`test_an_older_version_with_no_fingerprint_keeps_the_fallback_unchanged`) |
| Technical evidence | `technical_evidence` | each observed effect (its SPINE row's uuid, observation digest, SPINE effect, time; status: in force when the scenario was built, which the builder requires), each hypothetical effect, and each enabling finding with its role and its status and severity when the card was issued (`issued`) |
| Customer-specific share | `customer_specific_share` | the evidence mix's `customer` share of the line the headline grade is (`line`), its weighting (`level`), and every customer figure that line reads with its level share and, beside it, its importance |
| Benchmark-derived share | `benchmark_derived_share` | the `benchmark` share, likewise |
| Expert-estimated share | `expert_estimated_share` | the `expert` and `unsourced` shares, likewise |
| Confidence grade | `confidence_grade` | section 26.2's headline grade, base grade, reason, evidence mix, downgrades and version digest; the line it is (`line`) and the rule (`rule`); and each line's own grade (`lines`: `gross_cash`, and `retained_cash` under a policy, else null) |
| Last calibrated | `last_calibrated` | `{"date": null, "calibration_set": null, "statement": "never; no calibration set exists"}` |
| Most sensitive variables | `most_sensitive_variables` | the analysis's top five: name, rank, importance, direction, source types, swing outcomes; the fixed parameters; or "unavailable" for a refused run |
| Data freshness | `data_freshness` | EVERY figure, each evaluated at the run's as-of date (its build's, else its components'): every parameter of the run's inputs -- the components', the policy's terms, the frequency, every derived value's contributors --, every parameter of the scenario version nothing reads (the receipt binds them among its `scenario-parameters`; review round 2, LOW 4) and every variable of the parameter-set version no component reads, each read by "nothing" and said where it is; for each its source type, what reads it (`read_by`), effective date, `fresh_until`, whether it was evaluated, its age in days, stale or not, whether it counts toward the grade, critical or not (a top driver or material); the stale ones that count (`stale`) and those shown only (`stale_not_graded`). With no as-of date, every figure says it was not evaluated (`stale: null`), never fresh (review round 1, M3) |
| P10/P50/P90/mean | `figures` | the headline line's (retained cash under a policy, else gross cash) P10, P50, P90, mean, expected annual exposure and severe-but-plausible, and the gross cash's, at full precision as stored; a null figure does not exist for the run (no frequency: no expected annual exposure) and is never estimated; "unavailable" for a refused run |
| Unknown variables | `unknown_variables` | every unknown component with its reason and missing inputs, and a refused run's refusal |
| Reproduction seed/hash | `reproduction` | the seed, draws, severe percentile, input digest, result digest, outcomes digest and the analysis's digest, and how to replay |

Beside `fields`, the card carries section 15's `FinancialValidityCard` key fields:
`scenario_id`, `evidence_mix`, `assumptions` (the expert ranges and the rules a run
rests on), `unknowns`, `freshness`, `calibration_date` (null), `reviewer_status` (the
scenario's review status when issued); and `confidence_grade` at its top, which
`mythos_core.exposure_receipt` reads.

**Reproducible from what is stored.** `build_card` given the stored result, the
stored analysis and the card's own `issued` section gives the stored card, digest
for digest (`validity_service.reproduces`). The analysis itself, made again from
the stored result, is the stored one.

### 26.4 The stored card

`FinancialValidityCard`, append-only like every economics record, with no account
column, going with its deployment: the deployment, the scenario, the simulation
result (ONE-TO-ONE: one card per result), the schema, the grade and the grade's
version digest, the card and its digest (`models.card_digest`, which is
`exposure_receipt.card_digest_of` computed without importing it), the sensitivity
analysis and its digest (both null for a refused run: `ck_econ_card_sensitivity_digest`),
when it was issued. The grade is a check constraint (`ck_econ_card_grade`). Every
check -- the tenant, the card's scenario and grade, no float, both digests, a card
of the same result -- runs before the transaction, which only inserts; two issues
racing past the lookup are stopped by the one-to-one key, and the later returns the
first's card.

`validity_service.issue_card(result)` returns the card recorded, or makes and
records one: it **never raises**. A failure the stored rows do not decide
(`engine_unavailable`, `inputs_changed`, `result_not_reproduced`, `time_over_budget`
(the run's 120 s budget, checked between stages), `memory_exhausted`,
`invariant_broken`, `card_failed`) is returned and never recorded, so a later issue
is not refused by an accident.

### 26.5 The receipt

`receipt_service.issue_receipt(result)` builds the document with
`exposure_receipt.build_receipt` (`mythos.financial-exposure-receipt/v1`) from the
stored rows:

| Receipt field | From |
|---|---|
| `scenario_id`, `tenant_id` | the scenario version's uuid; the deployment's uuid (a Deployment is the tenant boundary) |
| `system_fingerprint` | the card's `system_fingerprint.value` |
| `model.version`, `model.build_digest` | the release the CARD records (`validity_service.model_release` when it was issued): the token `mythos.economics:simulation-<engine>+sensitivity-<n>+card-<n>`, and the SHA-256 of its release record -- the run's versions and limits, the sensitivity method, the grade's version record and the card's schema |
| `simulation.seed`, `simulation.draws` | the result's |
| `simulation.parameter_set_digest` | the result's input digest: every parameter the run read, with its figures, source, stated distribution and variation, and every version |
| `sources` | each source snapshot the run read, its content hash recomputed from its stored rows (`source_snapshot_mismatch` where a recorded digest no longer reproduces): `parameter-set:<key>:<version>` (its content digest, `intact()`), `scenario-build:<scenario>` (its build digest, recomputed from its inputs) and `scenario-parameters:<scenario>` (the SHA-256 of every parameter row of the scenario version); and for a version whose build normalized figures, `scenario-normalizations:<scenario>` (the SHA-256 of their records, section 36.6) |
| `evidence` | `nodes`: the effects' assets; `effects`: their SPINE effects; `claims`: none (no claim is linked to a scenario yet) |
| `result` | the reporting currency, the valuation date (the build's as-of date), and the headline line's six figures rounded half-even to the currency's minor unit (`Money.display_amount`) |
| `validity_card` | the card's digest and grade, read by core from the card itself |

It is **signed on the path the backend's signed assurance receipts take**: the
backend holds no signing key and asks the engine
(`CyberEngineClient.sign_exposure_receipt`, `POST /api/economics/exposure-receipt/sign`).
It presents the engine's receipt-signer credential, `CYBERENGINE_ECONOMICS_SIGNER_KEY`
(`CyberEngineClient.for_receipt_signing`), which the engine accepts on that route
alone, and never the operator credential (s28 audit, T10): with no signer key the
receipt is `signer_unavailable` and nothing is sent. The envelope that comes back
must be one signature over exactly the document's canonical bytes under the
receipt's payload type (`envelope_not_over_receipt` otherwise), and it must VERIFY
with core's verifier against the caller's `ReceiptKeyring` before anything is
recorded (core's code otherwise): **no signature nobody has checked is ever recorded**
(review round 1, M2). The keyring is required: it is built from the keyring the
engine publishes at `GET /api/assurance/keyring` (athena-engine #88,
`receipt_service.keyring_from_published`, or `engine_keyring` to fetch it, with the
receipt-signer credential too): its
`keys` are the artifact role's (evidence packs and assurance receipts) and its
`roles` hold each other signing role's keyring in the same form (`keys` by key id,
each a base64 `public_key` and a `status`), `economics-receipt` among them. That
role's active and retired keys are the receipt keys; the artifact keys and every
other role's are filed under their roles, so a receipt one of them signed is refused
as `wrong_role`; a revoked key verifies nothing; a published keyring without the
role is no keyring. Without one, `issue_receipt` records nothing and returns nothing
(`keyring_unavailable`). A recorded receipt is returned only where it verifies
against the keyring; one that does not is never returned as the result's receipt and
never overwritten (`recorded_receipt_unverified`, with the verification's code). A
signer can be handed in; the tests sign with `Ed25519PrivateKey.generate()` keys, as
the existing receipt tests do.

The engine validates the document with core before it signs (athena-engine #88). A
document core refuses is a 400 whose `detail` is `{"code": <core's code>, "reason":
...}`: the client raises it as `ExposureReceiptRefused`, and the service returns
`receipt_refused_by_signer` with core's code (`ReceiptOutcome.signer_code`) and
records nothing -- the document was refused, not the signer unavailable. Only a code
of core's own (`exposure_receipt.MALFORMED_CODES`) is carried as core's: a 400 with
any other code (`rate_limited`, `signer_not_configured` at 400) is still
`receipt_refused_by_signer`, the code shown in the detail and `signer_code` null
(review round 2, LOW 6). A 503 (a
role not configured: `signer_not_configured`), a connection failure, a timeout, a
400 that names no code, or an engine without the route is `signer_unavailable`
(`test_a_document_the_engine_refuses_is_refused_by_the_signer_not_unavailable`).

`FinancialExposureReceipt` is append-only, with no account column, going with its
deployment: the deployment, the scenario, the result and the card (one-to-one each:
**the same result gives the same receipt row**), the receipt id, the document, the
envelope, the key id and when it was generated. On save its document must be core's
schema and name the row's own scenario, tenant, id and card digest, and the envelope
be one signature over exactly its canonical bytes, in core's signature form -- the
88-character base64 of a 64-byte signature -- with the row's key id
(`receipt_record_malformed`).

A receipt that cannot be built or signed is returned with its code and **never
recorded**: `result_not_completed`, `receipt_figure_unavailable` (a run without a
frequency has no expected annual exposure, and core requires all six figures),
`system_fingerprint_unavailable`, `source_snapshot_mismatch`, core's
`bad_integer` (a seed past 2^53 - 1, which core refuses), `signer_unavailable`,
`receipt_refused_by_signer`,
`envelope_not_over_receipt`, core's verdict codes, `keyring_unavailable`,
`recorded_receipt_unverified`, `card_unavailable` (or the card's own failure code),
`receipt_failed`. The service never raises.

### 26.6 Verification

`receipt_service.verify_stored_receipt(receipt, keyring)` never raises. In order, and
the first failure decides:

1. `exposure_receipt.verify_receipt(envelope, keyring, card=<the stored card>)`: the
   envelope's shape, the payload type, the key held and in the `economics-receipt`
   role, the signature, the schema and canonical bytes, and the card -- its digest,
   scenario and grade (core's verdicts and codes: `forged`, `unknown_key`,
   `wrong_role`, `card_digest_mismatch`, ...);
2. the row itself (review round 1, L5): its deployment and scenario are its result's
   and its card's, its result is its card's, and its receipt id, key id and instant
   are the document's, the envelope's and the verifier's (`receipt_row_mismatch`): a
   row moved to another deployment, or relabelled, is refused before step 6 lists one;
3. the stored document is the signed payload (`receipt_mismatch`);
4. the stored result's inputs still give its input digest and its record its result
   digest (`result_digest_mismatch`, whose reason names which was compared; the
   inputs, review round 1, M4), and the card's
   and the receipt's digests, seed, draws and six figures are the stored result's
   (`result_mismatch`);
5. the scenario and tenant (`receipt_mismatch`), the system fingerprint
   (`fingerprint_mismatch`), the model build -- the receipt names the release the
   card records, that release's digest is the build digest, and its run versions are
   the stored result's (`model_build_mismatch`) --, every source snapshot recomputed
   from its rows (`source_snapshot_mismatch`) and the evidence recomputed from the
   effects (`evidence_mismatch`);
6. the card: its stored analysis is the one it signs, under any release -- the
   SHA-256 of the stored sensitivity record is the card's
   `reproduction.sensitivity_digest` (`sensitivity_digest_mismatch`; review round 2,
   LOW 5) --; and where today's release is the one the card records, the stored card is
   rebuilt, digest for digest, from the stored result, analysis and rows
   (`card_not_reproduced`). Where the release has changed since -- a constant of the
   analysis, the grade or the card -- today's code cannot rebuild yesterday's card;
   that is said as the notes `release_changed` and `card_not_rebuilt` beside an
   otherwise authentic verdict (`ReceiptCheck.notes`, and its reason says the card was
   not rebuilt), **never read as tampering** (review round 1, L7). What only a rebuild
   checks -- the loss events' labels, the card's own fields -- is then not checked.

Tested by tampering each past the append-only checks (the base manager, section 10):
the card (`card_digest_mismatch`), the result's record (`result_digest_mismatch`) and
its digest with it (`result_mismatch`), a parameter-set row and a scenario parameter
(`source_snapshot_mismatch`), the signature (`forged`), the document
(`receipt_mismatch`); a stranger's keyring (`unknown_key`), the signing key filed
under another role (`wrong_role`), a plain mapping (`unknown_key`); the result's
inputs (`result_digest_mismatch`); the row's deployment, key id, receipt id and
instant (`receipt_row_mismatch`); the run's versions (`model_build_mismatch`); a
grade constant changed since (verified, with `release_changed` and
`card_not_rebuilt`); and the stored analysis under today's release and a changed one
(`sensitivity_digest_mismatch`).

What a verified receipt establishes is core's: the holder of an
`economics-receipt` key signed exactly this document, and the card presented is the
one it names; and, from this service, that the stored result, card and snapshots
are still the ones signed. Not that the numbers are right.

### 26.7 Codes

The services' own codes (`receipt_service.REFUSALS`, `sensitivity.REFUSALS`, and the
two row codes in `models.CARD_RECORD_REFUSALS`); a code core or step 7b publishes is
returned as theirs, with their meaning, and none is published twice with another:

| Code | Meaning |
|---|---|
| `inputs_changed` | the scenario's stored rows no longer give the run's canonical inputs |
| `result_not_reproduced` | the draws made again are not the run's (another numpy or platform) |
| `card_failed` | an unexpected fault while making a card: nothing recorded |
| `card_record_malformed` | a card row that is not its own result's card: another scenario, another grade, a float, a digest that is not the card's or the analysis's |
| `receipt_record_malformed` | a receipt row whose document is not core's schema, names another scenario, tenant, id or card, or whose envelope is not one signature, in core's form, over exactly it |
| `result_not_completed` | a refused run has no figures to sign |
| `residual_not_receipted` | a residual run under a remediation option (section 28) is never exposure, and is not receipted: refused before anything is read, signed or recorded; the receipt row refuses one on save (`receipt_record_malformed`) |
| `receipt_figure_unavailable` | one of the six figures does not exist for the run |
| `system_fingerprint_unavailable` | the card names no fingerprint to bind |
| `source_snapshot_mismatch` | a source snapshot's rows no longer give its content hash |
| `signer_unavailable` | nothing could sign: no receipt-signer key is configured here (`CYBERENGINE_ECONOMICS_SIGNER_KEY`; the operator key is never sent instead), the engine was not reached or timed out, has no key in the role or its signing sidecar is not running (503), or serves no signing route |
| `receipt_refused_by_signer` | the signer read the receipt and refused it: core's code is carried beside (`signer_code`) where it is one of core's `MALFORMED_CODES`; any other code is shown in the detail, never carried as core's |
| `envelope_not_over_receipt` | the signer returned something other than one signature over exactly the receipt |
| `card_unavailable` | no card, and none could be issued |
| `keyring_unavailable` | no `ReceiptKeyring` of the engine's published economics-receipt keys: nothing recorded or returned |
| `recorded_receipt_unverified` | the receipt recorded for the result does not verify: not returned, never overwritten |
| `receipt_row_mismatch` | the stored row's deployment, scenario, result, card, receipt id, key id or instant are not the ones its result, card, document and envelope name |
| `receipt_failed` | an unexpected fault: nothing recorded |
| `receipt_mismatch` | the stored document is not the signed payload, or names another scenario or tenant |
| `result_digest_mismatch` | the stored inputs no longer give the input digest, or the record the result digest; the reason names which was compared |
| `result_mismatch` | a digest, the seed, the draws or a figure is not the stored result's |
| `model_build_mismatch` | the receipt does not name the release the card records, that release's digest is not the build digest, or its run versions are not the stored result's |
| `evidence_mismatch` | the effects no longer give the SPINE evidence signed |
| `fingerprint_mismatch` | the receipt binds another fingerprint than its card names |
| `card_not_reproduced` | under the release the card records, the stored rows no longer rebuild the stored card |
| `sensitivity_digest_mismatch` | the stored sensitivity analysis is not the one the card signs (`reproduction.sensitivity_digest`), under any release |
| `verification_failed` | an unexpected fault while verifying: nothing vouched for |
| `source_stale` | a feed source the run's figures rest on was past twice its SLA at the run's as-of date (section 29.5) |
| `source_missing` | a feed source the run's figures rest on had no version a run may use, or no observation by the as-of date, or is not in the registry (section 29.5) |
| `source_not_authoritative` | an FX or cost-index source behind a production run's receipt is below `authoritative` (section 29.6) |
| `source_reference_malformed` | a figure's evidence reads as a citation of a feed source but is not one exactly (section 29.5) |
| `stored_row_unverified` | the result's stored rows no longer give their digests or their MACs: never signed (sections 35.1 and 35.9) |
| `row_key_unavailable` | no row key to check the MACs of the result and card rows with: nothing is signed (section 35.9) |
| `scenario_not_reviewed` | the scenario version's latest review is not an approval by a person who authored no version of it (section 35.4) |
| `material_change_unapproved` | a sensitive change of the run's parameter-set version has no override in force naming it (section 35.5) |

`engine_unavailable`, `time_over_budget`, `memory_exhausted` and `invariant_broken`
are step 7b's (section 25.7), with its meanings.

`mythos_core.exposure_receipt`'s codes, as it publishes them (`b1f6e9d`), returned
unchanged:

| Kind | Codes |
|---|---|
| Verdicts (`VERDICTS`) | `authentic`, `forged`, `unknown_key`, `wrong_role`, `wrong_type`, `malformed`, `wrong_card` |
| A malformed envelope or document (`MALFORMED_CODES`) | `envelope_malformed`, `not_json`, `not_canonical`, `wrong_schema`, `unknown_field`, `missing_field`, `wrong_field_type`, `bad_identifier`, `bad_tenant`, `bad_digest`, `bad_instant`, `bad_date`, `bad_integer`, `bad_grade`, `list_not_canonical`, `amount_not_decimal_string`, `amount_malformed`, `amount_precision`, `currency_unknown`, `currency_retired`, `currency_mismatch`, `percentiles_out_of_order` |
| The wrong card (`CARD_CODES`) | `card_malformed`, `card_digest_mismatch`, `card_scenario_mismatch`, `card_grade_mismatch` |
| A keyring refused (`KEYRING_CODES`) | `key_refused`, `key_reused`, `role_invalid` |

`currency_unknown`, `currency_retired` and `currency_mismatch` mean what money's
codes of the same names mean (section 11.5); the tests pin these lists against core.

### 26.8 Safety

Nothing here is on a stop, pause, stand-down, terminate or revoke path, and nothing
in it refuses or delays one. Neither new table has an account column, so removing
an operator (a stop) never writes them; both go with their deployment
(`test_the_records_go_with_their_deployment_and_never_hold_back_a_stop`).
`models.py` imports none of the new modules: the receipt row's check imports
`mythos_core.exposure_receipt` when a receipt is saved, never at load.
`test_django_and_the_urlconf_never_import_the_probabilistic_engine` now also finds
`engine.sensitivity`, `engine.grade`, `validity_service`, `receipt_service` and
`mythos_core.exposure_receipt` unloaded after `django.setup()` and every URLconf, and
`test_a_broken_probabilistic_engine_never_takes_down_the_scan_stop` makes all of them
unimportable before Django loads: the scan's Stop still resolves, answers 202 and is
saved. `tests/test_economics_engine.py` imports both engine modules with Django
poisoned. The engine's signing call is in the effect matrix
(`tests/test_firing_twice_makes_one_effect.py`, `engine-governance`). A failure says
why, as a code, and never raises out of a service.

### 26.9 What is still not done

- **Served by step 6** (section 27): the simulate route issues the card and, when
  asked, the receipt; the report JSON carries the card and the receipt's reference.
- **The engine signs from athena-engine #88** (`POST /api/economics/exposure-receipt/sign`,
  and `roles["economics-receipt"]` in its published keyring), where a deployment
  provisions the role's key and keyring (`ENGINE_ECONOMICS_RECEIPT_KEY`,
  `ENGINE_ECONOMICS_RECEIPT_KEYRING`); an engine without them answers 503 and the
  receipt is `signer_unavailable`, recording nothing. Step 6's simulate route calls
  `issue_receipt` with `engine_keyring()` when the request asks for a receipt.
- **The backend's signer credential (s28 audit, T10).** Both calls present
  `CYBERENGINE_ECONOMICS_SIGNER_KEY`, a receipt-signer key the engine issues
  (`start_engine.py --signer-key`) and accepts on the sign route alone. The owner
  issues it on the engine and adds one settings line reading it from the
  environment; until then every receipt is `signer_unavailable`. The operator key
  is never sent for a receipt, and keeps every other call.
- **No receipt for a run without a frequency**: core's schema requires an expected
  annual exposure, which such a run does not have (section 25.5), and none is
  estimated. Since step 6 a parameter-set version states the frequency (section
  19.4); only a scenario built from a version that states one can be receipted.
- **A version built before the builder recorded fingerprints has none** (step 8's
  follow-up records it at build, section 24.6): its card still reads the deployment's
  at issue and says so, and a receipt binds that. Nothing refuses a receipt for such
  a version yet (decision 10).
- **No calibration**: "Last calibrated: never; no calibration set exists". Interval
  coverage (the owner's section 26) needs realised outcomes, which no record holds.
- **No source snapshot is a `FinancialSource`.** Parameters name their evidence as
  text (section 22); the receipt's sources are the run's own input snapshots.
- **The evidence names no claim**: claims are not linked to a scenario.
- **The tornado is one at a time**: interactions between parameters are not shown,
  and the swing is per occurrence (times the mean count in an annual run).
- **A per-occurrence parameter of an annual run is neither ranked nor weighed**: such
  a run is graded Unknown (section 26.2) until it is.
- **A sparse-data range is not a downgrade.** A customer range stated as a PERT on
  sparse data (section 23.1) counts as the customer figure it is: a penalty for its
  width would be lifted by collapsing it to its base (section 26.2).

### 26.10 Decisions this step takes, which the owner may change

1. **The ranking is Spearman rank correlation, squared and normalised** (contribution
   to variance, as commercial Monte Carlo tools report it), on the run's own draws.
   Alternatives: Pearson correlation (exact variance shares for a sum, misleading for
   skewed losses); variance-based Sobol indices (interactions shown, but several
   times the draws); regression coefficients. Recommendation: keep it, and add a
   Sobol first-order index for the top drivers if a buyer asks how much interaction
   there is.
2. **The tornado holds every other parameter at its P50, and an annual run's
   frequency at its mean count** (a count's P50 is 0 for a rare event, which would
   flatten every bar). Alternatives: every parameter at its mean; the frequency at
   its P50. Recommendation: keep.
3. **The thresholds** (section 26.2): A at evidence 0.80 and assumption 0.05, B at
   0.50 and 0.25, C at assumption 0.50, D otherwise; material at a level share of 0.05. Alternatives:
   stricter A (evidence 0.90, no assumption at all); grade C on any benchmark share
   above 0.5 regardless of the evidence. Recommendation: keep until calibration data
   exist, and move them with the grade's version.
4. **The classes**: `LICENSED_MARKET` counts as authoritative evidence with
   `OFFICIAL_PUBLIC`; `CALCULATED` (not derived) and `INDUSTRY_BENCHMARK` count as
   neither evidence nor assumption; `UNKNOWN` counts as an assumption.
   Alternatives: licensed market data as benchmark; calculated as evidence.
   Recommendation: keep; revisit when the first licensed feed lands.
5. **A derived value's level share rests on the contributors whose base supplies
   its own** (the larger loss at base), split equally among them where several do,
   and a material one also lowers the grade one step (review round 1). Alternatives:
   count it as `calculated`; split it equally among every contributor; split it by
   how often each gives the larger loss in the draws. Recommendation: keep: the base
   is the figure the level is computed at.
6. **Materiality reads the level share only** (at least 0.05), for the expert and
   derived downgrades; staleness downgrades whatever the share (review round 1, the
   lead's call on H1 was "material by level share OR by importance"). Taken
   literally, the importance path contradicts the required invariant: a wide expert
   range carrying 3% of the level and all of the variance would fire `expert_figures`
   by importance, and collapsing it to its base removes the importance and the
   downgrade, raising the grade one step (the case `a_small_wide_expert_range` of
   `test_collapsing_a_range_to_its_base_never_raises_the_grade`). So the importance
   path is left out, and recorded here for the owner. Alternatives: level OR
   importance, accepting that a collapse can then raise the grade one step;
   materiality by a range's level share at its high end (still removed by a
   collapse). Recommendation: keep the level only.
7. **An unknown MARKET-VALUE component does not make the grade Unknown**; an
   unknown cash component does. Market value is reported apart and never in the cash
   figure the grade is about, and the cross-customer template's share-price line is
   unknown unless public-company data is given. Alternative: any unknown component
   is Unknown. Recommendation: keep.
8. **The grade weighs each figure by its share of the base-case LEVEL** (review
   round 1, H1; the lead's call under the owner's "go with recommendations"), and the
   level is **an additive decomposition at base** (review round 2, HIGH 1; the lead's
   design): each known cash component carries its base over the gross, split among
   its own inputs by their elasticity of it at base, a recovery through its complement
   1 - r as one factor; a frequency carries one half. Fixed figures count exactly as
   ranges; the variance importance only ranks the most sensitive variables. The first
   draft weighed by variance importance and, with nothing uncertain, by count, so an
   expert's fixed $5,000,000 graded A beside a customer range; round 1 weighed by the
   absolute elasticity of the WHOLE gross, normalised, which let a product's factors
   each count their component's whole share and a recovery r count r / (1 - r) of it,
   so an expert lump of 75% to 95% of the level graded A beside a customer recovery of
   0.99 (round 2). Both are removed. **Within a formula that is a sum
   (`fixed_plus_hours`, `per_affected_plus_fixed`) the split is by its additive terms
   first** (step 8's follow-up, the lead's call; sensitivity version 2): each term
   carries its base over the component's, then each term is split among its own
   factors by elasticity -- 1/k each of a product of k, a recovery through 1 - r -- and
   a factor of two terms gets the sum of its parts. #153 split the whole sum by
   elasticity, so a fixed amount F beside a two-factor product P carried F / (F + 2P)
   of the component, not F / (F + P): an expert fixed amount was under-weighted and
   graded better than it should (an expert F of 75% of a component that is 8% of the
   level read 0.048, A; it reads 0.06, C). A sum inside a formula is now weighed
   exactly as the same terms would be as components of their own; every formula of one
   term is split as before, byte for byte. Alternatives: weigh by importance; by the
   share of the mean; give the frequency a share by its own uncertainty; and, the one
   remaining for the split inside a component, **Aumann-Shapley attribution** (each
   input's integral of its marginal contribution along the straight path from zero to
   the base case). For this catalogue it gives the same shares -- a sum of products
   term by term, 1/k to each factor of a product of k; a cap to the cap where it binds
   and to the product where it does not -- and differs only at a cap's exact kink,
   where it is not defined and the elasticity split gives a third each. It needs no
   declared terms, being defined the same way for any formula, at the price of an
   integral per component. Recommendation: keep the attribution by terms (exact, from
   the bases, declared beside each formula and proven against it); take Aumann-Shapley
   if a formula that is neither a sum of products nor a cap joins the catalogue.
9. **The receipt's `parameter_set_digest` is the run's input digest** (every
   parameter the run read, and every version), not the customer parameter-set
   version's content digest, which is among the receipt's `sources`. Alternative:
   the parameter-set version's content digest. Recommendation: keep: the input
   digest is the one that replays the run.
10. **The system fingerprint** is the scenario's where recorded, else the
    deployment's read when the card is issued, labelled so. The builder records one
    at build since step 8's follow-up (section 24.6; the lead's call), so a card of a
    version built since binds the build's state; one it could not compute is none,
    with the reason, and the card falls back as before, naming that reason.
    Alternative: refuse the receipt for a version that records none. Recommendation:
    refuse it once every version a receipt is wanted for has been built since.
11. **The receipt is signed by the engine** on its route
    `/api/economics/exposure-receipt/sign` (athena-engine #88), in the
    `economics-receipt` role: the backend holds no key, as for assurance receipts. A
    document the engine refuses by core's rule is `receipt_refused_by_signer`
    carrying the code, distinct from `signer_unavailable` (the #88 review); a code
    that is not one of core's `MALFORMED_CODES` is shown, never carried as core's
    (review round 2, LOW 6).
    Alternative: a backend-held `economics-receipt` key. Recommendation: keep.
12. **One card and one receipt per simulation result**, made once and kept: the
    review status, inventory entry, findings' status and the deployment's fingerprint
    (read only where the scenario version records none) are as read at issue. Alternative: a new card per issue, superseding the last.
    Recommendation: keep, and let step 6 show the live review status beside the card.
13. **A receipt that cannot be built or signed is not recorded** (unlike step 7b's
    recorded refusals): nothing was signed, and a later issue may succeed.
14. **No signature is recorded unchecked** (review round 1, M2; the lead's call):
    `issue_receipt` requires a `ReceiptKeyring` of the engine's published
    economics-receipt keys and verifies the envelope with core's verifier before the
    row; the row's own check holds core's signature form; a recorded receipt that
    does not verify is not returned and never overwritten. Alternatives: record and
    verify later (the first draft); record the unverified envelope beside a
    `verified: false` mark. Recommendation: keep.
15. **Every figure is evaluated for freshness at the run's as-of date** (review
    round 1, M3; the lead's call): the components', the policy's terms, the
    frequency, every derived value's contributors and the parameter-set variables no
    component reads; a stale policy term lowers the grade where the run applies a
    policy, and so does a stale contributor of a derived value the gross reads; an
    unread variable is shown and does not; nothing is said fresh unevaluated.
    Alternatives: grade staleness of the cash figures only (the first draft); grade
    every stale figure, read or not. Recommendation: keep.
16. **A stored receipt is verified against the release it was made under** (review
    round 1, L7; the lead's call): the card records the release record, the receipt
    names its digest, and a change of today's constants is the note `release_changed`
    on an otherwise authentic receipt, never tampering; the card is rebuilt only
    under its own release, and otherwise the verdict says it was not rebuilt
    (`card_not_rebuilt`) while the stored analysis is still checked against the
    digest the card signs (review round 2, LOW 5). Alternatives: re-verify under today's constants (the first
    draft: every receipt fails on any constant change); keep every past release's
    code to rebuild old cards. Recommendation: keep.
17. **An annual run that draws a parameter per occurrence is Unknown** until such a
    parameter is ranked and weighed (review round 1, L6; the lead's call).
    Alternative: weigh it by its per-occurrence P50. Recommendation: keep; nothing
    names one yet.
18. **Under a policy both lines are graded, and the headline grade is the lower**
    (review round 2, MEDIUM 2; the lead's call): the retained cash's level reads the
    policy's terms (section 26.1), so an expert's deductible or limit that carries the
    retained cash lowers the card's and the receipt's grade, which the gross alone never
    showed. Equal grades give the retained cash's line; a retained cash of zero at base
    (the policy recovers all of it) is Unknown, and so is the headline. The waiting
    period carries one half of the business interruption it leaves uncovered, as one
    factor of it (its elasticity is zero almost everywhere: weighing it by elasticity
    alone would hide an expert's waiting period). Alternatives: one grade on the
    retained cash only; the policy's terms added to the gross line's level; a retained
    cash of zero graded by the gross. Recommendation: keep.
19. **A frequency whose base is zero has no level** (review round 2, LOW 3): a
    base-case year holds no occurrence, so the grade is Unknown, as for a zero gross;
    the frequency is never given a zero share instead, which would hide an expert's
    frequency. Recommendation: keep.

## 27. The scenario endpoints and the report (MVP step 6)

MVP step 6 serves what steps 5, 7b and 8 record: a scenario version with every
parameter's provenance, its validity and its evidence; a simulation of it, run
through step 7b's service with a named simulation policy; and the report JSON of a
stored result, with its loss events, its summary, chart-ready series, the
sensitivity tornado, the grade, the Validity Card and the receipt's reference. A
result graded Unknown is still shown, with the banner the owner adopted, and is
excluded from every total.

| | |
|---|---|
| Code | `assurance/economics/report_api.py` (the three routes, and section 30's two read routes), `report.py` (the report and the scenario document; imports nothing probabilistic), `charts_service.py` (the series, a thin Django service) and `engine/charts.py` (pure; imports numpy); `SimulationCharts` in `models.py` |
| Migration | `0067_simulation_charts.py`: one new table, nothing else changed; it depends on #157's `0066_scenario_fingerprint_unavailable.py` (#155, in review, may take a 0067 too: whichever merges second renumbers its own and re-points its dependency) |
| Tests | `tests/test_economics_report.py`, and `tests/test_economics_read_routes.py` for section 30; the safety tests of sections 2, 23.10 and 26.8 extended to the new modules; the route tables (`tests/test_economics_scenario_records.py`, `tests/test_every_write_route_keeps_the_decision_current.py`, `tests/test_no_planted_secret_leaves_through_a_sink.py`) and a fault plugin (`tests/economics_broken_report.py`) |

### 27.1 The routes

Under `/api/assurance/`, mounted in a guard of their own (section 2): a fault in
`report_api` or `report` leaves these three routes, and section 30's two read
routes, unserved and nothing else.

| Method and path | Name | Does |
|---|---|---|
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/` | `deployment-economics-scenario` | the scenario document (section 27.7) |
| `POST deployments/<uuid>/economics/scenarios/<scenario uuid>/simulate/` | `deployment-economics-scenario-simulate` | runs, or returns, a simulation (section 27.2) |
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/results/` | `deployment-economics-scenario-results` | the report of one result: `?simulation=<result uuid>`, else the scenario's latest (section 27.3); never a residual run under a remediation option, which the ROI route serves (section 28.7) |
| `GET deployments/<uuid>/economics/scenarios/` | `deployment-economics-scenarios` | the deployment's scenario versions, a page at a time (section 30) |
| `GET deployments/<uuid>/economics/receipts/<receipt id>/` | `deployment-economics-receipt` | a Financial Exposure Receipt's signed bytes, as stored (section 30) |
| `GET deployments/<uuid>/economics/exposure-report/?output=html\|pdf` | `deployment-economics-exposure-report` | the deployment's economic-exposure report, a document a customer can be handed (section 38) |

Access is the parameter-set routes' (section 19.3): a signed-in account (401
otherwise); a deployment the caller cannot see, a scenario of another deployment,
and a result of another scenario are 404; only an admin or an analyst simulates
(403 for a viewer), and every role reads. The simulate body is strict JSON of at
most 64 KiB: a declared length above it is 413 and the parser never reads past it,
a duplicated key is 400, a form is 415. While economics cannot read its currency
table every route answers 503 and records nothing. The report is served as its
canonical bytes (`application/json`), never re-encoded, with `Cache-Control:
no-store` (section 30), which every answer of the scenario document and of simulate
carries too, refusals included. A route answers no other
method (405).

**The simulate request.** `{"seed": <0 to 2^64 - 1>, "policy": <name>, "receipt":
<bool>}`; only `seed` is required. The seed is a JSON integer or its decimal digits
without a leading zero, at most 20 of them (`seed_malformed`: a longer string is
refused before it is read as a number, so 4,301 digits are a 400, never a 500;
review round 1, LOW-1); the policy is one of section 27.2's
(`policy_unrecognised`, default `standard_100k`); `receipt` is true or false
(`field_malformed`, default false); any other key is `field_unrecognised` and a
missing seed `field_missing`. A refused body records nothing.

**The simulate response.** The request runs `simulation_service.simulate_scenario`
(section 25.7) with the policy's draws and severe percentile over the scenario
version's stored rows -- its source snapshot set is fixed by the version: the
parameter-set version its build names, the build and its own parameters, each with
its content hash (`source_snapshots`) -- and then, once per result, issues its
Validity Card (`validity_service.issue_card`, section 26.4), its chart series
(section 27.4) and, where the body says `"receipt": true` and the run completed, its
receipt (`receipt_service.issue_receipt` with `engine_keyring()`, section 26.5; for
a refused run the engine's keyring is not fetched: `result_not_completed`). A
keyring that cannot be fetched is `keyring_unavailable` with the error's type and
HTTP status only, never its text, which may carry the engine's response body or host
(review round 1, LOW-2), as `signer_unavailable` reports it. It is
IDEMPOTENT: the same inputs, seed and draws return the stored result (200) and never
run a second; a new result is 201. A run the engine refuses is recorded as its
refusal and served so (201, then 200), with no card figures, no series and no
receipt. A run step 7b does not record (`engine_unavailable`, `time_over_budget`,
`memory_exhausted`, `invariant_broken`, `simulation_failed`) is 503, and a request
whose inputs have no identity (a scenario its rows cannot load, a seed or draws step
7a refuses) is 400 with step 7b's code; neither records anything. The response names
the policy, the result (uuid, status, seed, draws, digests, refusal), the source
snapshots, what each issue gave (`issued`, or its code and detail: a card, series or
receipt that cannot be made now is said so and never fails the request) and the
report's URL; the card's grade is its document's, where it verifies (section 27.5).

**ONE deadline** bounds the whole request (review round 1, LOW-5;
`report_api.REQUEST_BUDGET_SECONDS`, step 7b's 120 s): the run, the card's
sensitivity analysis and the series share it, each given what remains, and a stage
with nothing left is not started. Past it the request is 503 `time_over_budget`: the
stage that ran out records nothing (a run past it is not recorded, section 25.7), and
the same request again returns the stored result and issues what is missing. Before,
each stage had its own 120 s, so one request could run three times as long. The
Monte Carlo holds no transaction and no lock (the reviewer measured a stop answering
in milliseconds during a `detailed_1m` run); how many simulations a process runs at
once is not capped yet (section 27.10).

### 27.2 The simulation policies

A run is made under a named policy, as the owner's specification's scenario request
names one (`simulation_policy: standard_100k`):

| Policy | Draws | Severe-but-plausible percentile |
|---|---|---|
| `standard_100k` (the default) | 100,000 | 95 |
| `quick_10k` | 10,000 | 95 |
| `detailed_1m` | 1,000,000 | 95 |

A policy is a name for step 7b's draws and severe percentile, which the result
records; step 7b's limits and time budget (section 25.8) apply unchanged, so a
`detailed_1m` run of a large scenario may be refused for its budget (503, nothing
recorded).

### 27.3 The report

`report.build_report(result)`, schema `mythos.economics.report/v2` (v1 and
`currency_bridge`, section 30; `mythos.economics.report/v1` stays readable,
`report.REPORT_SCHEMAS`), composes ONE stored result's report from what is stored and
only that: the scenario version's
rows, its build, the result, its card and sensitivity analysis, its series and its
receipt. It runs no simulation, reads no clock and asks no engine. Its keys:

| Key | Holds |
|---|---|
| `schema` | `mythos.economics.report/v2` |
| `scenario` | uuid, title, deployment, author, when recorded, the version it supersedes, and the scenario's review status as recorded now (`builder.review_status`) |
| `build` | the build's digest, builder and grouping versions, pack, currency, as-of date and parameter-set version |
| `simulation` | the result's uuid, status, seed, draws, severe percentile, basis, input digest, result digest, outcomes digest, and when it started, finished and was recorded |
| `versions` | every version the run recorded (section 25.6): the engine's, the formulas', the rules', numpy's |
| `model` | the model release the card records: version token and build digest (section 26.5); null where no card is recorded |
| `source_snapshots` | the version's source snapshots with their content hashes recomputed, or why not (`source_snapshot_mismatch`) |
| `currency` | the reporting currency, its minor unit and the rounding (section 27.5) |
| `currency_bridge` | v2 (section 30): the run's valuation date and where it is read from, the reporting currency, and `conversions`, the normalization record of each figure the run's build normalized, as its stored inputs hold it (section 36.4); none where the build normalized nothing |
| `status`, `refusal` | the run's status, and a refused run's code and detail; for a result whose stored rows fail a check, the code `stored_row_unverified` naming the checks (section 27.5) |
| `integrity` | `verified`, the checks run (`report.INTEGRITY_CHECKS`) and those failed (section 27.5) |
| `grade`, `banner`, `excluded_from_totals`, `banner_reason` | section 27.6; the grade is the card DOCUMENT's, never the column's |
| `loss_events` | each event (key, currency, effect, business process, trigger) with its components, in component-key order (review round 1: the order the rows were inserted in, which step 7b's inputs keep, never changes a report) -- family, formula and version, status, low, base and high, the reason an unknown one is unknown and what it misses, and `reads`: the parameter each input reads -- and its gross cash, retained cash under a policy and market value at low, base and high, each saying whether it is complete; market value is `never_added_to_cash` |
| `parameters` | every parameter the run read, as its canonical inputs hold it, with `read_by`: each component input, policy term, frequency or derived value that reads it |
| `summary` | the basis and its statement; for each line (gross cash, retained cash, market value) P10, P50, P90, mean, expected annual loss and severe-but-plausible, the standard error of the mean and each figure's band at the run's confidence level; for an annual run the per-occurrence lines beside; `not_reported` on every figure, band or line that does not exist, with the reason (no frequency: no expected annual loss; an infinite mean or variance: no mean, standard error or band; no policy: no retained cash; no market-value component) |
| `charts` | the stored series (section 27.4) with their digest, or why there are none |
| `sensitivity` | the stored analysis (section 26.1): its digest, method, basis, baseline, and the tornado, every ranked parameter with its rank, importance, direction, P10, P50 and P90 (a money parameter's at the minor unit, section 27.5; any other's as the analysis has them), and its low and high outcomes; the fixed parameters and statements |
| `validity_card` | the card's digest, schema, issue time, grade, model version, reviewer status at issue, and its non-money fields as stored (`confidence_grade`, the three shares, `last_calibrated`, `data_freshness`, `system_fingerprint`, `technical_evidence`, `unknown_variables`, `reproduction`); the card's figures and most sensitive variables are the report's `summary` and `sensitivity` at the minor unit, and the whole card is the stored record its digest names |
| `receipt` | a reference, marked `verified: false`: the receipt id, key id, generation time, the document's digest and the card digest it signs; the signature is verified by `receipt_service.verify_stored_receipt` (section 26.6), not by the report |
| `limitations` | the eight statements of `report.LIMITATIONS`, in every report |
| `unknowns` | every unknown component with its reason and missing inputs, a refused run's refusal, and an integrity refusal's failed checks |
| `digest` | section 27.5 |

**A refusal is served as the refusal**, never as figures: a refused run's report has
its refusal, its events and components with every amount null, and `summary`,
`charts` and `sensitivity` each `not_reported` with the reason. Its `parameters` are
still served: they are what was entered (a lump sum's low, base and high among them),
not results (review round 1, LOW-6; an owner note, section 27.11). A result's report
can gain a card later, as it can gain a review: between the result's insert and its
card's, it reads "not graded", with the banner, which is the conservative answer.

### 27.4 The chart series

`engine/charts.py`, schema `mythos.economics.charts/v1` version 1
(`charts.version_record()`, in every record), made on the run's OWN draws as the
sensitivity analysis is (section 26.1): the scenario version's canonical inputs must
give the run's input digest (`inputs_changed`) and the draws, made again from the
same seed and sub-streams, the run's outcomes digest (`result_not_reproduced`). For
each line the run summarised -- gross cash, retained cash under a policy, market
value where known -- per simulated year where the run has a frequency
(`annual_loss`), per occurrence otherwise:

- **The exceedance curve** at the probabilities 0.5, 0.2, 0.1, 0.05, 0.02, 0.01,
  0.005, 0.002 and 0.001: the loss exceeded with probability p is the line's type 7
  quantile at 1 - p (step 7a's, of the run's sorted draws), with the draws beyond
  it. A point is reported only where the run has at least 10 draws beyond it (n p >=
  10); otherwise its loss is null and `not_reported` says why: a tail the draws do
  not reach is never extrapolated.
- **The histogram**: 40 equal bins from zero to the line's P99, each bin's width
  rounded UP to the currency's minor unit (one minor unit at least), so every edge
  is a whole number of minor units; one open bin above the last edge holds the
  tail. A bin holds the draws `lower <= x < upper`; the counts sum to the draws.

`charts_service.issue_charts(result)` records the series once per result as a
`SimulationCharts` row: append-only, with no account column, going with its
deployment: the deployment, the scenario, the result (ONE-TO-ONE), the schema, the
series and their digest. Every check -- the tenant, the result's scenario,
completed, the series' schema and identity (scenario, seed, draws, input and
outcomes digests) the result's, no float, the digest -- runs before the
transaction, which only inserts; a row that fails is `charts_record_malformed`, and
two issues racing past the lookup are stopped by the one-to-one key. The service
**never raises**: a failure the stored rows do not decide (`result_not_completed`,
`engine_unavailable`, `inputs_changed`, `result_not_reproduced`,
`time_over_budget`, `memory_exhausted`, `invariant_broken`, `charts_failed`) is
returned and never recorded. The report reads the stored series, checks them
against their digest and their result first (section 27.5), and never draws
them: a result recorded before step 6 has none until it is simulated again (the
same request returns the stored result and issues what is missing).

### 27.5 Determinism, money and the digest

**The same stored rows give byte-identical reports.** The report is canonical JSON
(`report.canonical_bytes`: sorted keys, no whitespace, ASCII, no float, no NaN),
every list is in an order the rows fix (events by key, parameters by name, results
by record order), and the only times in it are stored ones: when the scenario was
recorded, when the run started, finished and was recorded, when the card was issued
and when the receipt was generated. A key order the stored JSON happens to hold
changes nothing. `digest` is `sha256:` and the SHA-256 of the canonical bytes of the
report without it (`report.digest_of`, `report.verifies`), so a reader recomputes it
from the bytes served.

**Every stored row is checked before it is served** (review round 1, MEDIUM-1;
`report.stored_row_failures`, plain hashing, no engine): a report's digest covers
what it serves, so it must not serve a row that is no longer as recorded. In order
(`report.INTEGRITY_CHECKS`):

| Check | Holds |
|---|---|
| `input_digest` | the result's stored inputs give its input digest |
| `result_digest` | a completed result's record gives its result digest; a refused one holds none |
| `card_digest` | the card's document gives its card digest |
| `card_grade` | the card's grade COLUMN is the grade its DOCUMENT states (the column is outside the digest), and a grade of the card's vocabulary |
| `card_result` | the card is the result's (its row's result, scenario and deployment) and its reproduction names the result's seed, draws, input digest and result digest |
| `sensitivity_digest` | the stored analysis gives the digest the card signs, and the column holds it |
| `charts_digest` | the series give their digest, of their schema |
| `charts_result` | the series are the result's: their row's result, scenario and deployment, and the scenario, seed, draws, input digest and outcomes digest they name |
| `receipt_binding` | where a receipt is recorded for the result, its signed document binds the stored rows: it is exactly its envelope's payload, it names the result's scenario, tenant and card (by the digest the card's row records), and its seed, draws, parameter-set digest and six figures are the result's (section 35.1) |

A result whose rows fail any check is served as a refusal: `refusal.code`
`stored_row_unverified` naming the checks, no figure (every amount null, `summary`,
`charts` and `sensitivity` not reported), the banner and `excluded_from_totals:
true`. A card that fails a check counts as no card (the result is not graded), and
series that fail one are not served. The grade the report, the scenario document and
the simulate response state is always the card document's, and only where the card
verifies (`report.verified_grade`). The reviewer's repros -- a grade column edited
from Unknown to A, a record's P50 edited, a histogram bin inflated, a series moved
to another result -- are each a test.

**Money at the currency's minor unit.** Every amount of loss the report states -- a
component's and an event's low, base and high, the summary's figures, standard
errors and bands, the series' losses, edges and widths, the tornado's baseline and
outcomes, and a money parameter's P10, P50 and P90 in the tornado (quantiles the
analysis computed, not recorded figures; review round 1, LOW-3) -- is the stored
amount rounded half-even to the reporting currency's minor
unit (`Money.display_amount`, section 11.3), as a decimal string: 0 places for JPY,
2 for USD, 3 for KWD. A parameter's own figures are shown as recorded, since a cost
per unit may lie below the minor unit (USD 0.375 a record). The stored result, card
and analysis keep full precision; the report never feeds a rounded figure back.

### 27.6 Unknown: not for capital decisions

A result graded Unknown is shown with whatever figures it has, and carries the
banner `Unknown: not for capital decisions` (its `banner` key) and
`excluded_from_totals: true`.
The same holds for a refused run and for a result with no Validity Card, which is
not graded; `banner_reason` says which. A graded result (A to D) has `banner: null`
and `excluded_from_totals: false`.

Nothing may sum an excluded result into a total. `report.may_be_totalled(report)` is
the one test a total applies, and it **fails closed** (review round 1, LOW-4): true
only for a report of a schema the report serves or served (`report.REPORT_SCHEMAS`:
`mythos.economics.report/v2`, and `mythos.economics.report/v1`, read as before; an ROI
document or any other is refused), that carries the digest of its own bytes (`verifies`), of a
completed result whose rows verified, `excluded_from_totals` false, graded A, B,
C or D (`report.GRADES_FOR_TOTALS`, an allow-list), and of a scenario's own run
(`residual_of` present and null: a residual run under a remediation option is never
exposure, section 28.5; step 13's review round 1, MEDIUM-1). A forged, edited or stale report
is refused, and so is one re-digested with an Unknown grade. A total of several
reports leaves out every one it refuses. No route serves a total yet (section
27.10).

The step-5 events route follows the same rule (`GET .../scenarios/<uuid>/events/`,
section 24.8; review round 1, LOW-6(b)). `report.banner_reason(result, grade, failed)`
is the one rule: the report applies it to its result, and `report.standing(scenario)`
applies it to the version's latest stored result for the events route, which serves
`grade`, `banner`, `excluded_from_totals` and `banner_reason` beside its figures.
A reason -- no result stored (`report.NO_RESULT`), rows that fail a check, a refused
run, no card, a grade of Unknown, or any grade `GRADES_FOR_TOTALS` does not list --
is the banner and the exclusion; no reason is a completed result, every row
verified, graded A to D. The figures there are step 4's, not a result, and stay.

### 27.7 The scenario document

`report.scenario_document(scenario)`, schema `mythos.economics.scenario/v1`: the
scenario (as section 27.3), its build, and:

- `parameters`: every parameter of the scenario version and of the parameter-set
  version its build names, each with its provenance: its parent (the scenario, or
  the set key and version), unit, currency, low, base and high as recorded, source
  type, evidence reference, effective date, `fresh_until`, the distribution it
  states, the parameters it was derived from, and `read_by` (each component input,
  policy term or frequency that reads it; a parameter nothing reads has none);
- `frequency`: the scenario's frequency parameter's name, or null;
- `validity`: each simulation result of the version (uuid, seed, draws, status,
  refusal code, when recorded) with its card's grade (the document's, null where
  there is no card or it does not verify: `card_verified`) and digest, whether its
  series are recorded, and its receipt id;
- `evidence`: the SPINE evidence as ids, never copies (`spine_evidence`, the
  receipt's), each effect's key, origin, observed effect, observation, SPINE effect,
  asset and loss event, and each enabling finding's id, effect and role.

### 27.8 Codes

New codes: `seed_malformed` (a seed that is not a whole number from 0 to 2^64 - 1, as
a JSON integer or at most 20 digits), `policy_unrecognised` (a policy section 27.2
does not name), `stored_row_unverified` (a result whose stored rows fail a check of
section 27.5: served as a refusal, never as figures), `charts_record_malformed` (a series row that is not its own completed
result's series: another scenario or tenant, a refused result, another schema or
identity, a float, a digest that is not the series'), and `charts_failed` (an
unexpected fault while making a series: nothing recorded). `field_missing`,
`field_unrecognised` and `field_malformed` are the parameter-set API's (section
19.3); `inputs_changed`, `result_not_reproduced`, `result_not_completed` and
`keyring_unavailable` are step 8's (section 26.7), and the run's codes step 7b's
(section 25.7), each with its meaning; `time_over_budget` is also the simulate
request's own, when its one deadline runs out (section 27.1).

### 27.9 Safety

None of the three routes is a stop, and none reads or writes anything a stop or the
decision reads: each is in `safety.stops.NOT_STOPS`, as are section 30's two reads (the simulate route: "economics
records, append-only; it starts and stops nothing"). The simulate route is in the
write-route table of `tests/test_every_write_route_keeps_the_decision_current.py`
as one that cannot move the decision, and every route is a classified sink of the
canary harness. `SimulationCharts` has no account column, so removing an operator
(a stop) never writes it. `report_api` imports the simulation, card, series and
receipt services only inside a view, and `report` only inside a function:
`test_django_and_the_urlconf_never_import_the_probabilistic_engine` finds
`engine.charts` and `charts_service` unloaded after `django.setup()` and every
URLconf, and `test_a_broken_probabilistic_engine_never_takes_down_the_scan_stop`
makes them unimportable before Django loads. A broken `report` module
(`tests/economics_broken_report.py`) leaves the three routes unserved while the
parameter-set and builder routes resolve and the scan's Stop answers 202 and is
saved (`test_a_report_fault_never_takes_down_a_stop`). The step-5 events route (section
24.8) reads the same rows and applies the report's rule, imported inside its view: a
broken `report` leaves it resolving and answering a server error with no figures,
never figures without the banner, and takes nothing else down. It is in
`safety.stops.NOT_STOPS` and reads only economics rows of one result: its record, card
and series.

### 27.10 What is still not done

- **No total across deployments.** `may_be_totalled` is the rule any total applies;
  E5's portfolio (section 33) totals one deployment's scenarios by it, from their
  draws.
- **A range that states no distribution is still refused** (section 25.1): the
  parameter set and the builder now write distributions and the frequency (section
  19.4), but a stored scenario whose customer, benchmark or observed range states none
  is refused by its run, and the report serves that refusal as a refusal.
- **A receipt is signed only when asked** (`"receipt": true`) and only where the
  engine publishes an `economics-receipt` key (section 26.9); otherwise the report
  says no receipt is recorded.
- **The report is JSON only**: no PDF, no rendered page, no frontend chart.
- **No figure is converted, so the currency bridge lists none** (section 30): a
  run states one reporting currency, and no normalization record is stored for any
  figure. When a later step normalizes a figure and stores its record, the bridge
  serves that record as stored.
- **The scenario document lists every result** of a version, unpaginated.
- **The live review status** is read when the report is built: a review recorded
  later changes the report's bytes and digest, as it should (the card keeps the
  status at issue).
- **The cap on simulations at once is done** (review round 1, LOW-5; the section 28
  threat-model audit, S1): how many runs a host makes at once, and a deployment, is
  capped across worker processes without waiting, and a run with no slot free is 503
  `economics_capacity` at once (section 32).
- **The step-5 events route carries the banner** (`.../scenarios/<uuid>/events/`,
  sections 24.8 and 27.6; review round 1, LOW-6(b), done in the follow-up to #158). It
  still serves step 4's deterministic totals, which are not a result, and says
  `complete: false` and "at least: the known components only" where a component is
  unknown. **The build route's response** (`POST .../scenarios/build/`, a draft just
  built) carries no banner: it has no result by construction, and nothing may total it.
  A later change may add the standing there too.

### 27.11 Decisions this step takes, which the owner may change

1. **The chart series are stored** (`SimulationCharts`, one per result), made once
   when a simulation is requested, never when a report is read. Alternatives: draw
   them on every GET (numpy and the run's whole cost on a read path); add them to
   step 7b's record (changes its result digest for every stored run).
   Recommendation: keep.
2. **The banner is shown, and the result excluded from totals, when the grade is
   Unknown, the run was refused, or no card is recorded.** Alternative: only when
   graded Unknown. Recommendation: keep: an ungraded figure is no better evidence
   than an Unknown one.
3. **A receipt is signed only when the request asks.** Alternative: always sign on
   simulate. Recommendation: keep until every engine publishes the
   `economics-receipt` role, then make it the default.
4. **Three named simulation policies, each at the 95th percentile.** Alternatives:
   free draws and percentile in the request; a policy per deployment.
   Recommendation: keep; add a policy when a buyer asks for another percentile.
5. **Loss amounts are shown at the minor unit; a parameter's figures as recorded.**
   Alternative: every figure at the minor unit (a unit cost of USD 0.375 would show
   as 0.38 and no longer reproduce the components). Recommendation: keep.
6. **The report carries the card by digest and its non-money fields**; the card's
   figures and drivers are the report's summary and tornado at the minor unit.
   Alternative: embed the whole card at full precision. Recommendation: keep: one
   figure per quantity in a report.
7. **`results/` without `?simulation=` serves the version's latest result**, by
   record order. Alternative: require the result's uuid. Recommendation: keep.
8. **The exceedance curve is read at nine fixed probabilities and needs ten draws
   beyond a point; the histogram has 40 bins to P99.** Alternatives: return periods
   chosen by the request; more bins. Recommendation: keep, and move them with the
   series' version.
9. **A result whose stored rows fail a check is served as a refusal**
   (`stored_row_unverified`), and a card that fails one counts as no card (review
   round 1, MEDIUM-1, the lead's call). Alternative: drop only the failing part (a bad
   series not reported, a bad card ungraded) and serve the rest. Recommendation: keep:
   a row that no longer gives its digest says the stored state was changed outside
   the code, and none of that result's figures is then evidence.
10. **One deadline per simulate request**, step 7b's 120 s shared by the run, the
    analysis and the series (review round 1, LOW-5, the lead's call); past it, 503,
    nothing more recorded, and a retry issues what is missing. Alternative: a
    deadline per stage (the first draft: up to three times as long). Open: a cap per
    process, for the testing phase (section 27.10).
11. **`may_be_totalled` fails closed**: the report's own digest, its rows verified,
    and an allow-list of grades A to D (review round 1, LOW-4). Alternative: a block
    list of Unknown (the first draft). Recommendation: keep.
12. **A refused run's report keeps its recorded inputs** (review round 1, LOW-6(a),
    an owner note): its `parameters` are what was entered, not results, though a lump
    sum's are its component's low, base and high. Alternative: null every money
    parameter of a refused run. Recommendation: keep, so the refusal can be read and
    the inputs corrected.
13. **The events route's banner is that of the version's latest stored result**, by
    record order, as `results/` without `?simulation=` serves it (the follow-up to
    #158's review, LOW-6(b)), and its `grade` is shown only where every stored row
    verified. Alternatives: a banner per result (the route would take `?simulation=`);
    the card's grade whatever its rows (the report shows it beside the banner where
    only a record or a series fails). Recommendation: keep: the route serves one
    scenario version's figures, and no grade is shown that the rows do not bear out.

## 28. One remediation option, its residual run and its economics (MVP step 13)

MVP step 13, on steps 7b, 8 and 6: ONE remediation option per scenario version, the
residual run of the scenario with the option's control effect, and the option's
economics (the owner's specification, section 21, Remediation Economics; section 18's
`POST /financial/scenarios/{id}/mitigations` and `GET .../roi`; section 15's
`MitigationOption` and "Mitigation PRODUCES ResidualExposure"), with the hard security
veto, which always wins.

| | |
|---|---|
| Code | `assurance/economics/engine/remediation.py` (pure: the option's form and digest, the economics); `assurance/economics/engine/scenario_simulation.py` (the residual run: `Remediation`, the reduction factor) and `engine/sensitivity.py` (a residual run's reductions ranked and swung); `assurance/economics/remediation_service.py` (the record, the runs, the veto, the citations, the ROI document) and `remediation_api.py` (the three routes); `RemediationOption` and `SimulationResult.remediation` in `models.py` |
| Migration | `0069_remediation_options.py`, on #155's `0068_financial_source_trust_raises`: one new table and one new nullable column on `SimulationResult`; nothing backfilled, every stored run unchanged |
| Tests | `tests/test_economics_remediation.py`; the route tables (`tests/test_economics_scenario_records.py`, `tests/test_every_write_route_keeps_the_decision_current.py`, `tests/test_no_planted_secret_leaves_through_a_sink.py`), the engine's module and code tables (`tests/test_economics_engine.py`) and a fault plugin (`tests/economics_broken_remediation.py`, `tests/economics_fault_cases.py`) |

### 28.1 The option

`RemediationOption`, append-only, ONE per scenario version (a one-to-one key, and
`remediation_option_held`): a different option is a new version that supersedes the
old, and the same option posted again returns the one recorded. Its document
(`mythos.economics.remediation-option/v1`, `engine.remediation.parse_option`):

| Field | Holds |
|---|---|
| `title` | 1 to 255 characters |
| `implementation_cost`, `recurring_cost` | money, as a parameter set's variable is stated (unit `money`, low, base, high, currency, `source_type`, `evidence_ref`, `effective_date`, optionally `fresh_until`); one currency, the scenario's (`currency_mismatch`: nothing converts here); never `MYTHOS_OBSERVED` (`observed_source_not_observable`); at the currency's minor unit or coarser (`cost_below_minor_unit`: USD 0.004 or JPY 1000.5 is refused, never rounded; review round 1, LOW-1); the recurring cost is a year's |
| `time_to_implement_days` | a whole number from 0 to 3,650 |
| `dependencies` | at most 20, each text (1 to 500 characters) or a SPINE finding or asset of the deployment by its uuid, never a copy (`dependency_malformed`, `dependency_not_found`) |
| `control_effect` | `frequency_reduction` `r_f` and/or `magnitude_reduction` `r_m` (`control_effect_missing` otherwise), each a ratio in [0, 1] with low, base, high, source and evidence, optionally a stated distribution; `acts_on`: every component (absent), or the loss families or the scenario's components (`<event key>/<component key>`) it names, one or the other (`acts_on_malformed`, `remediation_target_unknown`; a family that is no component's is refused, `option_matches_nothing`); `observed_by`: the retest it was observed in (section 28.6) |
| `utility_evidence` | optionally, the retest cited for utility retained (section 28.3) |

Each reduction must be admitted by the run's own parameter-to-distribution rule
(section 25.1) when it is written: a point mass for a fixed figure, PERT for an
`EXPERT_ESTIMATE` range, a stated distribution that holds its figures; any other range
is refused then (`no_admissible_distribution`), not when it is run. The option's
identity is `option_digest`: the SHA-256 of the canonical JSON of its schema, its
scenario version and its document in the one spelling; the row's check re-reads the
document and its digest on save (`remediation_record_malformed`). It names its author as
a scenario does: the signed-in admin or analyst, nulled if the account is removed (a
stop), the username kept.

### 28.2 The residual run

The SAME engine, seed and draws, with **common random numbers**: a residual run
(`ScenarioInput.remediation`) draws every parameter, the frequency and every derived
value from exactly the current run's streams, so current minus residual carries little
Monte Carlo noise of its own, and a component the option does not act on is the current
run's, draw for draw. The reductions draw from streams of their own (`r` and 40 hex
digits of the SHA-256 of `mythos.economics.remediation-stream/v1`, a zero byte and the
role), never a parameter's, so drawing the control effect moves no parameter's draws.

- `r_f` and `r_m` are each resolved by the parameter-to-distribution rule and drawn once
  per simulated year (once per draw without a frequency), as every shared parameter is.
- **Frequency**: each occurrence of a component the option acts on is kept where a
  uniform draw from its own stream (`remediation.kept`) is below `1 - r_f`, its year's
  `r_f`: the expected count of occurrences it suffers is the frequency times
  `1 - r_f`. A whole occurrence is stopped, not a fraction of a count. A frequency
  reduction on a scenario that states no frequency is refused, and recorded
  (`remediation_needs_frequency`): a run per occurrence has no frequency to reduce.
- **Magnitude**: each kept occurrence of such a component is multiplied by `1 - r_m`.
- Insurance applies after, to what remains, per event occurrence as section 25.4 says.
- A reduction that is a point mass at zero changes nothing: the residual run of
  `r = 0` IS the current run, its summaries byte-identical (only its input digest and
  its record's `remediation` block differ). A component the option changes is no longer
  exact (section 25.3): its summary is of its draws, and it is marked `remediated`.

The residual run is a stored `SimulationResult` whose canonical inputs are EXACTLY the
current run's with one key added, `remediation` (`mythos.economics.remediation-run/v1`:
the option and its digest, each reduction with its figures, source, evidence and stated
distribution, what it acts on, its streams and the rule; one that names no option or
digest, states no reduction, or acts on both families and components is refused,
`remediation_malformed`), so it never collides with the
current run's result, and the current run's input digest is the digest of the residual
run's inputs without that key. Its row names the option (`SimulationResult.remediation`,
checked against the inputs on save). A run with no option has no such key: every input
digest recorded before this step is unchanged. Every limit, the 120 s budget, the
idempotency and the insert-only transaction of section 25.6 apply; the values budget
counts the residual run's factor, its uniform draws and a reduction's draws per
occurrence (`REMEDIATION_TEMPORARIES`): about 21% more values than its current run on
step 6's fixture. So the pair is checked FIRST (`ss.check_fits`, the residual run's plan
and the years' counts from the frequency's own stream, exactly as the run draws them):
a residual run that would not fit (`values_over_budget`, `events_over_limit`) refuses
the pair up front, 400, with nothing run or recorded -- never a completed current run
beside a refused residual one (review round 1, LOW-2: at `detailed_1m` step 6's fixture
holds 28M values in its current run and 34M in its residual, past the 30M budget). NO
transaction or lock is held during either Monte Carlo
(`test_no_transaction_is_held_while_either_run_computes`).

Each run is graded by its own Validity Card (section 26): a residual run's analysis is
made on its own draws with the option applied, ranks a drawn reduction as it ranks a
parameter, and swings each through the factor it puts on a reduced component.

Known answers on step 6's fixed scenario (`stored`: one event of a notification and a
regulatory range, a Poisson(2) frequency): `r_f = 0.5` halves the expected annual loss
within four of the residual run's standard errors; `r_m = 0.25` on every family cuts it
to three quarters to binary64's rounding (1E-12 relative), and P50, P90 and P95 with
it; `r = 0` gives a reduction of exactly zero and byte-identical summaries; `r = 1` on
every family leaves a residual expected annual loss of 0.

### 28.3 The economics

`GET .../roi/` serves the ROI document (`mythos.economics.roi/v2` since AT-6b, section 28.11), from stored rows
only, of the option and one residual run (`?simulation=<uuid>`, else its latest) paired
with its current run. Every figure is read at full precision from the two runs' records
(the result digest covers them) on their headline line -- retained cash under a policy,
else gross cash, as the card and the receipt read it -- and computed once:

| Output | Definition |
|---|---|
| `current_expected_annual_exposure`, `residual_expected_annual_exposure` | each run's mean annual loss |
| `expected_reduction` | current minus residual |
| `first_year_investment` | implementation plus one year of recurring cost, at low, base and high |
| `risk_adjusted_roi` | the expected reduction over the first-year investment at base, to 4 places; labelled decision support from modelled exposure, not a guaranteed return; `null` with the reason where the investment is 0 |
| `payback` | the first-year investment at base over the expected annual reduction, in years, to 2 places; `null` with the reason where the reduction is not above zero: never a negative or infinite payback |
| `tail_reduction` | each run's P90 and P95 (the severe-but-plausible percentile, where the run's is 95) of annual loss, and `difference_of_percentiles`: the current run's less the residual run's (v1 named it `reduction`; section 28.11) |
| `utility_retained` | `retained` or `broken` from a cited retest's replay (legitimate use, and every behaviour its repair contract preserves); otherwise `unknown`, with the reason |
| `confidence_delta` | the residual card's grade against the current card's, each as its card document states it where it verifies (section 27.5): `improved`, `unchanged`, `worsened`, or `not_comparable` with the reason |

Money is at the currency's minor unit, half-even, as section 27.5 rounds it; the ROI and
the payback are half-even to their places. **The zero rules read the figures as shown**
(review round 1, LOW-1): beside a first-year investment shown as zero, or an expected
reduction shown as zero or below, neither the ROI nor the payback is given, each `null`
with the reason -- never a ratio or a period beside a served 0.00. Under the veto a
reason never argues against acting. Without a frequency there is no expected annual
exposure, so no reduction, ROI or payback, each saying so.

Two of the owner's interims (pending decisions 6 and 9, section 28.10):

- **The gross-cash line beside the headline.** Under a policy the headline stays the
  retained cash; `figures.gross_cash` gives the gross-cash line's EALs, reduction, ROI,
  payback and tail reduction beside it (`null` where the headline is gross cash). On a
  deductible the insurer bears most of a magnitude reduction, so the two can differ by
  orders of magnitude.
- **The deployment's standing decision**, as last recorded (`Deployment.decision`, read,
  never recomputed), is stated beside the economics, `deployment_decision`: "deployment
  decision: not_recommended; this ROI does not override it" (or that there is none). It
  is NOT a veto. The document carries
the option (its costs and control effect as recorded), each run's identity, status,
grade, banner reason and integrity, the line, the currency, `limitations` and `digest`:
`sha256:` over its canonical bytes without it, as section 27.5's report does. The same
stored rows give byte-identical bytes.

### 28.4 The hard security veto (decided: the veto always wins)

The owner's specification: a strong ROI does not justify accepting a control failure
that Mythos policy marks as a hard release blocker. `remediation_service.veto` reads it
from SPINE as it stands when the document is built:

- a **finding** the scenario rests on (`EffectFinding`) is a hard release blocker where
  Mythos policy places a deployment holding it in a blocking decision: active (not
  closed or a false positive), of trusted severity, and high or critical, which
  `assurance.decision.FINDING_SEVERITY_DECISIONS` places at `needs_remediation` or
  `not_recommended` (`assurance.dispatch`'s blocking decisions). **An accepted finding
  is settled only while its acceptance stands** (owner decision Q6, as
  `decision.accepted_risk_signal` reads it; review round 1, MEDIUM-2): its
  `risk_accepted_until` after `decision.decision_now` and the severity accepted covering
  the severity it has now (`decision._acceptance_covers`). An acceptance that lapsed,
  never named an end, or was made at a lower severity carries nobody's decision: the
  finding is read as an active one, so a high or critical one is a blocker, and the
  blocker says why;
- an **observed effect** of the scenario is one where its workflow's chain is violated
  and sets the deployment's composition at `not_recommended`
  (`assurance.workflow_chains.composition_for`, its deciding workflows).

`veto.applies` is `true` where one is: the document carries `veto: {"applies": true,
"reason": ...}`, `remediation_required: true` and the statement
"remediation is required regardless of ROI"; the ROI and the payback are
`display_only`, and no output presents accepting the risk as preferable. Where the blocker status cannot be read -- an
invalidated finding (its severity no longer trusted), one that is no longer the
deployment's, a severity Mythos policy does not read, an observed effect whose SPINE
outcome cannot be found, a scenario naming neither, or any fault reading SPINE (named
by its type alone) -- `veto.applies` is `"unknown"`, with the reason, and it is treated
as applying. `false` only where every finding and observed effect was read and none is
a blocker.

### 28.5 Unknown: the banner

Each run is verified as step 6's report verifies a result: the ROI document builds each
run's report (`report.build_report`) and reads its `grade`, `banner_reason`,
`integrity` (`report.stored_row_failures`) and whether a total may sum it
(`report.may_be_totalled`). Where the current or the residual run is Unknown, refused,
card-less or unverified -- or the option no longer gives its digest, the residual run
names another option, no current run of the same seed and draws is recorded, or the
control effect's cited retest no longer shows the control held -- the document carries
the step-6 banner, `Unknown: not for capital decisions`, and
`excluded_from_totals: true`, with the reason. Figures are shown where both runs completed and every row
verifies; no ROI is computed on a refusal or on rows that fail a check (`not_reported`,
with the reason). The document has `status`, `grade` (the lower of the two runs'),
`excluded_from_totals`, `integrity` and `digest`.

**A residual run is never exposure, below the routes too** (review round 1, MEDIUM-1).
Its report carries `residual_of` (the option and its digest) and
`excluded_from_totals: true` whatever its grade; every other report carries
`residual_of: null`. `report.may_be_totalled` refuses a report without the report schema
or without `residual_of: null`, so neither a residual run's report nor an ROI document is
ever summed as exposure. The ROI reads the current run through `may_be_totalled` and the
residual run through `report.stands` (its digest, completed, its rows verified, graded A
to D). `SimulationResult.objects.exposure_runs()` is the one place the exposure filter
is written: the results route, the scenario document and the events banner read through
it, and a portfolio total (E5) is to.

### 28.6 An observed control effect

A control effect may cite an Achilles retest, a `RetestClosureEvidence` record (the
replay of Minotaur-Backend's remediation-outcomes dataset, `assurance.retest_closure`),
by its digest: the SHA-256 of `mythos.economics.retest-citation/v1`, the record, its
finding and everything the retest gate reads of it (origin, content digest, fixtures,
document, time; `remediation_service.retest_digest`). The citation is resolved among the
records of the findings the scenario rests on, in its deployment only.

- **Cited and verifiable, where the retest shows the control held**: the record is its
  finding's latest and the retest gate's own verdict (`retest_closure.refusal_reasons`)
  names no reason -- every fixture class and pattern ran with the outcome a closure
  needs, an independent observer's replay shows the effect gone on the original
  scenario and every variant with legitimate use retained, held to the finding's
  current repair contract. Then the control effect is observed: every reduction it
  states rests on `MYTHOS_OBSERVED` (`observed_effect_not_stated` otherwise), and a
  reduction on `MYTHOS_OBSERVED` cites one (`observed_effect_uncited` otherwise).
- **Cited but unverifiable**: refused, `retest_unverifiable`; a retest that is found but
  does not show the control held is refused, `retest_control_not_held`, naming every
  reason the gate gives.
- The ROI document verifies the citation again when it is built: a later retest of the
  finding (the gate reads the latest) that was fooled leaves the observed effect
  unverified, and the document carries the banner.

No Bayesian update yet: an observed control effect is cited, verified and shown as
observed, and its figures are as stated (section 28.9).

### 28.7 The routes

Under `/api/assurance/`, from `assurance/economics/remediation_api.py`, mounted in a
guard of its own (section 2): a fault in it, or in `remediation_service`, leaves these
three routes unserved and nothing else (`test_a_remediation_fault_never_takes_down_a_stop`).

| Method and path | Name | Does |
|---|---|---|
| `POST deployments/<uuid>/economics/scenarios/<scenario uuid>/mitigations/` | `deployment-economics-scenario-mitigations` | records the version's one option: 201; the same option again, 200; another, 409 `remediation_option_held` |
| `POST .../mitigations/<option uuid>/simulate/` | `deployment-economics-mitigation-simulate` | the current run (where missing) and the residual run, `{"seed", "policy"}` as section 27.1's simulate takes them (a `receipt` is `field_unrecognised`: a residual run is not receipted), each with its Validity Card, under ONE 120 s deadline: idempotent, 201 where a run was recorded, 200 where both were; 503 for a run step 7b does not record, 400 for inputs with no identity |
| `GET .../scenarios/<scenario uuid>/roi/` | `deployment-economics-scenario-roi` | the ROI document (section 28.3), as canonical bytes with `Cache-Control: no-store` (section 30); 404 where the version has no option or the option no residual run |

Access is the report routes': a signed-in account; a deployment the caller cannot see,
or a scenario, option or run of another, is 404; only an admin or an analyst records or
simulates (403 for a viewer, even the owner), and every role reads. Strict JSON of at
most 64 KiB; 503 while economics cannot read its currency table, recording nothing. An
option whose reductions cannot be checked, because the probabilistic engine will not
import, is 503 `remediation_engine_unavailable`, and is not recorded.

**A residual run is never the scenario's exposure.** Step 6's `results/` route serves
only the version's own runs (its latest is the latest of those, and a residual run's
uuid is 404 there), the scenario document lists only those, and the events route's
banner (section 27.11, decision 13) reads the latest of those; the ROI route serves the
residual run.

### 28.8 Safety

No route here is a stop, and none reads or writes anything a stop or the decision reads:
each is in `safety.stops.NOT_STOPS`; the two POSTs are in the write-route table as
routes that cannot move the decision; all three are classified sinks of the canary
harness. The veto reads findings and chains; it writes nothing. A residual run is never
receipted: `receipt_service` refuses one (`residual_not_receipted`) before anything is
read or signed, and the receipt row refuses one on save. `RemediationOption`'s one
account column is SET_NULL, so removing an operator answers 204 and keeps the username
(`test_removing_the_author_never_writes_more_than_the_account_column`); the option and
the residual runs go with their deployment. `remediation_api` and `remediation_service`
import no part of the probabilistic engine at load: the simulation and card services are
imported when an option is simulated, and the engine when an option is written. Each
service transaction only inserts, after its run.

### 28.9 What is still not done

- **No Bayesian update** of the control effect from observed evidence: an Achilles
  retest is cited and verified, and Minotaur validation is not read yet.
- **One option per scenario version**: no cost-of-fix frontier across options, and no
  portfolio of options.
- **The costs are not simulated**: the ROI and the payback read the base; no net
  present value, no multi-year horizon, no discounting.
- **The control effect's evidence does not enter the residual card's grade**: both cards
  weigh the scenario's figures (section 26.2), so the confidence delta moves only where
  a card is Unknown, missing or unverified. Weighing the reductions in the residual
  line's level -- `(1 - r_f)` beside the frequency's half, `(1 - r_m)` as one more factor
  of each reduced component -- is the follow-up.
- **No green-team evidence** exists in this backend: utility retained reads a cited
  Achilles retest's replay, else Unknown.
- **One currency**: an option costs in the scenario's currency; nothing converts.

### 28.10 Decisions this step takes, which the owner may change

1. **One option per scenario version**, a one-to-one key; another option is a new
   version. Alternative: several options per version, for a frontier.
2. **A frequency reduction stops whole occurrences** of the components it acts on (a
   keep mask, Bernoulli `1 - r_f`, from its own stream). Alternatives: scale the
   frequency's rate (Poisson((1 - r_f) lambda)), which numpy draws from other numbers,
   losing the coupling; multiply each year's loss by `1 - r_f`, which keeps the mean and
   understates the tail's change.
3. **The reductions are drawn once per simulated year**, as every shared parameter
   (section 25.2), each by the existing parameter-to-distribution rule, and admitted at
   write time. Alternative: per occurrence.
4. **A frequency reduction on a scenario with no frequency is refused** and recorded.
   Alternative: read it as the probability an occurrence is prevented, a mixture with
   zeros in a per-occurrence run.
5. **ROI = expected reduction / first-year investment at base** (4 places), **payback =
   first-year investment at base / expected annual reduction** (2 places), half-even;
   the investment's range is shown, not swept; neither is given beside an investment
   or a reduction shown as zero (round 1, LOW-1). Alternatives: a net ROI ((reduction -
   investment) / investment); ROI at each point of the investment; a multi-year NPV.
6. **The headline line** (retained under a policy, else gross cash) for every headline
   figure, as the card and the receipt; **the gross-cash line's reduction, ROI and
   payback are shown beside it** (the owner's interim, round 1). Pending the owner:
   whether the headline should be gross cash.
7. **The confidence delta compares the two cards as recorded**; the control effect's
   evidence does not weigh in a grade yet (section 28.9). Alternative: weigh it now,
   in a new sensitivity and grade version.
8. **A residual run's sensitivity ranks its drawn reductions and swings them through
   their factor**, without a new sensitivity version: no analysis of a run without an
   option changes, byte for byte. Alternative: a new version for every card.
9. **The veto reads findings by Mythos policy's severity rule and observed effects by
   their chains**: high or critical and active vetoes; closed or false-positive does
   not; accepted does not only while its acceptance stands, and a lapsed, undated or
   outgrown one vetoes as an active finding (round 1, MEDIUM-2); invalidated, missing
   or unreadable is `"unknown"`, which applies. **The deployment's standing decision is
   stated beside the ROI, never as a veto** (the owner's interim, round 1). Pending the
   owner: whether any blocking decision of the deployment should veto every scenario
   of it.
10. **Under the veto the ROI and the payback are shown, display-only**, with the
    statement. Alternative: withhold them.
11. **The banner** where either run is Unknown, refused, card-less or unverified, where a
    row of the pair fails a check, or where the cited retest no longer verifies.
12. **A retest is cited by a digest over the record and everything the gate reads**, and
    verified by the gate's own verdict on the finding's latest record. Alternatives:
    cite the record's `content_digest`; accept any record whose replay classifies
    `verified_closed`.
13. **An observed control effect is all-observed**: every reduction `MYTHOS_OBSERVED`
    with a verified citation, and the reverse. Alternative: per-reduction citations.
14. **A residual run is never exposure**: not served by `results/`, the scenario
    document or the events banner; its report marked `residual_of` and refused by
    `may_be_totalled`; never receipted (the service and the row refuse it; round 1,
    MEDIUM-1). Alternative: serve its report too, marked residual.
15. **The simulate route issues each run's Validity Card, not its chart series**: the
    ROI reads the grade only. Alternative: issue the series too, as step 6's simulate.

### 28.11 What the ROI nets (AT-6b)

`mythos.economics.roi/v2`. Every amount of money the ROI document serves is held as a
measure of `mythos_core.measures` (`assurance/economics/roi_measures.py`), listed under
`measures` with its kind, money, period and basis, or with the reason it is not one; a
cost estimate says `estimate: true`.

| Figure | Kind | Rests on |
|---|---|---|
| each run's expected annual exposure, P90, P95 | `modeled_exposure` | that run's stored inputs and input digest |
| `expected_reduction` | `modeled_exposure`; never booked, never savings realised | the residual run's stored inputs (they hold the current run's) |
| `first_year_investment` (low, base, high) | `planned_expense`, an estimate | the option's record and digest |
| `tail_reduction.<p>.difference_of_percentiles` | not a measure: a difference of two percentiles | -- |
| `risk_adjusted_roi`, `payback` | not money, not measures: ratios of two kinds | -- |

- **What it nets.** The expected reduction nets the current run's mean against the
  residual run's. The two runs draw the same years (one seed, the same streams; the
  `current_pairing` check), so the difference of their means is the mean of the paired
  years' reductions: a modelled figure of that pair of runs. A difference of two
  percentiles is not a percentile of the reduction; it is kept, renamed, and the two
  percentiles stand side by side. The ROI and the payback set the modelled reduction
  against the estimated cost: two kinds, which never add or net.
- **Side by side.** `side_by_side` lists each pair the document compares, as
  `mythos_core.measures.side_by_side`, with the core's reason they do not add
  (`modeled_with_modeled`, `kind_mismatch`); `nets` says what each figure nets.
- **The period and the basis.** Every figure is for the valuation day alone, as in
  section 38.2. An estimated cost rests on the option's record, so the core never adds it
  to a booked expense (`kind_mismatch`).
- **The format change.** v2 is v1 with `measures`, `side_by_side` and `nets`, and one key
  renamed: `tail_reduction.<p>.reduction` is `difference_of_percentiles`, its value
  unchanged. `ROI_SCHEMAS` lists both. The document is built on read and never stored,
  so nothing reads a v1 document back. Athena-Dashboard reads the old key: until it reads
  the new one, its tail rows show that figure as not reported. No amount changed.

## 29. The live feeds (MVP step 10)

Step 10 adds the four official publishers' adapters, the fetch, the feed path of the
snapshot store, freshness, the production receipt's authority rule and the
data-health route. It is built up to its gate: **no live request is made until the
owner adds the keys and turns on one setting**, and nothing in this step calls a real
host, in a test or at import (section 29.10).

| | |
|---|---|
| Code | `engine/feeds.py` (pure: the adapters, the feed registry, the freshness table, the evidence reference); `feeds.py` (the fetch, the outbound transport, freshness, the receipt check, data health); `health_api.py` (the route); `manage.py fetch_financial_source`; `snapshots.register` (the loader's core, shared); the card (`validity_service.py`), the grade (`engine/grade.py`) and the receipt (`receipt_service.py`), each changed as little as works |
| Migration | `0070_financial_source_fetches.py`: one new table, `FinancialSourceFetch`, after step 13's `0069_remediation_options.py` |
| Tests | `tests/test_economics_feeds.py`; the outbound-client sites (`tests/test_no_outbound_call_follows_a_redirect_or_reads_the_environment.py`), the canary harness (`tests/test_no_planted_secret_leaves_through_a_sink.py`), and the pins of `tests/test_economics_engine.py` and `tests/test_economics_scenario_records.py` |
| Fixtures | `tests/fixtures/economics_feeds/`, each format-faithful, NOT a recorded response; replace with a recording (owner) (section 29.9) |

### 29.1 The feed registry

One table (`engine/feeds.py`, `REGISTRY`) names every source the fetch reads, its
adapter, provider, dataset, endpoint, schema version, cadence, the settings name of
its key (if it needs one) and its licence class:

| Key | Provider | What | Kind | Cadence | Key setting |
|---|---|---|---|---|---|
| `ecb-eur-reference-rates` | ECB, SDMX REST API, SDMX-CSV | the euro reference rates for GBP, JPY and USD (EXR `D.*.EUR.SP00.A`) | FX | daily | none |
| `fed-h10-daily-rates` | Federal Reserve H.10, Data Download Program CSV | the noon buying rates in New York for EUR, GBP and JPY, released weekly | FX | weekly | none |
| `fred-cpiaucsl` | FRED/ALFRED, `fred/series/observations` JSON | CPI-U, all items, U.S. city average, seasonally adjusted, as known on the as-of date | cost index | monthly | `ECONOMICS_FRED_API_KEY` |
| `bls-ppi-final-demand` | BLS Public Data API v2 JSON | PPI final demand (`WPUFD4`) | cost index | monthly | `ECONOMICS_BLS_API_KEY` |
| `bls-ahe-total-private` | the same | average hourly earnings, total private (`CES0500000003`), a level in USD per hour | cost index | monthly | `ECONOMICS_BLS_API_KEY` |

Every source's licence class is `unreviewed` until the owner's licensing review of its
provider's terms (section 4.4; FREEZE.md, owner exception 9): until then no run may use
it (`unreviewed_license`). The review is a one-line change per source in the registry.

### 29.2 The adapters

Each adapter reads its provider's documented response format into the existing
observation snapshot (`engine/snapshot.py`, `Snapshot`), and records, through the
source version the snapshot is registered as, the response hash, the provider, the
dataset, the URL (without any key), the retrieval time, the schema version, the licence
class and the trust tier (`unverified`):

- **ECB**: each line one daily rate, `1 EUR = rate <currency>`, rate type `reference`,
  observed at 14:15 Central European Time (computed, CET or CEST). The source's dataset
  says what the rate is: an informational average, not a transaction price.
- **H.10**: the Fed's quotation conventions are the series': the euro and the pound in
  US dollars per unit (`RXI$US_N.B.EU`, `RXI$US_N.B.UK`), the yen per US dollar
  (`RXI_N.B.JA`). Each is stored as quoted, `1 base = rate quote`, never inverted, and
  the unit the response names for each series must be the registry's, or the answer is
  refused (`feed_mismatch`). Observed at noon in New York (EST or EDT). `ND` (no rate
  that day) is skipped.
- **FRED/ALFRED**: the request pins the real-time window to the as-of date
  (`realtime_start = realtime_end = as_of`), so the answer holds the values as they
  were known that day, each recorded with that date as its vintage. A run as of an
  earlier date reads an earlier vintage, and nothing published after its date
  (`index_book`; section 12.3). A monthly series only; `.` (no value) is skipped.
- **BLS**: one series per source; `M13` (the annual average) and `-` are skipped. BLS
  serves current values only, so a fetch as of an earlier date is refused
  (`as_of_unsupported`); each value's vintage is the date it was fetched.

**Fail safe.** An adapter reads all of an answer or none of it. An answer that is not
the documented format (`feed_malformed`), says the request failed
(`feed_provider_error`), is for another series, currency, unit, frequency or window
(`feed_mismatch`), holds fewer observations or series than it says or than were asked,
or a line cut short (`feed_partial`), holds a date or value not in the documented form
(`feed_value_malformed`), or holds none (`feed_empty`), is refused with its code, and
so is one the observation contract refuses (the money engine's code, such as
`observation_duplicate`). An answer over 4 MiB is not read (`response_too_large`).
Nothing of a refused answer is written but the fetch's own record of its code.

**As asked** (review round 1, LOW-1). Each adapter checks the count and the range it
asked for, so an answer cut at a line boundary is refused as `feed_partial`:

- ECB: exactly `lastNObservations` rates of each currency, all three on the same days;
- H.10: exactly `lastobs` business days, or, as of a date, every weekday of the
  window asked (`ND` for a day with no rate). The weekday listing and the unit row
  are this adapter's reading of the DDP format, and fail closed until the owner's
  recording confirms them (LOW-5);
- FRED: every month from the `observation_start` asked, with no gap (`.` is a month
  with no value);
- BLS: every month from January of the first year asked to the newest (`-` is a month
  with no value).

### 29.3 The response hash and the snapshot store

The response hash is the SHA-256 of the answer's NORMALISED payload
(`engine/feeds.py`, `payload_hash`, `NORMALISATION`):

| Adapter | What is normalised |
|---|---|
| ECB, H.10 | nothing: the answer's bytes as they came (neither CSV carries a clock) |
| FRED | nothing is dropped: the JSON is re-serialised canonically (sorted keys, no whitespace). The real-time window is pinned to the as-of date in the request, so the same values asked for the same date are the same payload, and another date is another vintage |
| BLS | `responseTime` is dropped, then the JSON is re-serialised canonically: BLS times every answer |

The snapshot store is the existing one: `snapshots.register` writes, in one
transaction, the source version and every observation, each through its model's
checks, and the committed-file loader (`register_snapshot`) now calls it too. Every
fetch whose payload is new records a NEW platform-wide version, append-only; a fetch
whose payload hash is already recorded for the source writes no version
(deduplicated by response hash) and names the version that holds it. A changed value
is a new version; a changed timestamp is not. Deduplication is over every version of
the source: a payload seen before (A, then B, then A again) is the version that holds
it (v1), and the latest version stays v2 (review round 1, NIT-4). This is benign for
these feeds, whose windows only move forward.

A fetched source is registered as `unverified`, and only the raise path lifts it
(section 6.1). The loader never records `authoritative`, and a fetched version never
inherits the tier of the version before it.

### 29.4 Fetching

    manage.py fetch_financial_source <source> [--as-of YYYY-MM-DD]
    manage.py fetch_financial_source --list

`feeds.fetch` sends nothing and writes nothing unless:

- the source is in the registry (`source_unrecognised`);
- its key is set, where its provider needs one (`source_key_missing`). The keys are
  read only from `ECONOMICS_FRED_API_KEY` and `ECONOMICS_BLS_API_KEY`, each named
  literally in the code;
- live fetching is on: `ECONOMICS_LIVE_FEEDS_ENABLED` is `True`, the one switch
  (`live_feeds_disabled`);
- the date is one the provider can be asked for (`as_of_in_future`,
  `as_of_unsupported`).

Then it sends one request through the platform's outbound client (`safety.outbound`):
no redirect is followed, nothing is taken from the environment (no `.netrc`, no
proxy), the connect and read timeouts are 5 and 30 seconds, and its proxy, if a
deployment needs one, is `ECONOMICS_FEED_PROXY`, passed explicitly. The whole answer
must be read within 120 seconds (`FETCH_DEADLINE_SECONDS`), or the fetch is cut off
(`fetch_deadline_exceeded`; review round 1, NIT-1). The FRED key goes in the query
(`api_key`) and the BLS key in the JSON body (`registrationkey`). Each is withheld from
any error, never printed, logged or recorded, and the source version records the URL
without it.

The HTTP client's own log records are covered too (review round 1, MEDIUM-1). urllib3
records every request line at DEBUG, query and all. A filter that `safety.outbound`
puts on each of urllib3's loggers withholds every query string in those records, and
every value the call in flight withholds. So the FRED key reaches no log record
whatever the deployment's LOGGING keeps.

BLS is asked for today only. Today is today in UTC or in Washington, BLS's own date,
so `--as-of` at 23:30 in New York still names that day (review round 1, NIT-2).

Every fetch that sent a request is recorded once, append-only
(`FinancialSourceFetch`): `recorded`, `unchanged` or `refused` with its code only
(`fetch_failed`, `fetch_http_error`, `fetch_conflict` or an adapter's code). A fetch is
never on a stop path, and nothing a stop reads is written by it.

### 29.5 Freshness

Each source carries a freshness SLA in days, from one table
(`FRESHNESS_SLA_DAYS`), keyed by publisher and cadence: ECB daily 3, H.10 weekly 10,
FRED monthly 45, BLS monthly 45. The age of a source on an as-of date is the number of
days from its newest observation dated on or before that date (an FX rate's date; an
index value's month's last day) to that date. Its state:

| State | When | What it does |
|---|---|---|
| `fresh` | age at most the SLA | nothing |
| `stale` | age past the SLA | where a run reads a figure it feeds, the grade of each of the run's lines is one step lower, once however many such figures it reads (`stale_source`) |
| `blocked` | age past twice the SLA | the same, and the Validity Card's claim is stale and a receipt is refused (`source_stale`) |
| `missing` | no version a run may use, no observation by the date, or a key the registry does not hold | the same, and a receipt is refused (`source_missing`) |

**The version a run uses** (the lead's decision on review round 1, MEDIUM-2, which
replaces the first one). A run uses the newest usable version whose coverage includes
its as-of date. Usable means:

- it passes the gate (`FinancialSource.objects.usable_for_production` for the run's
  deployment: a reviewed licence, not synthetic, and in a production run above
  `unverified`);
- no raise of the same payload supersedes it.

Covering the as-of date means the version holds an observation dated on or before it.
A newer version whose observations all fall after a back-dated run's date does not
cover it, and the older version that does is used. A date after a version's newest
observation is covered, and only ages it. When no usable version covers the date, the
source is `missing`. A newer fetch, still `unverified`, waits for a raise. Fetched
versions never inherit a tier (the owner's decision of 13 Oct 2026, the conservative
default; section 29.11 has the recommendation). The card, the receipt and the
data-health route all read the same choice.

**Which figures a source feeds.** A parameter rests on a feed source when its
`evidence_ref` names one: `financial-source:<key>` at its very start, then the end or a
space and any text, once. A reference to a key the registry does not hold fails closed,
as `missing`. A near miss also fails closed (review round 1, LOW-2), as `missing` with
the code `source_reference_malformed`, and never escapes the feed rules. A near miss
is anything else that reads as a citation:

- text or a space before it;
- another case;
- a space or an underscore for the hyphen;
- a space after the colon;
- punctuation after the key;
- a second citation.

**The card and the grade.** When a card is issued, the state of each source the run's
figures name is read at the run's as-of date and kept in the card's `issued` section,
so the card still reproduces from what is stored. The grade gains one downgrade,
`stale_source`: a figure the run reads (a cash component's, a policy term, the
frequency, a derived value's contributor) rests on a source that is stale, blocked or
missing. Like every downgrade it lowers the grade one step and fires at most once per
line, and it names every such figure (`stale_source_parameters`). The grade's version
is `mythos.economics.confidence-grade/v3`. The card's `data_freshness` lists each
source with its state, age, SLA, the version used and the figures it feeds, and the
card says `claim: "stale"` where one is blocked or missing (`current` otherwise).

**The receipt.** A receipt whose card records a source blocked is refused
(`source_stale`), and one missing (`source_missing`), before anything is built or
signed. Nothing is recorded. The sources are read from the run's own inputs as well
as from the card (review round 1, LOW-3). So a card that recorded none, one stored
before this step, never lets a run that rests on one skip the checks: such a receipt
is refused `source_missing`, after the authority check of section 29.6.

### 29.6 The production receipt's authority rule

The owner's decision of 13 Oct 2026: once these official publishers are wired, an FX
or cost-index source behind a PRODUCTION receipt must be `authoritative`. It is
enforced when a production receipt is issued (`receipt_service.feed_refusal`,
`feeds.receipt_refusal`), and the production gate itself is unchanged. A version
raised below `authoritative` still feeds a production run, its card and its grade,
and the gate accepts it (`check_usable_for_production`). Its receipt is refused
(`source_not_authoritative`, the rule `governance.production_authority_refusal`) until
two admins raise the source to `authoritative` (section 6.1). The rule reads, at
issue, the version a run of the deployment uses now. It applies only where that
version holds FX or cost-index observations, and only where the run is a production
one (`runs_in_production`). A run for a deployment recorded as `dev` or `staging` needs
no more than the gate.

### 29.7 The data-health route

`GET /api/assurance/deployments/<uuid>/economics/data-health/`
(`deployment-economics-data-health`), from `assurance/economics/health_api.py`,
mounted guarded in a guard of its own. It lists every feed source a run of the
deployment can read, on today's date (UTC), with:

- the latest version, and the version a run uses, with the gate's reason where a
  newer one is not used (`gate`);
- the newest observation's date, the age, the SLA and the state;
- the last fetch that failed (its code and when, nothing else);
- the Unknowns it causes, where it is blocked or missing: the deployment's current
  parameters (each set's current version, each scenario version that no other
  supersedes) that name it, with the code that stops them, at most 200
  (`unknowns_truncated`).

Beside the sources, `unregistered_citations` lists the deployment's current parameters
whose evidence cites a key the registry does not hold (`source_missing`) or cites one
in a form that is not a citation (`source_reference_malformed`). Each fails closed, and
this is where a receipt's refusal for one is explained (review round 1, NIT-3).

The route follows step 6's conventions: a signed-in account; a deployment the caller
cannot see is 404 whether or not it exists; a viewer reads. It takes no query
parameter (400 for any) and answers canonical JSON: the same stored rows on the same
date give the same bytes. It writes nothing and reads nothing a stop or the decision
reads, and it is in `safety.stops.NOT_STOPS`. It imports the feed module only inside
its view (`test_a_feed_fault_never_takes_down_a_stop`).

### 29.8 Codes

| Code | Refused |
|---|---|
| `source_unrecognised` | the source is not in the feed registry: nothing sent or written |
| `source_key_missing` | the provider's key setting is empty: nothing sent or written |
| `live_feeds_disabled` | `ECONOMICS_LIVE_FEEDS_ENABLED` is not `True`: nothing sent or written |
| `as_of_unsupported` | BLS asked what was known on an earlier date: nothing sent or written |
| `as_of_in_future` | an as-of date after today: nothing sent or written |
| `fetch_failed` | no answer: the connection, TLS or the time allowed failed |
| `fetch_http_error` | an answer with a status other than 200 |
| `response_too_large` | an answer over 4 MiB, not read |
| `feed_malformed` | not the documented format |
| `feed_provider_error` | the answer says the request failed |
| `feed_mismatch` | another series, currency, unit, frequency or window than asked |
| `feed_partial` | fewer observations or series than it says or than asked, or a line cut short |
| `feed_value_malformed` | a date, period or value not in the documented form |
| `feed_empty` | no observation |
| `fetch_conflict` | another fetch recorded a version of the source at the same moment |
| `fetch_deadline_exceeded` | the answer was not read whole within `FETCH_DEADLINE_SECONDS` (120) |
| `source_reference_malformed` | a figure's evidence reads as a citation of a feed source but is not one exactly; it fails closed (section 29.5) |
| `source_stale` | a receipt whose card records a source past twice its SLA |
| `source_missing` | a receipt whose card records a source missing, or with no version a run may use now |
| `source_not_authoritative` | a production receipt behind an FX or cost-index source below `authoritative` |

The grade's downgrade is `stale_source` (section 26.2's list gains it). Step 11 adds two
feed codes, `feed_over_limit` and `filing_unknown` (section 31.9).

### 29.9 The fixtures

The adapters are tested against fixtures in `tests/fixtures/economics_feeds/`. **Each is
format-faithful, NOT a recorded response; replace with a recording (owner).** They were
written by hand from each provider's documented format because no request to a provider
or its documentation could be made while this step was built. The first line of each
says so, and the tests take that line off before an adapter reads the file. A recording
that replaces a file needs no change to the adapters or the tests. Each adapter has a
structure test that pins the format its fixture is written in, so a recording that
differs fails there, loudly, rather than parsing silently. The value tests read each
fixture's own values with a reader of their own. The README beside them names the
request each answers and what each assumes.

### 29.10 Safety

No fetch, adapter, freshness rule or route here is on a stop, pause, stand-down,
terminate or revoke path, and nothing a stop reads is written by them:

- the command is loaded by Django only when an operator runs it by name, and no
  first-party module imports it;
- the route module is imported guarded, and imports the feed module only inside its
  view;
- the card and the receipt import the feed module only when a figure names a feed
  source;
- a fault in the feed module leaves only the data-health route answering an error
  (`tests/economics_broken_feeds.py`, `test_a_feed_fault_never_takes_down_a_stop`).

Nothing calls a real host:

- every test in `tests/test_economics_feeds.py` runs under a socket guard that refuses
  every connection and name lookup that is not loopback;
- one test drives the real transport into the guard
  (`test_the_real_transport_is_stopped_by_the_guard`). It, and the guard's own test,
  aim only at a `.invalid` name and a TEST-NET address, never at a provider's host, so
  a guard that regressed could reach no publisher (review round 1, LOW-4);
- a fresh pytest whose sockets refuse everything before Django loads
  (`tests/economics_no_network.py`) imports the feed modules, the route and the
  command (`test_importing_the_feed_modules_reaches_no_host`).

`FinancialSourceFetch` names no account and no deployment, so removing an operator, a
stop, never writes one.

### 29.11 What waits on the owner, and decisions the owner may change

What only the owner's keys or licences stand between this step and live fetching:

1. **The keys**: `ECONOMICS_FRED_API_KEY` (FRED/ALFRED) and `ECONOMICS_BLS_API_KEY`
   (BLS v2), each a settings line reading the owner's key from the environment.
2. **The switch**: `ECONOMICS_LIVE_FEEDS_ENABLED = True`, one settings line. ECB and
   H.10 need no key, only this.
3. **The licences**: each source's licence class in the registry, `unreviewed` until
   the owner's review of ECB's, the Fed's, FRED's (and each FRED series' own
   copyright) and BLS's terms.
4. **The recordings**: each fixture replaced by a recording of the request its README
   names (FRED and BLS v2 with the keys). They confirm:
   - the H.10 package id;
   - the DDP unit spellings and the `Currency:` row (review round 1, LOW-5: the
     reviewer recalls the unit row as `Currency:_Per_EUR`, with the `Currency:` row
     naming the numerator; the adapter fails closed, `feed_mismatch`, until a
     recording shows which, and then the convention is read from both rows);
   - the DDP's listing of every weekday of an as-of window;
   - the PPI final-demand base (`2009-11=100`).
5. **The raises**: a fetched version reaches a production receipt only once two admins
   raise it to `authoritative`.

Decisions this step takes, which the owner may change:

1. **Tier inheritance.** Fetched versions never inherit a tier (decided, 13 Oct 2026).
   Recommendation: let a fetch from the same registered publisher endpoint and schema
   version inherit the previous version's tier, with an audit record naming the
   version it inherited from. Otherwise every new ECB version needs its own two-admin
   raise before a production receipt may rest on it.
2. **One step per line.** A stale source lowers a line's grade one step, once, however
   many figures it feeds, as every downgrade does (section 12.5); it names them all.
   Alternative: one step per figure it feeds, the brief's literal wording. Kept as
   built and held for the owner's decision (review round 1, LOW-6).
3. **The age is measured on the data's dates, whatever vintage holds them**, so a run
   as of a date before the fetch still sees how far the series reached. Alternative:
   count only observations of a vintage published by the as-of date: stricter, and it
   would make every run dated before a FRED or BLS fetch `missing`.
4. **The authority rule reads the version a run uses NOW**, when the receipt is issued,
   so a raise after the card was issued lets the same result's receipt be issued.
   Alternative: the version the card recorded, which a new run would then need.
5. **Only platform-wide feed sources** are read for a `financial-source:` reference; a
   tenant's own snapshot under a registry key is not.
6. **The SLAs**: ECB 3 and H.10 10 (the brief), FRED and BLS monthly 45 (a month's
   value appears about two weeks after the month ends).
7. **The version a run uses covers its as-of date** (the lead's decision on review
   round 1, MEDIUM-2; section 29.5). It replaces the first decision, the latest
   version that passes the gate whatever the run's date, which read a back-dated run
   as `missing`.

## 30. The read routes the dashboard needs (MVP step 14 support)

Two GET routes and one key of the report, so that the dashboard's financial views
(athena-dashboard, MVP step 14) show what the backend serves where they said "not
served". Both routes are mounted with step 6's in `report_api`, in its guard (section
27.1), on step 6's conventions:

- access and tenancy are the report's: a signed-in account (401 otherwise), a
  deployment the caller cannot see is 404, and every role reads;
- the query is read strictly: only the keys a route names, each once (another key is
  `field_unrecognised`, a repeated or malformed one `field_malformed`, 400);
- every answer carries `Cache-Control: no-store`, as step 6's report (`results/`) and
  step 13's ROI document (`roi/`) now do too: a tenant's figures and signed receipts
  are never kept by a cache on the way;
- each route is in `safety.stops.NOT_STOPS`, reads economics rows only, and holds no
  lock and no transaction, so a Stop is answered while one is held open mid-read
  (`tests/test_economics_read_routes.py`, `test_a_stop_is_answered_while_a_read_is_held_open`);
- fired twice, each answers the same bytes and writes nothing.

| Method and path | Name | Does |
|---|---|---|
| `GET deployments/<uuid>/economics/scenarios/?page=<n>&page_size=<n>` | `deployment-economics-scenarios` | the deployment's scenario versions, a page at a time |
| `GET deployments/<uuid>/economics/receipts/<receipt id>/` | `deployment-economics-receipt` | a Financial Exposure Receipt's signed DSSE envelope, as stored |

**The scenario list.** Every scenario version of the deployment, in record order,
`report_api.SCENARIO_PAGE_SIZE` (25) a page unless `page_size` names another, up to
`report_api.SCENARIO_PAGE_SIZE_MAX` (100): a larger page is refused
(`field_malformed`), never cut short. `page` and `page_size` are whole numbers in
ASCII digits, with no sign and no leading zero, at most nine of them. A page past the
last is empty. The answer names `count`, `page`, `page_size`, `pages`, `previous` and
`next`, and each version (`report.scenario_entry`):

| Key | Holds |
|---|---|
| `uuid`, `title`, `recorded_at`, `supersedes` | the version; its title is its name, as every economics document calls it |
| `templates` | each template its causal effects were assigned to, `template_id` and `version`, as the effects record them (section 24.3); none for a version that was not built |
| `latest_exposure_run` | the version's latest stored run of its own, by record order: the result `results/` serves without `?simulation=` (`report.latest_exposure_run`, through `SimulationResult.objects.exposure_runs()`), with its uuid, status, refusal code and when it was recorded; null where none is stored. A residual run under a remediation option is never listed (section 28) |
| `grade`, `banner`, `excluded_from_totals`, `banner_reason` | that run's standing under the banner rule, as the events route serves it (`report.standing`, section 27.6); the grade only where every stored row verifies |

**The receipt's signed bytes.** A receipt is named by the receipt id that the report
(`receipt.receipt_id`) and the scenario document name: a version 4 UUID, dashed in the
path. The answer is the DSSE envelope the engine signed and the row stores
(`FinancialExposureReceipt.envelope`), in its one canonical spelling
(`report.canonical_bytes`: sorted keys, no whitespace, ASCII), so its payload and its
signature are the stored ones, byte for byte. It is served with:

- `Content-Type: application/json` and `X-Content-Type-Options: nosniff`;
- `Content-Disposition: attachment; filename="financial-exposure-receipt-<receipt id>.json"`;
- `X-Content-SHA256`: `sha256:` and the hex SHA-256 of the bytes served.

Nothing is signed, verified or re-encoded: a reader verifies the envelope against the
engine's published economics-receipt keys (`receipt_service.verify_stored_receipt` is
the backend's verifier, section 26.6). A receipt of another deployment (the tenant) is
404 under this one, as is a receipt id that names none. A residual run is never
receipted (the service and the row refuse one, section 28), and a receipt row of one
is never served.

**The valuation date and the currency bridge** (`currency_bridge`, the report's v2).
The report states the run's valuation date: the scenario build's as-of date, which the
receipt signs as its valuation date (section 26.5); for a version with no build, the
latest as-of date of the components its stored inputs hold, read only where they still
give their digest (the receipt's rule too). `valuation_date_from` says which, and
`not_reported` why there is none. `conversions` is the normalization record (section
12.6) of each figure the run converted, as stored. A run itself converts nothing (an
event, a policy or a component's inputs in another currency are refused,
`currency_mismatch`, sections 15, 16 and 25); since section 36 its BUILD may normalize
the figures it reads, and the bridge serves each one's record from the run's stored
inputs (`report.CONVERTED`, section 36.4). For a run whose build normalized nothing, no
normalization record is stored for any figure, so none is served and none is computed
(`report.NO_CONVERSION`).

The report's bytes change with the key, so its schema moves to
`mythos.economics.report/v2` the way this repository moves a schema (as
`observed_effects.EVIDENCE_SCHEMAS` does): v1 stays readable, and
`report.may_be_totalled` reads both (`report.REPORT_SCHEMAS`). The dashboard reads the
report by key, never by its schema, so it reads v2 as it read v1. An ROI document
carries its reports' digests, so its bytes move with theirs; its schema does not, since
nothing in it changed shape.

Decisions this adds, which the owner may change:

1. **The bridge is in the report**, not on a route of its own: the valuation date is a
   run's, and the report is the run's document. Alternative: a sibling route, leaving
   the report at v1. Recommendation: keep.
2. **A page larger than the cap is refused**, never cut to the cap. Alternative: serve
   the cap and say so. Recommendation: keep: a strict query is read as written.
3. **A version's templates are a list**: its events may come from more than one
   template. Alternative: the first event's. Recommendation: keep.
4. **The list is every version, in record order**, a superseded one included, naming
   what it supersedes. Alternative: only each scenario's latest version.
   Recommendation: keep until the dashboard asks for the other.
5. **A receipt's bytes are its stored envelope in canonical spelling.** The database's
   own text of the column is not served: a JSON column need not keep the spelling it
   was given (PostgreSQL's `jsonb`, for one, reorders keys). Recommendation: keep.

## 31. The cloud price catalogs, SEC EDGAR and enforcement (MVP step 11)

Step 11 adds three families of source to step 10's framework (section 29): the cloud
price catalogs, SEC EDGAR and the regulators' enforcement listings. Each is fetched,
stored, aged and listed in data health as step 10's sources are, and each is CONTEXT
ONLY, as section 10 of the owner's specification says each is FOR: a cloud price is
evidence for a recovery, rebuild, hosting or control cost; a public company's filings
for its revenue and margin; a regulator's enforcement for "scenario range context;
never automatic penalty prediction". It is built on fixtures: **no live request is
made until the owner adds the keys and turns on step 10's one setting**, and nothing
in this step calls a real host, in a test or at import.

| | |
|---|---|
| Code | `engine/catalogs.py` (pure: the adapters, the registry, the records, the SLA table); `engine/context.py` (pure: the context rules, the suggestions, the precedent entry); `feeds.py` (the fetch, freshness, the receipt check and data health, extended); `context_service.py` (the suggestion and the precedent listing); `health_api.py` (two more routes); `snapshots.register` and `snapshots.records_of`; `models.py` (`FinancialSourceRecords`, the citation rule on `FinancialParameter`, the person rule on `CustomerParameterSet`) |
| Migration | `0071_financial_source_records.py`: one new table, `FinancialSourceRecords`, after `0070_financial_source_fetches.py` (this step merges before #162, whose migration moves to 0072) |
| Tests | `tests/test_economics_catalogs.py`; the pins of `tests/test_economics_engine.py`, `tests/test_economics_scenario_records.py`, the canary harness and `tests/economics_no_network_cases.py` |
| Fixtures | `tests/fixtures/economics_catalogs/`, each format-faithful, NOT a recorded response; replace with a recording (owner) (section 31.10) |

### 31.1 The sources

One table (`engine/catalogs.py`, `CATALOG_REGISTRY`) names every static source, and
EDGAR's are one per company, `sec-edgar-<family>-cik<CIK>` (`sec-edgar-submissions-cik<CIK>`,
`sec-edgar-companyfacts-cik<CIK>`, `sec-edgar-segments-cik<CIK>`, the CIK ten digits).
Each says what a figure may do with it (`use`: `prefill` or `context`), how its
freshness acts (`gating` or `informational`) and which provider terms the owner's
licensing review reads (`licence_terms`):

| Key | Provider and format | Records | Use | SLA | Key setting |
|---|---|---|---|---|---|
| `aws-price-list-s3-us-east-1` | AWS Price List bulk offer file, Amazon S3, us-east-1 | cloud prices | prefill, gating | 7 days | none |
| `azure-retail-prices-site-recovery-eastus` | Azure Retail Prices API, JSON pages, Azure Site Recovery, eastus | cloud prices | prefill, gating | 7 days | none |
| `gcp-billing-catalog-cloud-storage` | Google Cloud Billing Catalog API, SKU pages, Cloud Storage in us-central1 and us-east1 | cloud prices | prefill, gating | 7 days | `ECONOMICS_GCP_BILLING_API_KEY` (query) |
| `sec-edgar-submissions-cik<CIK>` | SEC EDGAR submissions JSON | the company and its recent filings: a filing watch | context, informational | 1 day | `ECONOMICS_SEC_USER_AGENT` (header) |
| `sec-edgar-companyfacts-cik<CIK>` | SEC EDGAR XBRL companyfacts JSON | revenue and operating income by period | prefill, informational | 1 day | the same |
| `sec-edgar-segments-cik<CIK>` | the newest periodic filing's XBRL instance | segment revenue by period | context, informational | 1 day | the same |
| `cfpb-enforcement-actions` | CFPB enforcement actions, RSS 2.0 | enforcement records | context | 7 days | none |
| `ftc-privacy-security-cases` | FTC cases, privacy and security, RSS 2.0 | the same | context | 7 days | none |
| `sec-litigation-releases` | SEC litigation releases, RSS 2.0 | the same | context | 7 days | none |
| `hhs-ocr-hipaa-enforcement` | HHS OCR HIPAA enforcement, RSS 2.0 | the same | context | 7 days | none |
| `occ-enforcement-actions` | OCC enforcement action search, CSV export | the same | context | 7 days | none |
| `fdic-enforcement-orders` | FDIC enforcement decisions and orders, CSV export | the same | context | 7 days | none |
| `frb-enforcement-actions` | Federal Reserve enforcement actions, CSV export | the same | context | 7 days | none |

Every licence class is `unreviewed` until the owner's review (section 4.4): no run may
use a version, no suggestion reads one and no precedent lists one until then. The
enforcement listings' datasets say "endpoint and format assumed: confirm with a
recording (owner)": the builder knew of no documented, machine-readable enforcement
listing with stated penalty fields, and could read none (section 31.12).

### 31.2 The adapters

Each reads its provider's published format into RECORDS (`engine/catalogs.py`), held by
the source version, never into the FX or cost-index observations a run reads:

- a **cloud price** (`PriceObservation`): provider, SKU, region, unit (the provider's
  own spelling), the USD price per unit, the date it is effective from, and the usage
  tier it starts at. AWS: every on-demand price dimension; Azure: every item, across
  every page; GCP: every tiered rate of a SKU offered in a region asked, its price
  `units` plus `nanos` billionths;
- a **company fact** (`CompanyFact`): the XBRL concept, the period, the value in USD, and
  the form, filing date and accession number of the filing that reported it, the
  fiscal year and period; and, for segment revenue, the segment's axis and member;
- a **filing watch**: the company (its name, entity type, tickers and exchanges) and
  every recent filing (form, filing date, report date, accession number, primary
  document, whether it is inline XBRL);
- an **enforcement record** (`EnforcementRecord`): agency, date, respondent, category,
  the civil money penalty, restitution and settlement amounts the listing STATES in a
  field of its own, and the citation's URL and text. An amount is never read out of
  prose: an RSS item states none, so its amounts are none. The respondent is an RSS
  item's title where the agency titles its actions by respondent (CFPB, FTC, SEC) and
  none for HHS OCR, whose titles are prose; a CSV export's is its column.

Segment revenue is read from a filing's XBRL instance because `companyfacts` holds no
dimensioned fact: the newest periodic report (10-K or 10-Q) in inline XBRL that the
stored filing watch lists on or before the as-of date, its instance named as EDGAR
extracts it (`<primary document>_htm.xml`). A fact on `us-gaap:StatementBusinessSegmentsAxis`
is a segment's; one on no axis is the company's; one on another axis (a product, a
geography) is not read, and a revenue fact in any unit but USD is refused
(`feed_mismatch`), as a companyfacts revenue or operating income in another unit is.
An XML answer (an instance, an RSS listing) that declares a document type or any
entity, in ANY encoding (UTF-16 included), is refused (`feed_malformed`): expat reads it
first, with handlers that refuse at the first declaration and read no parameter or
external entity, before the tree is built (review round 1, MEDIUM-2; no dependency is
added).

**Fail safe.** As step 10's, every adapter reads all of an answer or none of it, with
step 10's codes (`feed_malformed`, `feed_mismatch`, `feed_partial`,
`feed_value_malformed`, `feed_empty`, `response_too_large`) and one more:
`feed_over_limit`, an answer of more pages (20) or records (5,000) than one version
may hold. A paginated answer is refused whole: a malformed item on its last page
keeps nothing of its first. A next-page link to another host, path or query is
`feed_mismatch`, and never followed. JSON numbers are read as `Decimal` from their
own text: a price is never a float. A number is bounded BEFORE any arithmetic, digest
or hash (review round 1, MEDIUM-1): one written in more than 64 characters, or with
more than 40 digits or an exponent past 30 (`1e999999`, `1e9999999`), is refused
(`feed_value_malformed`), and no Decimal overflow or nesting past the parser's depth is
ever raised: the fetch records its code and keeps nothing. Where untrusted text is read
(review round 1, LOWs and NITs):

- NaN, Infinity and a negative price or tier are refused, as is an item twice;
- a price is written as its provider documents it: Azure's as a JSON number (a string
  is `feed_value_malformed`), AWS's as a decimal string; Azure's `Count` is an integer,
  never a boolean;
- an AWS product with no `regionCode`, or another region's, is `feed_mismatch`;
- a filing's primary document is one file name (`[A-Za-z0-9._-]+.htm`: no `?`, `#`, `%`
  or path);
- a name or other text holding a control, format, private-use or unassigned character
  (a right-to-left override, a zero-width space or joiner, NUL) is refused, as is one
  that is blank once read.

### 31.3 The response hash and the store

| Adapter | What is normalised |
|---|---|
| AWS, EDGAR submissions and companyfacts | nothing dropped: the JSON re-serialised canonically |
| Azure | nothing dropped: every page re-serialised canonically, in order |
| GCP | each page's `nextPageToken` (an opaque cursor) dropped, then every page re-serialised canonically |
| an XBRL instance, a CSV export | nothing: the bytes as they came |
| RSS | the channel's own elements (its `lastBuildDate`, which moves on every build) dropped; each item's title, link, date, guid, description and categories re-serialised canonically |

A fetch is registered by `snapshots.register`, as step 10's: a new platform-wide
version at `unverified`, append-only, deduplicated over every version of the source on
its normalised payload hash, with its records as ONE `FinancialSourceRecords` row,
read, serialised, counted and digested whole BEFORE the fetch's transaction opens
(`snapshots.records_row`), so the transaction holds two inserts and no loop, and the
row is not digested again inside it (review round 1, LOW-3). A raised version reads the records of the version the fetch
registered (`snapshots.records_of`).

### 31.4 Fetching

`manage.py fetch_financial_source <key>` fetches step 11's sources too (`--list`
prints them). Step 10's rules hold: nothing is sent or written without the key where
one is needed (`source_key_missing`: the GCP key in `ECONOMICS_GCP_BILLING_API_KEY`, sent
in the query; SEC's fair-access policy asks every request to declare its sender, so
the owner's contact goes in `ECONOMICS_SEC_USER_AGENT`, sent as the `User-Agent` header,
withheld as a key is), without the switch, or for a date other than today
(`as_of_unsupported`: every step-11 provider serves its current listing only). A
segment source sends nothing until a filing watch of the same company names a
periodic inline-XBRL filing (`filing_unknown`).

Every page of a paginated catalog is asked and read whole, one request at a time,
BEFORE anything is parsed or written, so no transaction is open while a request is in
flight; a page that fails refuses the whole answer, and the fetch's record names its
code. The answer is then parsed all or nothing and registered. The size cap is the
registry's (32 MiB for a catalog, across all its pages).

### 31.5 Context only

- **A prefill is a suggestion a person accepts.** A cloud price may suggest a cost
  variable of the parameter set (`remediation_license_cost_per_year`, `vendor_exit_cost`)
  and an EDGAR fact a listed company's `annual_revenue` or `operating_margin`. The
  suggestion (`engine/context.py`, `Suggestion`; the suggestion route, section 31.8)
  is a suggestion, not a parameter: it writes nothing. It gives the low, base and
  high and the parameter-set entry a person records to accept it: an
  `EXPERT_ESTIMATE` whose evidence names the snapshot version
  (`financial-source:<key> v<version> <hash> accepted suggestion: ...`). A cloud cost
  is the quantity the person states, times the lowest, median and highest of the
  prices they pick (one to ten, of one unit), to the cent. An EDGAR figure reads the
  newest three fiscal years the company filed a 10-K for, each figure as last filed
  (a restatement replaces the first): the newest is the base, the lowest and highest
  the low and the high; the margin is operating income over revenue, to four places,
  and a negative one is refused (no parameter is negative). EDGAR prefills a PUBLIC
  company only: its filing watch names a ticker on an exchange (`suggestion_not_public`).
- **The person rule.** A figure resting on a cloud price or an EDGAR fact
  (`financial-source:<key>` of a prefill source) is held, at every writer, to what an
  accepted suggestion is: an `EXPERT_ESTIMATE` variable of a parameter-set version that
  a signed-in person records, for a variable that source may prefill, whose evidence
  names the version it was accepted from (`financial-source:<key> v<version>
  sha256:<hash>`). Anything else is `prefill_not_accepted`: another source type,
  another variable, a scenario parameter (a scenario build's rows included, read as the
  scenario's before it is stored), evidence naming no version, or a version no person
  records (no author). Evidence naming a version that is not stored, by number and hash,
  is `prefill_version_unknown`. A figure written past the model that rests on a prefill
  source anyway fails closed, as a context one does: the card records the source
  missing (`prefill_not_accepted`) and its receipt is refused (review round 1, LOW-5).
- **Only a redistributable licence serves values** (review round 1, MEDIUM-3: the
  lead's interim decision, saved for the owner). A source whose licence class is `open`
  or `customer` serves its values to a viewer. One that is `licensed` or `restricted`
  serves PROVENANCE only: a suggestion answers `withheld`
  (`licence_restricts_redistribution`) with the source, version, snapshot hash,
  licence class and dates, and no figure; a precedent listing names the agency, the
  date and the citation's URL of each record, with the source and its snapshot hash,
  and no respondent, amount or text. An `unreviewed` licence serves nothing, as
  before.
- **Context is never a figure.** A figure whose evidence cites OR NAMES an
  enforcement listing, a filing watch or segment revenue, in any case, is refused
  (`context_only_source`), at the model (`FinancialParameter`), so at the parameter-set
  route, the scenario builder and every other writer through the ORM. A loss
  component computes only from the figures it cites, so no code path writes an
  enforcement amount into a loss component. A figure written past the model that
  rests on one anyway fails closed: the card records the source missing
  (`context_only_source`), its claim is stale, and its receipt is refused
  (`context_only_source`). No module on the path to a loss, a run, a card, a receipt
  or a report imports the catalogs, the context rules or the context service, or names
  an enforcement record (`test_no_loss_path_module_reads_an_enforcement_record`).
- **Precedent is listed, with its citation.** A scenario version lists the records of
  every enforcement source that gives precedent for one of its components' loss
  families (each source names its families: CFPB legal, regulatory and restitution;
  FTC and HHS OCR legal, regulatory and notification; SEC legal and regulatory; OCC
  and the Fed regulatory; FDIC regulatory and restitution), newest first, at most 100,
  each with its agency, date, respondent, category, citation, and its amounts AS TEXT,
  "stated by the listing, not a figure of this scenario". The listing says: "context
  only: a regulator's published action, listed as precedent with its citation. It is
  never a fine or penalty figure, never a prediction of one, and never summed into a
  loss". A source whose licence nobody has reviewed is named under `withheld`, and
  none of its records listed; a `licensed` or `restricted` one's are listed as
  provenance only (above).

### 31.6 Freshness

A catalog's age runs from the day a version was RETRIEVED (UTC): its prices and
records carry no date that says how current the listing is. A version covers a date
once it was retrieved. A figure's age is the age of the version it was ACCEPTED from,
the one its evidence names, NEVER the newest (review round 1, MEDIUM-4: the lead's
decision; `age_basis`: `accepted version`): a figure accepted from v1 is as old as v1
however many versions follow. Against the SLA (`CATALOG_SLA_DAYS`: cloud 7, EDGAR 1,
enforcement 7; step 10's table is unchanged):

| Source | State | What it does |
|---|---|---|
| a prefill source a figure rests on (a cloud price, EDGAR companyfacts) | gating: `fresh`, `stale`, `blocked`, `missing`, as step 10's, each figure from its accepted version and the source the worst of them | a figure resting on it is lowered, its claim made stale and its receipt refused as section 29.5 says, EDGAR's included. A figure that is not an accepted prefill, or names a version not stored, one the gate refuses, or one retrieved after the run's as-of date, is `missing` |
| data health's listing of a source (no figure to read) | the newest usable version's, as step 10's: cloud gating; EDGAR `informational`, with `age_state` (what the age would be) | shown |
| enforcement, a filing watch, segment revenue (context) | `informational`, with `age_state` | shown; a figure never rests on it, so it stops nothing |

The step-10 production authority rule (`source_not_authoritative`) reads FX and
cost-index sources only, as decided; a catalog is not one.

### 31.7 Data health

The data-health route (section 29.7) lists step 11's sources under `catalog_sources`,
with `catalog_freshness_sla_days`: every static source and every EDGAR company source
a version or a fetch has been recorded for, each with its state (and `age_state`), its
use and freshness, its licence terms, its last fetch failure (its code), what its state
does (`effect`), and, for a prefill source that is blocked or missing, the Unknowns it
causes. Step 10's `sources` list is unchanged.

### 31.8 The routes

Both in `assurance/economics/health_api.py`, the data-health route's guarded module,
each importing the context service only inside its view; both in
`safety.stops.NOT_STOPS`; both write nothing. Access is step 6's: a signed-in account, a
deployment the caller cannot see is 404, a viewer reads.

- `GET /api/assurance/deployments/<uuid>/economics/suggestions/?source=<key>&target=<variable>[&observation=<id>...&quantity=<decimal>]`
  (`deployment-economics-suggestions`): a suggestion, canonical JSON; a refusal is 400
  with its code and meaning. Any other query field is `suggestion_malformed`.
- `GET /api/assurance/deployments/<uuid>/economics/scenarios/<scenario>/precedents/`
  (`deployment-economics-scenario-precedents`): the scenario version's precedents,
  canonical JSON; no query parameter (400 for any).

### 31.9 Codes

| Code | Refused |
|---|---|
| `feed_over_limit` | an answer of more pages or records than one version may hold |
| `filing_unknown` | a segment fetch with no stored filing watch naming a periodic inline-XBRL filing: nothing sent or written |
| `context_only_source` | a figure resting on or naming an enforcement listing, a filing watch or segment revenue; a receipt behind one |
| `prefill_not_accepted` | a figure resting on a cloud price or an EDGAR fact that is not a person's accepted `EXPERT_ESTIMATE` of a variable that source prefills, naming the version it was accepted from; a card or receipt behind one written past the model |
| `prefill_version_unknown` | an accepted prefill whose evidence names a version, by number and hash, that is not stored |
| `licence_restricts_redistribution` | a suggestion's figure, or a precedent's amounts and text, from a `licensed` or `restricted` source: provenance only is served |
| `catalog_record_malformed` | a records row that is not its source's records in their stored spelling, count and digest |
| `suggestion_target_unrecognised` | a variable the source does not prefill |
| `suggestion_source_unrecognised` | a source that prefills nothing |
| `suggestion_observation_missing` | a price the suggestion names that the version does not hold |
| `suggestion_units_differ` | prices of more than one unit |
| `suggestion_quantity_malformed` | a quantity that is not a plain positive decimal |
| `suggestion_not_public` | an EDGAR suggestion for a company its filing watch does not show listed |
| `suggestion_out_of_range` | figures that make no parameter: a negative margin, no complete year |
| `suggestion_malformed` | a query that names a field twice, misses one, or names another |

A suggestion with no reviewed version answers the gate's code (`unreviewed_license`,
`synthetic_source`) or `source_missing`.

### 31.10 The fixtures

The adapters are tested against fixtures in `tests/fixtures/economics_catalogs/`.
**Each is format-faithful, NOT a recorded response; replace with a recording (owner).**
Every company, respondent and amount in them is fictitious. Each adapter has a
structure test that pins its fixture's format, so a recording that differs fails there,
loudly; the value tests read each fixture's own values with a reader of their own. The
README beside them names the request each answers, what each assumes, and how sure the
builder was: well known for AWS, Azure, GCP and EDGAR; ASSUMED for the enforcement
listings.

### 31.11 Safety

No fetch, suggestion, precedent listing or freshness rule here is on a stop, pause,
stand-down, terminate or revoke path, and nothing a stop reads is written by them:
the command is loaded only when an operator runs it; the routes' module is mounted
guarded and imports the context service and the feed module only inside its views;
the model imports the context rules only for evidence that could name a step-11 source.
No transaction is open while a request is in flight (a test watches every send), and
registering a version writes two rows, its records checked before the transaction
opens. Every test runs under step 10's socket guard, and a fresh pytest whose sockets
refuse everything imports the new modules and resolves the new routes.

### 31.12 What waits on the owner, and decisions the owner may change

What only the owner's keys, licences or recordings stand between this step and live use:

1. **The keys**: `ECONOMICS_GCP_BILLING_API_KEY` (the Cloud Billing Catalog API) and
   `ECONOMICS_SEC_USER_AGENT` (SEC's declared sender, e.g. a company name and a contact
   address), each a settings line; and step 10's switch.
2. **The licences**: each source's licence class, `unreviewed` until the owner reads the
   terms its registry entry names (`licence_terms`).
3. **The recordings**: each fixture replaced by a recording of the request its README
   names. The enforcement listings' endpoints and formats are assumptions; the
   recordings decide them, and a CSV export's columns are its registry entry's `header`.
4. **Raises**: none is needed for a catalog's receipt (section 31.6), but a production
   run uses a version above `unverified` only (the gate).

Decisions this step takes, which the owner may change:

1. **Records are one row per version**, not a table per record type: registering a
   catalog holds the write lock for two inserts. Alternative: typed tables, queryable,
   at the cost of a loop of inserts inside the transaction.
2. **A catalog's age runs from its retrieval.** Alternative: from its prices' or
   records' newest date, which would read a price unchanged for a year as a year old.
3. **EDGAR's freshness gates an accepted figure** (review round 1, MEDIUM-4: the lead's
   decision, replacing this step's first choice of informational): once a figure
   rests on companyfacts, step 10's stale and blocked rules apply to it at the 1-day
   SLA, from the version it was accepted from, so a receipt resting on a 10-K figure
   is refused once that version is older than the blocked threshold. Data health's
   listing of an EDGAR source is still informational. Alternative: a gating SLA for
   companyfacts of about a quarter.
4. **The prefill targets**: a cloud price suggests `remediation_license_cost_per_year`
   or `vendor_exit_cost`; EDGAR suggests `annual_revenue` or `operating_margin`, from
   the three newest fiscal years. A scenario parameter never rests on a prefill source.
5. **Public means listed**: a ticker on an exchange in the company's filing watch.
6. **The precedent families** each enforcement source gives precedent for (section
   31.5), and the cap of 100.
7. **No amount is read from an RSS item**: an RSS enforcement record's amounts are
   none. Alternative: each agency's own structured listing, once a recording shows one.
8. **Only `open` and `customer` licences serve values** (review round 1, MEDIUM-3: the
   lead's INTERIM decision, saved for the owner): `licensed` and `restricted` serve
   provenance only. The owner's licensing review may name a class or a source whose
   terms allow more.
9. **A prefill figure is aged from the version it was accepted from** (review round 1,
   MEDIUM-4: the lead's decision). Alternative: the newest version, which would read
   a figure as fresh when the figure itself was taken from a stale listing.
10. **The number bound**: at most 64 characters, 40 digits and an exponent of 30 for
    any JSON number an adapter reads. Alternative: a bound per field.

## 32. Economics runs at once: the cap (SAFETY RULE)

The SAFETY RULE: nothing may block, delay or drop a stop, a pause, a stand-down, a
terminate, a revoke or a scan's Stop. Every simulate route runs its Monte Carlo
synchronously, in the worker that serves it, for up to its one 120 s deadline (section
27.1). Nothing bounded how many ran at once, so one analyst, or a stolen analyst token,
could fill every worker with long runs, and a scan's Stop then waited for a free worker
(the section 28 threat-model audit, finding S1, HIGH).

| | |
|---|---|
| Code | `assurance/economics/capacity.py`; `@capacity.capped` on `report_api.ScenarioSimulateView.post`, `remediation_api.MitigationSimulateView.post` and (E5, section 33.9) `portfolio_api.PortfolioSimulateView.post` |
| Tests | `tests/test_economics_run_cap.py`; `tests/test_economics_run_cap_on_every_platform.py` (POSIX and Windows); `tests/test_economics_run_cap_without_fcntl.py` (a host with no lock); the canary harness's records path (a simulate at capacity) |

### 32.1 What takes a slot

Every handler that runs a Monte Carlo, or the sensitivity analysis a Validity Card is:
the scenario simulate route and the remediation option's simulate route (its two runs
share one slot), and E5's portfolio simulate route (section 33.9). A route registers
with ONE line, `@capacity.capped` on its handler, and
`test_every_handler_that_runs_a_monte_carlo_takes_a_slot` walks the URLconf and fails
on a handler that calls a run (`simulate_scenario`, `simulate_option`,
`simulate_portfolio`, `issue_card`, `issue_charts`, `issue_receipt`) and is not
capped. No management command runs a Monte Carlo.

Before a slot is touched the deployment is looked up as the handler looks it up (404
for one the caller cannot see: a tenant's runs are never disclosed to another), and a
caller who may not write goes straight to the handler, which refuses them (403) and
runs nothing. Then one of the deployment's slots and one of the host's are taken, both
WITHOUT WAITING. When either is not free the request is answered at once:

```
503 Service Unavailable
Retry-After: 30
{"code": "economics_capacity", "detail": "...: nothing was run or recorded; send the same request again after 30 s", "recorded": false}
```

Nothing runs and nothing is recorded; nothing queues. The answer carries nothing from
the request. A request that would only return a stored result is refused the same way
while every slot is held.

### 32.2 The slots

A slot is an exclusive lock on one small file in the slot directory, which every
worker on the host shares: `run-<i>.lock` for the host's slots,
`tenant-<sha256 of the deployment uuid>-<i>.lock` for a deployment's. The lock is the
platform's own (`capacity.lock_kind()`), behind one interface, so the routes do not
change:

| Platform | Lock | Taken without waiting | Released |
|---|---|---|---|
| POSIX | `flock` | `LOCK_EX \| LOCK_NB` | `LOCK_UN`, then close; the kernel, when the last descriptor closes or the process dies |
| Windows | `msvcrt.locking` on byte 0 (`LockFile`) | `LK_NBLCK`, one attempt; never `LK_LOCK`, which retries for 10 s | `LK_UNLCK`, then close; the system, when the handle closes or the process ends (`TerminateProcess` included) |

On Windows the lock is per handle, so a second handle on the same file, in another
worker or in the same one, is refused, as a second open file is under flock. Only
"held elsewhere" (`EACCES`) means a slot is busy; any other lock error refuses the run
(`unreadable`). A byte past the end of a file may be locked, so the slot files stay
empty on both platforms.

- **No slot leaks.** The operating system releases the lock when the last descriptor of
  its open file closes, so a worker that dies by any means (SIGKILL or
  `TerminateProcess`, the OOM killer, gunicorn's timeout) gives its slots back. A
  database lease with an expiry was the
  alternative: it leaks a dead worker's slot until it expires, and it would put a
  database read in front of the cap. The cap reads no database.
- **Every exit gives the slot back**: the handler's answer, a refusal, an exception,
  and `SystemExit` (gunicorn's abort of a timed-out worker) release it in a `finally`;
  a client that disconnects is the same (the handler runs to its end, bounded by its
  deadline). The descriptors are close-on-exec (not inherited, on Windows), and
  unlocked before they are closed, so a child process never keeps one.
- **Per host.** The cap protects the host's worker pool, so it is per host; a deployment
  of several machines has a cap on each. The directory must be local to the host.
- **Fails closed.** Slot files that cannot be opened refuse the run, 503
  `economics_capacity` ("cannot be read"); a run is never made uncapped. A host with
  neither `fcntl` nor `msvcrt` can lock nothing, so every run is refused this way, and
  the refusal itself cannot raise (`tests/test_economics_run_cap_without_fcntl.py`).
  Before #215 every Windows host was such a host; Windows now locks its slots
  with `msvcrt` and runs a simulation under the same caps
  (`tests/test_economics_run_cap_on_every_platform.py`, run by CI on Linux and on
  windows-latest).

### 32.3 The caps

Each read from the environment by its literal name; no Django setting is read.

| Variable | Default | Meaning |
|---|---|---|
| `ATHENA_ECONOMICS_RUN_CAP` | `max(1, WEB_CONCURRENCY - 2)` | runs the host makes at once; `0` refuses every run |
| `WEB_CONCURRENCY` | `1` (gunicorn's own default) | gunicorn's worker count, which gunicorn itself reads |
| `ATHENA_ECONOMICS_RUN_CAP_PER_TENANT` | `1` | runs one deployment makes at once |
| `ATHENA_ECONOMICS_SLOT_DIR` | `<system temp dir>/athena-economics-slots` | where the slot files are |

The default global cap leaves at least two workers free for everything else, every
stop included, wherever the host runs three workers or more. Below three it is 1, the
least that still lets economics run: one run can then take the only spare worker. A
server that also runs threads per worker (`gunicorn --threads`) serves
`workers x threads` requests at once; set `ATHENA_ECONOMICS_RUN_CAP` to that less two.
`serve.sh` starts gunicorn with three processes of eight threads unless
`WEB_CONCURRENCY` says otherwise, and keeps two threads of each for stops whatever this
cap is. The worker count is taken from the environment, never assumed.

### 32.4 Safety

No stop takes a slot or reads the cap. `test_no_stop_route_takes_a_slot` walks the
URLconf and fails on a capped handler of any route in `safety.stops.EXEMPT_ROUTES`;
`test_with_every_slot_held_a_run_is_refused_at_once_and_every_stop_is_answered_in_its_bound`
holds every slot with slow runs (a test seam holds each open) and drives every stop
the stop tripwire drives -- a scan's Stop, a pause, a stand-down, a terminate, a revoke,
a contradiction, the kill switch off, an engagement's authority withdrawn, a demotion, a
removal, the stop lane's reads, the engine's poll and the refresh -- through
`config.wsgi.application`, each within the tripwire's `STOP_LATENCY_BOUND` (0.25 s).
The two simulate routes stay in `safety.stops.NOT_STOPS` and the write-route table's
routes that cannot move the decision; at capacity they write nothing at all.

### 32.5 Decisions this step takes, which the owner may change

1. **OS lock slots, per host** (`flock` on POSIX, `msvcrt.locking` on Windows), over
   database leases. Recommendation: keep.
2. **The per-tenant cap is per deployment**, the tenant boundary (`assurance.models`).
   An analyst sees every deployment, so one analyst can still hold every host slot
   through several deployments; the host cap is what keeps the stop's workers free.
   Alternative: also cap per account.
3. **`Retry-After: 30`**, a quarter of the 120 s deadline.
4. **Stop routes on their own worker pool** is an operations change, not code; the cap
   does not need it.

## 33. Portfolio aggregation (Economic Exposure E5)

E5 answers the owner's question "how does this affect the entire AI portfolio?"
(the owner's specification, lines 69-70 and section 24): one deployment's scenarios
totalled from their DRAWS, never by summing percentiles. Customer-level exposure is
not the sum of every scenario's P90: shared causes make scenarios move together, and
one loss can be counted in two of them. So the portfolio draws its scenarios again
on one seed, year by year, with explicit correlation groups, counts a shared loss
event once a year, at the largest loss of it that year, normalises each scenario into
one reporting currency before anything is summed, and says what each scenario
contributes to the mean and to the tail. It is
served at `GET deployments/<uuid>/economics/portfolio/` (the owner's
`GET /financial/portfolio`).

| | |
|---|---|
| Code | `assurance/economics/engine/portfolio.py` (pure; imports numpy), `assurance/economics/portfolio.py` (the thin Django service and the report; imports nothing probabilistic at load), `assurance/economics/portfolio_api.py` (the three routes); `PortfolioResult` and `CorrelationGroup` in `models.py`; one keyword-only change to step 7b's `scenario_simulation._sample` (below) |
| Migration | `0072_portfolio_results.py`: two new tables, nothing else changed, on step 11's `0071_financial_source_records.py` |
| Tests | `tests/test_economics_portfolio.py`; the safety tests of sections 2, 23.10, 26.8 and 27.9 extended to the new modules, the route tables (`tests/test_economics_scenario_records.py`, `tests/test_every_write_route_keeps_the_decision_current.py`, `tests/test_no_planted_secret_leaves_through_a_sink.py`) and a fault plugin (`tests/economics_broken_portfolio.py`) |

### 33.1 What is totalled

`mythos.economics.portfolio-selection/v1`. For one deployment, every scenario
version no other version supersedes; of each, its LATEST exposure run, by record
order (`SimulationResult.objects.exposure_runs()`: the one `results/` serves without
`?simulation=`, section 27.11 decision 7), never an older one in its place. A
residual run under a remediation option (section 28) is never exposure: it is never
selected, so it never hides the scenario's exposure run however recently it was
recorded (review round 1, MEDIUM-2; `may_be_totalled` refuses one too). That
result's report is built
(`report.build_report`, section 27.3) and `report.may_be_totalled` (section 27.6)
is the one test: only a report that carries its own digest, of a completed run whose
every stored row verified, graded A to D, is totalled. Then the run must be annual
(it states a frequency), its stored rows must still give the inputs it was run on
(its input digest, recomputed), and its amounts must normalise (section 33.5).

**No scenario is dropped silently.** Every scenario version the portfolio does not
total is listed with its code, the code's meaning and its own reason
(`inputs.excluded`, the report's `scenarios.excluded`, the simulate response's
`excluded`):

| Code | Excluded because |
|---|---|
| `superseded` | a later version of the same scenario supersedes this one: the later version is the one totalled |
| `no_result` | no simulation result is recorded for this scenario version |
| `unverified` | its latest result's stored rows fail a check (section 27.5): none of its figures is evidence |
| `refused` | its latest run was refused: it has no figures |
| `no_card` | its latest result has no Validity Card: it is not graded |
| `unknown` | its latest result is graded Unknown: not for capital decisions |
| `stale` | its latest result is stale (E6, section 34.2): something it rests on changed since it ran; the reason is the report's `banner_reason`, naming every stale reason |
| `not_totalled` | `report.may_be_totalled` refuses its latest result's report for another reason |
| `no_annual_loss` | its run states no frequency: a draw is one occurrence, not a simulated year, so it has no annual loss to sum |
| `inputs_changed` | its stored rows no longer give the inputs its latest result was run on |
| `currency_unnormalisable` | its amounts cannot be normalised into the reporting currency at the valuation date (the step and the reason are named) |

Where any is excluded, the report says `complete: false` and reads "at least: the
included scenarios only". At most `MAX_SCENARIOS` (50) current versions and
`MAX_GROUPS` (20) groups (`scenarios_over_limit`, 400).

### 33.2 One seed, aligned years: never by summing percentiles

Every included scenario is drawn AGAIN for the portfolio's own seed and draws (the
simulation policy's, section 27.2). Each from sub-streams of that one seed keyed by
the scenario and the stream: `SeedSequence(entropy=seed, spawn_key=K)`, K the SHA-256
of `mythos.economics.portfolio-stream/v1`, a zero byte, `scenario:<uuid>` (or
`group:<key>`), a zero byte and the stream's name, as eight little-endian 32-bit
words (`portfolio.substream_key`). So draw `y` is the same simulated year `y` in
every scenario; a scenario's draws depend on the seed and its own id only, and adding
or removing another changes none of them; two scenarios that happen to name their
parameters alike never draw the same numbers. Within a scenario a year is step 7b's,
by the same code: its plan, every parameter drawn once a year, the twins and the
insurance per event occurrence (`scenario_simulation._sample`, which now takes the
`random` and the years' `counts` a caller hands in; without them it draws exactly as
before, so no stored result, analysis or series changes).

The portfolio's annual loss in year `y` is the sum, added in one fixed order
(`portfolio.ordered_sum`), of its scenarios' normalised annual losses in year `y` of
every event no other is linked to (scenario by scenario, event by event), then of
each shared loss event's count that year (section 33.4), for two lines: the gross cash, and the retained cash (a scenario with no insurance policy
retains its gross); the headline is the retained cash where any scenario states a
policy. P10, P50, P90, the mean, the expected annual loss and severe-but-plausible
are step 7a's summary of that vector (section 23.5), with its bands. Market value is
never added to cash, and is not aggregated. The run is sampled twice, from fresh
streams, and the two must agree bit for bit.

**The portfolio is at least each included scenario, year by year**, and so at every
percentile, the mean and the expected shortfall (review round 1, HIGH-1 and
MEDIUM-1). A scenario's own annual loss over the portfolio's years -- its events'
losses, those in one shared loss event summed first -- is summed in the same order
from terms each no larger than the portfolio's term in its place, all of them
non-negative. Rounding is monotone, so the binary64 portfolio is never below it,
exactly, not merely within a band. The engine checks it on every
run (otherwise `invariant_broken`), the record keeps each scenario's own summary
over the portfolio's years (`members.<uuid>.own`), and the report shows it beside the
portfolio's (`scenarios.included[].own`).

### 33.3 Correlation groups

`mythos.economics.group-driver/v1` (the decided MVP). A correlation group is an
AUTHORED RECORD (`CorrelationGroup`; the section-28 audit's T4): a key, the scenario
versions in it, a STRENGTH and the source that strength rests on, with its evidence,
recorded by an admin or an analyst through
`POST deployments/<uuid>/economics/portfolio/groups/`:

```json
{"group": "cloud-provider", "strength": "0.5", "source_type": "EXPERT_ESTIMATE",
 "evidence_ref": "both agents call one model provider", "scenarios": ["<uuid>", "<uuid>"]}
```

Each record is one VERSION of its key (1, 2, ...: `uq_econ_group_version`), with its
author (the account, nulled if the account is removed, and the account's own
username, kept, as a scenario's) and the time; append-only, so a changed group is
the next version, never an edit; the same group posted again returns the version
recorded (200, not 201). Its scenarios are two to fifty of the deployment's current
scenario versions (`scenario_not_found`, 400), in order, each once; its strength is
held in its one spelling (`group_record_malformed` on save otherwise). `GET` on the
same route lists every version, each with its author and time, to every role. A
portfolio NAMES the versions it draws with, by uuid (`"groups": ["<uuid>", ...]`,
at most 20): a group is never stated in a portfolio request (`field_malformed`), a
version that is not this deployment's is `group_not_found`, and a portfolio names
one version of a key at most and a scenario in one group at most (`group_malformed`).
Its inputs record each version whole -- uuid, key, version, strength, source,
evidence, scenarios, author and time -- so the portfolio says which group versions
it used and who recorded them.

Scenarios in one group share ONE common driver per simulated year, `M ~ Gamma(shape
1/v, scale v)`: mean 1 and variance `v`, the group's strength, from `STRENGTH_MIN`
(0.000001) to `STRENGTH_MAX` (10). Below the floor the driver is 1 to the last digit,
and a strength whose float is subnormal or zero has no finite driver at all, so it is
refused, 400 `group_malformed`, never a 503 or a misleading recorded refusal (review
round 1, LOW-2). Every member's annual rate -- the rate its frequency implies
(section 25.1: a Poisson's lambda; a negative binomial's Gamma(size, (1 - p) / p); a
zero-inflated Poisson's 0 with probability pi, else lambda) -- is multiplied by `M`,
and the year's count is a Poisson of that product: a Gamma-mixed rate. A scenario in
no group has `M = 1`, so its count is distributed exactly as its frequency states.
Scenarios in different groups, or in none, are independent.

**A group names two scenarios at least** (`group_too_small`, 400: a group of one
correlates with nothing; review round 1, LOW-4), and it APPLIES only where two of
them at least are included. One with fewer included applies to none: its
`applied_to` is empty and `not_applied` says why, it is not drawn, its scenario is
drawn as its own frequency states, and its strength lowers no grade (NIT-1).

Two scenarios in one group at strength 2 have a P95 and an expected shortfall about
twice the independent ones', with the same mean
(`test_two_co_driven_scenarios_have_a_wider_tail_than_two_independent_ones`). Much of
that is not co-movement: the driver also widens each member's own count of events a
year (the mixed rate is over-dispersed), keeping its mean. The reviewer measured the
split (two scenarios at 2 a year, strength 2, 100,000 years): independent, P95
761,603 and expected shortfall 880,191; each in a group of its own (no co-movement),
1,296,239 and 1,757,268; one group of two, 1,590,880 and 2,346,146. So about 65% of
the P95's rise and 60% of the expected shortfall's is each member's own
over-dispersion, and the rest is co-movement. That is the decided MVP (decision
33.10 #2, the owner's).

The strength is a recorded parameter: its value, source type and evidence are in
the group version and in the portfolio's inputs and digest, and shown. A strength
resting on `EXPERT_ESTIMATE` or `UNKNOWN` lowers the portfolio's grade (section 33.8),
as an expert figure lowers a scenario's (section 26.2). The groups are an analyst's
declaration, authored, versioned and digested: a changed group is a new version and
a new portfolio, never an edit of either (the owner's specification, section 28's
model manipulation: priors, parameters, correlation groups). A second person's
approval of a group is not required yet (section 33.11). Copulas are out of scope
(section 33.11).

### 33.4 A shared loss event is counted once a year, at the largest loss that year

`mythos.economics.portfolio-shared-events/v1` (`portfolio.links_between`,
`portfolio.shared_events`, `portfolio.counted_sets`): step 5's grouping attributes
(section 24.5), read pair by pair across scenarios. Two events of different scenarios
are LINKED -- directly one loss event -- when:

- an effect of each is the same SPINE effect (`spine_effect`), however far apart
  they were observed;
- they have the same grouping key (template and version, asset and business
  process) and an observation of one is within 24 hours, inclusive, of an
  observation of the other (`window`; `builder.GROUPING_WINDOW`, held equal by a
  test);
- they have the same grouping key and one of them at least is of hypothetical
  effects alone (`hypothetical`).

The pair's own attributes decide it, never a third event, and a scenario's own
events are never linked to each other (step 5 has grouped them already). Events
linked, directly or through others, are one SHARED loss event, connected as step 5's
events are. The engine checks that the links it is handed are exactly the rule's,
and that they connect the event (`shared_malformed` otherwise).

**Counted once a year, at the largest loss that year** (the lead's interim decision
on review round 1, HIGH-1, saved for the owner: decision 33.10 #3). Every scenario
keeps every one of its events, drawn at its own frequency and with its own figures:
nothing is taken out of a scenario because another has it. In each simulated year a
shared loss event is counted ONCE, at the largest total that year of a set of its
events no two of which are linked (`counted_sets`: every largest such set, at most
`MAX_COUNTED_SETS`, 64; more is `shared_too_complex`, recorded). Ties go to the
first set.

- Where every two of its events of two scenarios are linked -- one SPINE effect, or
  observations within the window: the usual case -- those sets are its scenarios'
  own events. It is counted at the LARGEST of the joined scenarios' losses of it
  that year (a scenario with two of its events in it, at their sum), never their sum
  across scenarios.
- Where its events are a CHAIN -- A and C each linked to B, not to each other, as
  with observations a day apart each, or an event of hypothetical effects alone and
  two observed events of its key days apart -- the sets are {A, C} and {B}, and the
  year counts the larger: never the largest of the three alone, which could be less
  than A's and C's together.

What that holds:

- **The portfolio is at least each included scenario, year by year** (section 33.2).
  A scenario's own events are never linked, so they lie within one counted set, and
  the year's count is at least their sum.
- **Adding a scenario never lowers the portfolio.** Its events add links to its own
  events only, never between two others', so every set the smaller portfolio counted
  is still one no two of which are linked, and each year's count is at least what it
  was. The reviewer's repro is a test: B, about 100,000 five times a year, is
  totalled; then A, the same SPINE effect and asset at 0.05 a year and a marginally
  larger figure, is added, and no figure falls
  (`test_a_rare_duplicate_never_hides_a_frequent_loss`; the first draft's mean fell
  from 501,573 to 5,089). So is a scenario that links two others' events into a chain
  (`test_a_scenario_that_links_two_others_never_lowers_the_portfolio`). That is
  the exact sum; an added scenario can change the order the binary64 sum adds a
  year's losses in, so it can differ in its last place, far below the minor unit. A
  group that applies once two of its scenarios are included changes its members'
  draws (section 33.3).
- **No included scenario's tail exceeds the portfolio's** (review round 1,
  MEDIUM-1): the count is the larger loss in each year, never the event larger at
  base. The reviewer's narrow/wide pair is a test
  (`test_no_included_scenario_states_a_larger_tail_than_the_portfolio`; the first
  draft's P95 was 61% of the wide scenario's own).

Each shared loss event is listed: the inputs' and the report's `shared_events` give
its events, the kinds and the pairs of its links, and how it is counted; the report
adds the sets a year may count and, per line, the years with a loss and in how many
of them the counted set held each scenario's events. Each scenario names its events
in one (`shared`).

The owner's test (specification, line 838): five scenarios, each built from one
finding enabling the same payment-loss event -- one SPINE effect observed five
times -- make ONE loss a year in the portfolio, the largest of the five that year:
at least each one's, and under half of their sum, never five
(`test_five_findings_on_one_payment_loss_never_quintuple_the_portfolio`). Each of
the five still draws its own count of the event, so the year's largest is more than
one scenario's alone (decision 33.10 #3).

### 33.5 Currency: normalised before it is summed

Owner's specification, line 676: every draw is normalised into the same reporting
currency at the same valuation-date policy before summation. A request names its
`reporting_currency` and `valuation_date`, and optionally a normalisation policy:
the base currency, the FX providers (the rest of section 12.2's `FXPolicy` at its
defaults), the base currency's cost index (series, geography, category, base), the
index lag, and the `FinancialSource` versions to read, each one this deployment may
read and a production run may use (section 13; `source_not_found`, or the source
gate's own code, 400):

```json
{"base_currency": "USD", "providers": ["SYNTHETIC-REF"],
 "index": {"series_id": "SYN-CPI-US", "geography": "US", "category": "consumer prices, all items (SYNTHETIC)",
           "base": "2020-03=100"},
 "sources": ["<source uuid>"], "index_max_lag_months": 0}
```

A scenario's amounts are in its build's currency as of its build's as-of date. One
unit of that currency is normalised in step 3's order (section 12.4: event-date FX
into the base currency, the base's cost index from the as-of month to the valuation
month, valuation-date FX into the reporting currency), and since every step is a
multiplication, each of the scenario's annual losses is multiplied, draw by draw, by
that factor, in binary64, before it is summed. The factor and the whole provenance
chain are in the inputs. A scenario already in the reporting currency at the
valuation date is the identity (`rule: identity`, no rate or index read). One that
cannot be normalised -- no policy given, a rate or index unavailable, a date after
the valuation date -- is excluded, `currency_unnormalisable`, naming the step and the
reason. A downgrade the normalisation carries (an estimated or stale rate or index,
section 12.5) lowers that scenario's grade one step in the portfolio.

### 33.6 Contributions to the mean and to the tail

The owner's specification, section 24 and lines 694-697: each scenario's
contribution to mean exposure AND to tail exposure; the biggest mean contributor
may differ from the biggest tail contributor.

- **What a scenario carries**, each year: its events no other is linked to, and of
  each shared loss event, its own events in the set counted that year (none where
  the set is another scenario's). So a scenario whose loss of a shared event is the
  smaller one that year carries none of it that year.
- **To the mean**: each scenario's mean over the portfolio's years of what it
  carries, the correctly rounded binary64 mean (`math.fsum`), written as its
  shortest decimal. The portfolio's mean and expected annual loss ARE their exact
  decimal sum (the mean of a sum is the sum of the means), so the contributions sum
  to it exactly; it agrees with the mean of the per-draw totals to within 1E-12,
  relative, and a disagreement is a broken invariant.
- **To the tail**: the expected shortfall at the severe-but-plausible percentile p:
  the mean total of the tail's `ceil(n (1 - p / 100))` years of largest total (ties
  by draw order: 500 of 10,000 at P95). Each scenario's contribution is its own mean
  over those same years, and the expected shortfall is their exact sum.
- The record names the largest contributor to each (`largest`), and the report says
  whether they differ: a frequent small loss is the largest contributor to the mean
  and a rare large one to the tail
  (`test_contributions_sum_to_the_mean_and_to_the_expected_shortfall`).
- **Shown at the minor unit**, they still sum to the shown total exactly: the total
  is rounded half-even, each contribution floored, and the units left over go to the
  largest remainders. A share is rounded to 10 places. The stored record keeps
  every digit.
- Where an input's mean is infinite (section 23.5), there is no mean, no
  contribution to it and no expected shortfall; each says why.

### 33.7 The stored result

`PortfolioResult`, append-only like every economics record, with no account column,
going with its deployment: the seed (as text), the draws and severe percentile, the
reporting currency and valuation date, the canonical inputs and their digest, the
record and its digest (`mythos.economics.portfolio/v1`), or the refusal's code, and
the timing outside both digests. The inputs (`mythos.economics.portfolio-inputs/v1`)
are: every included scenario with its result's uuid and digests, its grade, its
currency, as-of date and normalisation, its group, every one of its events and
those in a shared loss event; every exclusion with its reason; the correlation
group versions it names, each whole (uuid, key, version, strength, source, evidence,
scenarios, author and time) with the scenarios it applies to (or why none); the
shared loss events with their links; the normalisation policy and its sources, each
with its licence class; the rules; and every version and limit
(`engine.portfolio.versions()`). Nothing in it is a float, and both digests are
recomputed on save (`portfolio_record_malformed`, `digest_mismatch`).
`CorrelationGroup` (section 33.3) is the second table: one authored version of one
group, append-only, going with its deployment.

**Idempotent on its inputs**: one row per deployment, input digest, seed and draws
(`uq_econ_portfolio_inputs`). The same inputs return the row recorded (200) and never
draw a second; every check runs before the transaction, which only inserts; two
racing past the lookup are stopped by the constraint and the later returns the
first's row. A new result of any scenario, a changed group or a changed limit is a
new input digest, so a new portfolio. A refusal the inputs decide is recorded
(`nothing_to_total`, `values_over_budget`, `events_over_limit`, `rate_out_of_range`,
`shared_too_complex`);
one they do not decide (`time_over_budget`, `memory_exhausted`, `invariant_broken`,
`engine_unavailable`, `simulation_failed`) is 503 and never recorded.

**Limits**: step 6's policies and step 7a's budget. The portfolio holds
`LINES_PER_EVENT` (2) values per event of each scenario (its two annual lines),
`LINES_PER_SHARED_EVENT` (3) per shared loss event while a line is summarised (its
count, which set is counted, and a scenario's sum of its events in it), one driver
per drawn group and `PORTFOLIO_TEMPORARIES` (6: the total, a sorted copy, its order,
a set's total, a scenario's own line or its contribution, and their masks), each of
the draws; with one scenario's own sample beside them (step 7b's `values_held`) they
must fit `MAX_VALUES` (`values_over_budget`, before anything is sampled where the
portfolio's own do not fit, and before that scenario is sampled where its sample does
not). So a `detailed_1m` portfolio holds only a few scenarios. Measured on the build
machine (4 cores, numpy 2.3.3), each portfolio sampled twice and summarised with
every scenario's own figures: 2 scenarios of a Poisson(3) frequency at 100,000 years
in 1.4 s (13 MB traced peak); 10 such scenarios, five in one group, in 5.3 s (19 MB);
5 sharing one SPINE effect in 2.9 s (14 MB); 8 whose events are one chain (9 sets) in
4.5 s (17 MB); 2 scenarios of Poisson(1) at 1,000,000 years in 13.9 s (67 MB); 3 such
at 1,000,000 are refused for the budget.

### 33.8 The routes, the report, the grade and the banner

Mounted under `/api/assurance/` from `assurance/economics/portfolio_api.py`, in a
guard of its own (section 2):

| Method and path | Name | Does |
|---|---|---|
| `POST deployments/<uuid>/economics/portfolio/simulate/` | `deployment-economics-portfolio-simulate` | totals the deployment's scenarios, or returns the portfolio recorded for the same inputs: 201 new, 200 recorded |
| `GET deployments/<uuid>/economics/portfolio/` | `deployment-economics-portfolio` | the portfolio's report: `?result=<uuid>`, else the deployment's latest by record order |
| `POST deployments/<uuid>/economics/portfolio/groups/` | `deployment-economics-portfolio-groups` | records a version of one of the deployment's correlation groups, authored by the caller (section 33.3): 201 new, 200 the version that states the same group; 409 `group_version_taken` where other versions of its key kept being recorded meanwhile |
| `GET deployments/<uuid>/economics/portfolio/groups/` | `deployment-economics-portfolio-groups` | every version of the deployment's correlation groups, by key and version, each with its author and time |

The request: `{"seed": <0 to 2^64 - 1>, "policy": <name>, "reporting_currency":
"USD", "valuation_date": "YYYY-MM-DD", "normalization": {...}, "groups": ["<group
version uuid>", ...]}`; the
seed and the policy are read as a scenario's simulate request reads them (section
27.1), and `seed`, `reporting_currency` and `valuation_date` are required. The
response names the policy, the portfolio (uuid, status, seed, draws, digests,
refusal), the scenarios included and excluded (each with its code and reason), the
grade and the report's URL.

Access is step 6's: a signed-in account (401); a deployment the caller cannot see,
or a result of another deployment, is 404; only an admin or an analyst totals (403
for a viewer; so it is for recording a group), and every role reads. A group naming
what is not one of this deployment's current scenario versions is 400
`scenario_not_found`, when it is recorded and when a portfolio names it. Strict JSON of
at most 64 KiB (413 on the declared length), a duplicated key 400, a form 415; 503
while economics cannot read its currency table. ONE deadline bounds the request
(step 6's `REQUEST_BUDGET_SECONDS`, 120 s): the selection and the draws share it.

**The report** (`portfolio.build_document`, `mythos.economics.portfolio-report/v1`)
is built from the stored rows ONLY: it draws nothing, reads no clock and asks no
engine; canonical JSON (`report.canonical_bytes`), every list in an order the rows
fix, with its own `digest` (`report.digest_of`), served as its canonical bytes. It
holds the portfolio's identity, versions and currency; the status and refusal; the
integrity checks; the grade; the banner; `complete` and how the figures read; the
scenarios included (each with its result, grade, normalisation, group, events and
those counted elsewhere) and excluded (each with its reason); the groups, the shared
events, the normalisation and the rules; the summary per line at the minor unit
(section 27.5), with the expected shortfall beside it; the contributions; and the
limitations (`portfolio.LIMITATIONS`).

**Verified the way step 6's report is** (`portfolio.stored_row_failures`), in order:
`input_digest` (the stored inputs give their digest), `result_digest` (a completed
record gives its digest; a refusal holds none), `record_binding`, `group_rows` and `member_rows`.
`record_binding` (review round 1, LOW-3): a completed record names the inputs it was
drawn from -- its input digest, seed, draws and currency, its scenarios with their
groups and factors, its groups and its shared loss events -- so inputs rewritten with
their digest recomputed fail it, as step 6 binds its card and series to their
result. `group_rows`: each correlation group version the inputs name is still
recorded in this deployment as they state it (key, version, strength, source,
evidence, scenarios, author and time). `member_rows`: each included scenario's result is still recorded in this
deployment for that scenario, an exposure run (never a residual run), with the
digests totalled; its result, card and series pass section 27.5's checks; and its
card's verified grade is the one totalled (a card deleted since fails here, as
section 27.5's checks accept a run with no card). A portfolio whose rows fail any check is
served as a refusal, `stored_row_unverified`, naming the checks and each scenario
that failed, with no figure, the banner and `excluded_from_totals: true`.

**The grade** (`portfolio.portfolio_grade`): no higher than the lowest included
scenario's grade, each first lowered one step for every downgrade its normalisation
carries; then one step lower, once, where the strength of a group that applies (to
two included scenarios at least) rests on `EXPERT_ESTIMATE` or `UNKNOWN`
(`expert_correlation`); a group that applies to none lowers nothing. Never below D. A
refused portfolio, one with nothing included among them, has no figures and so no
grade (review round 1, NIT-2): the report's `grade` is null with the reason, and the
simulate response's `grade` is null.

**The banner rule applies at portfolio level** (`portfolio.banner_reason`, section
27.6's rule): a refused portfolio, one whose rows fail a check, and one with no
grade carry `banner: "Unknown: not for capital decisions"` and
`excluded_from_totals: true`, with the reason; a portfolio graded A to D carries
neither. **A stored portfolio is read against its members' freshness now** (E6,
section 34.2; `portfolio.stale_members`): where an included scenario's result has gone
stale since it was totalled, the report carries `report.STALE_BANNER` (or keeps the
Unknown banner where another reason applies), `excluded_from_totals: true`, and a
`banner_reason` naming each stale scenario and its reasons; the stored row is not
rewritten, and a portfolio totalled again leaves the stale scenario out as `stale`.

**Raw data a licence forbids redistributing never reaches a reader** (the
section-28 audit's T7; `portfolio.served_normalization`). The inputs keep each
member's normalisation whole (a `restricted` or `licensed` source's terms allow
storing it and deriving figures from it), with each source's `license_class`. The
report serves a member's normalisation as stored only where every observation it
read is of an `open` or `customer` source. Otherwise every raw rate and index value,
and every number made from them -- the factor, each step's quoted rate, factor,
ratio and amounts, the normalised value -- is WITHHELD (`factor: null`, with
`withheld` saying why), and each such observation is shown by its source key,
version, snapshot hash and dates only. So it is where a conflict (section 12.8)
names such a source: each conflict is shown by its sources, providers and dates,
never either value or the difference. A source the inputs do not name is taken as
one that may not be redistributed, and what a withheld record keeps is listed, so a
field added to the record later is withheld until it is. The portfolio's figures,
derived from them, stand. (Before E5 no route served a normalisation record, so this is the first
reader such a rule binds.)

Codes: `nothing_to_total` (no current scenario version may be totalled: recorded,
each listed with its reason), `no_annual_loss`, `member_malformed`,
`group_malformed` (a group's key, strength from 0.000001 to 10, source, evidence or
scenarios, or a scenario in two groups, or two versions of one group named),
`group_too_small` (a group names one scenario), `group_not_found` (a portfolio
names a group version that is not this deployment's), `group_version_taken` (409),
`group_record_malformed` (a group version's row, on save), `shared_malformed` (a
shared loss event's events or links are not the
rule's: the engine's own check), `shared_too_complex` (a chain counted more than 64
ways: recorded), `scenarios_over_limit`, `rate_out_of_range` (a member's rate
times its driver above the largest count mean, 1E9), `portfolio_record_malformed`,
`scenario_not_found`, `source_not_found`; step 7a's `values_over_budget` and
`events_over_limit`, step 6's `seed_malformed`, `policy_unrecognised`,
`time_over_budget` and `stored_row_unverified`, the parameter-set API's
`field_missing`, `field_unrecognised` and `field_malformed`, and money's
`currency_unknown` and `date_malformed`, each with its meaning.

### 33.9 Safety

**No transaction or lock is held during the draws** (the SAFETY RULE). Every read
of the selection is autocommit; the draws run outside any atomic block; the one
`atomic` block is the insert after them, and it only inserts. #158's probe is a test:
under the full request handler, where the draws start and where each scenario is
sampled, `connection.in_atomic_block` is False and the connection is in autocommit,
and a write made meanwhile is not held back
(`test_no_transaction_or_lock_is_held_during_the_draws`).

No route here is a stop, and none reads or writes anything a stop or the decision
reads: all three are in `safety.stops.NOT_STOPS` (the simulate and group routes:
"economics records, append-only; it starts and stops nothing"); the simulate route
and the group route's POST are in the write-route table of
`tests/test_every_write_route_keeps_the_decision_current.py` as writes that cannot
move the decision; all are classified sinks of the canary harness. The portfolio's
table has no account column, so removing an operator (a stop) never writes it; a
group version's author is nulled as a scenario's is. The service
and the route module import the engine only when a portfolio is simulated:
`test_django_and_the_urlconf_never_import_the_probabilistic_engine` finds
`engine.portfolio` unloaded after `django.setup()` and every URLconf, and
`test_a_broken_probabilistic_engine_never_takes_down_the_scan_stop` makes it
unimportable before Django loads. A broken portfolio module
(`tests/economics_broken_portfolio.py`) leaves its three routes unserved while every
other economics route resolves and the scan's Stop answers 202 and is saved
(`test_a_portfolio_fault_never_takes_down_a_stop`). The portfolio totals by the
report's rule, so a broken report leaves the portfolio's routes unserved too.

**The portfolio's draws run only in a free economics run slot** (the section-28
audit's S1, HIGH; section 32). The simulate route runs its draws in the request,
bounded by the one 120 s deadline, so `PortfolioSimulateView.post` carries
`@capacity.capped`, as step 6's and step 13's simulate routes do: the deployment is
looked up first (404, 403 for a viewer, before any slot is touched); then one of the
deployment's slots and one of the host's are taken WITHOUT WAITING, or the request is
answered at once, 503 `economics_capacity` with `Retry-After`, and nothing is drawn or
recorded; the slots are given back in a `finally`. The group routes and the report
run no Monte Carlo and take no slot. With every slot held, the scan's Stop is answered
202 and saved (`test_a_portfolio_at_capacity_is_refused_at_once_and_never_holds_a_stop`).
The portfolio adds no lock or wait of its own.

### 33.10 Decisions this step takes, which the owner may change

1. **Each scenario's latest result, never an older one in its place**, and only
   where `may_be_totalled` admits its report. Alternative: the latest result that
   verifies (an edited latest row would then silently bring back an older figure).
   Recommendation: keep.
2. **Correlation by a Gamma-mixed rate per group** (the decided MVP; the owner's
   decision, saved on review round 1): one common driver of mean 1 and variance `v`
   multiplies each member's annual rate. It also widens each member's own count (the
   mixed rate is over-dispersed), keeping its mean: about 65% of the P95's rise and
   60% of the expected shortfall's, in the reviewer's measure (section 33.3), is
   that over-dispersion, not co-movement. A group names two scenarios at least and
   applies to two included at least. Alternatives: a Gaussian or t copula on the
   members' annual losses (keeps each marginal exactly; section 33.11); a
   common-cause event added to the members. Recommendation: keep for the MVP; take a
   copula when a buyer's tail needs the marginals unchanged.
3. **A shared loss event is counted once per SIMULATED YEAR, at the largest of the
   joined scenarios' losses of it that year** (the lead's interim decision on review
   round 1, HIGH-1, saved for the owner). Every scenario keeps every one of its
   events, at its own frequency. The first draft counted it once per PORTFOLIO, in
   the scenario largest at base, and took it out of the others: a rare scenario with
   a marginally larger figure then hid a frequent one (the reviewer's repro: the
   mean fell from 501,573 to 5,089), and a narrow one hid a wide one's tail (a P95 at
   61% of an included scenario's own). The per-year count is at least every
   included scenario year by year and never falls when a scenario is added. It still
   counts more than one scenario's loss where scenarios draw one event at
   independent frequencies (five findings: the largest of five draws a year).
   Alternatives: re-build the shared event at step 5's larger loss of every effect,
   drawn at ONE frequency (which frequency is then a decision of its own); or the
   per-portfolio rule with the event chosen by its expected annual loss.
   Recommendation: keep the per-year rule until the owner decides.
4. **An event of hypothetical effects alone is linked to every event of its key in
   another scenario.** The first draft joined a key's hypothetical events to ONE
   observed event, where they added the most at base, so that they bridged nothing;
   under the per-year count a chain is counted at its largest set (#10), so nothing
   is gained by the restriction, and a choice among events would let an added
   scenario move it and lower the portfolio. Alternative: never link hypothetical
   effects across scenarios (risks counting one declared loss twice).
   Recommendation: keep.
5. **One normalisation factor per scenario**, its as-of date to the valuation date,
   applied to every draw. Alternative: a factor per draw with rate and index
   uncertainty (section 3, rule 6 keeps currency uncertainty out of the figures).
   Recommendation: keep.
6. **The expected shortfall at the severe percentile is the tail measure**, over the
   `ceil(n (1 - p))` largest years, and contributions to it are each scenario's mean
   over those years (the Euler allocation). Alternative: contributions to the
   severe-but-plausible percentile itself (its Euler allocation is the mean over the
   years AT that percentile, a handful of draws, far noisier). Recommendation: keep.
7. **The portfolio's mean is the sum of its scenarios' means**, exactly, checked
   against the mean of the per-draw totals to 1E-12. Alternative: report the mean of
   the totals and a residual beside the contributions. Recommendation: keep.
8. **A strength resting on an expert's estimate or no named source lowers the grade
   one step, once**, whatever its size. Alternative: weigh it by its effect on the
   tail. Recommendation: keep until calibration data exist.
9. **The retained line takes a scenario with no policy as retaining its gross**, and
   the headline is the retained cash where any scenario states a policy. Alternative:
   total the retained cash only where every scenario states a policy.
   Recommendation: keep.
10. **A chain is counted at its largest set of events no two of which are linked**:
    the most it can lose with no one loss counted twice, and at least each of its
    scenarios. Refused past 64 such sets (`shared_too_complex`). Alternative: step
    5's connected events counted at the largest scenario's loss of all of them; then
    a scenario that links two others' separate events would lower the portfolio.
    Recommendation: keep.
11. **A correlation group is an authored, versioned record a portfolio names by
    uuid** (the section-28 audit's T4), never a group stated in the request.
    Alternatives: name a key and take its latest version (the portfolio would then
    change under its caller); infer groups from SPINE. Recommendation: keep.
12. **A normalisation over a source whose licence is not `open` or `customer` is
    served with every raw value and every number made from them withheld** (the
    audit's T7), the provenance kept. Alternative: withhold only the observations'
    raw rates (the factor of a one-step conversion IS the rate, so it would leak).
    Recommendation: keep.

### 33.11 What is still not done

- **Copulas** (the owner's specification, line 205: "copulas or conditional
  simulation in later phases"), and dependence between severities: only frequencies
  move together, through a group's driver.
- **A customer figure two scenarios read** (one parameter-set variable) is drawn
  apart in each: scenarios in different groups are independent by the MVP's rule.
- **Groups are declared by an analyst**, authored and versioned (section 33.3), not
  inferred from SPINE (shared identity, provider, data store, business process,
  region: specification, section 24); the latest portfolio is served by default.
  `LossEvent.correlation_group` (step 4's column, which no writer sets) is not read.
- **No second person approves a group** (the section-28 audit's T4): a group's
  strength and membership are a sensitive change, and `SensitiveOverride`'s dual
  approval is not wired to a portfolio yet; the source type is the author's own
  statement. The record says who stated it and when.
- **No licence term or expiry**: a source's licence class is read (section 33.8),
  but no `licensed_until` is recorded or checked (the audit's T7).
- **No limit shared across scenarios**: insurance is each scenario's, per event
  occurrence; a yearly aggregate limit is section 25.10's open decision.
- **Market value is not aggregated**, and mutually exclusive scenarios (specification,
  line 787) and legal or contractual caps across scenarios (line 788) are not
  modelled.
- **No receipt and no card for a portfolio**: it is graded and reported, not signed.
- **The selection reads every current version's latest report** in the request,
  bounded by `MAX_SCENARIOS` and the one deadline, not paginated.

## 34. Continuous financial assurance (E6)

The owner's specification, section 25, and the roadmap's row 6 ("SPINE INVALIDATES /
SUPERSEDES, targeted recomputation"; exit: change event -> stale exposure -> minimal
refresh/retest -> new receipt). Section 27's "Change invalidation" row is the
acceptance test: a SPINE change marks ONLY the dependent scenarios stale, and the
unaffected stay current. A change to what an exposure run rests on -- a SPINE claim, a
system state, an asset, a finding, an observed effect, a parameter set, a feed source,
the engine release -- makes that run stale, says why everywhere it is read, and records
the refresh it owes; a refresh an analyst asks for rebuilds and re-runs only the
scenario named, and closes the obligation once the new run stands, with SPINE's
outcome for the financial claim.

| | |
|---|---|
| Code | `assurance/economics/continuous_service.py` (the map, the assessment, the check, the refresh's rebuild and closure); `ExposureDependencies`, `ExposureStaleness` and `ExposureRefresh` in `models.py`; the capture in `simulation_service.py`; the reads in `report.py`; three routes and the receipt route's headers in `report_api.py`; the stale exclusion and a stored portfolio's staleness in `portfolio.py` (E5); `manage.py check_financial_assurance` |
| Migration | `0073_exposure_assurance.py`: three new tables and one constraint on the scenario table (`uq_econ_scenario_one_successor`: one successor per version, section 34.4); no existing column changed. Numbered behind #165's `0071_financial_source_records.py` and #162's `0072_portfolio_results.py` (E5), both merged; it depends on 0072 |
| Tests | `tests/test_economics_continuous_assurance.py`; the route tables (`tests/test_economics_scenario_records.py`, `tests/test_economics_run_cap.py`, `tests/test_every_write_route_keeps_the_decision_current.py`, `tests/test_no_planted_secret_leaves_through_a_sink.py`) and the import tests (`tests/test_economics_engine.py`, `tests/test_economics_simulation.py`) extended to them; `tests/test_economics_portfolio.py`'s fixture records each scenario's asset and finding in one scan before the first run (an asset added later moves SPINE's access inputs, so a run made before it would read stale) |

### 34.1 The dependency map

Every completed exposure run records what it depends on (`ExposureDependencies`, schema
`mythos.economics.exposure-dependencies/v1`, one per run, append-only, no account
column, going with its deployment). `simulation_service.simulate_scenario` reads it
(`continuous_service.capture`) BEFORE the run, so a change during the run reads as a
change, and records it once the run is inserted (a row that is not the map of its own
completed run is `dependencies_record_malformed`); a map that cannot be read or recorded
never fails the run, which then reads stale (`dependencies_unrecorded`). A residual run
under a remediation option is never exposure and has none; nor has a refused run.

| Part | What is recorded |
|---|---|
| `claim_types` | the SPINE claim types the scenario's templates rest on (`continuous_service.TEMPLATE_CLAIMS`; every type for a template it does not list, or a version with no effect) |
| `claims` | for each of those types, each current claim: its identity, version, status, input and system fingerprints, the policy it was judged under, and whether a retest of it is open |
| `inputs`, `policy` | the input fingerprint of each bound type (`assurance.fingerprint.claim_input_fingerprints`) and the assurance policy in force when the run was made: compared per type, claim or no claim (section 34.2) |
| `build_system_fingerprint` | the system fingerprint the build recorded, kept as its record (choice 2) |
| `route_bound` | whether the run rests on what serves: a template bound to `ai_bom` (the model's composition), or an effect on a serving asset (`assurance.served_route.serves_inference`: a model or a gateway) |
| `route` | the deployment's served route now (`served_route.serving_route_now`, the route every chain outcome is read against) and each serving asset's route fingerprint (`served_route.route_fingerprint`: its provider, model, revision, fallback model, quantization, adapter, inference engine, tokenizer, system template, tool schema, region and the rest of `served_route.ROUTE_FIELDS`) |
| `unclaimed` | for each in-graph asset holding any, the digest of the salient configuration SPINE's system fingerprint carries and no claim family reads (`continuous_service.UNCLAIMED_KEYS`: `generation_config`, `prompt_config`, `region`, `system_prompt`, `temperature`) |
| `assets` | each effect's asset: the digest of its stable descriptor (`assurance.fingerprint`'s, salient configuration included) and whether it is in the graph |
| `findings` | each enabling finding's status and severity, whether its evidence had expired by SPINE's own ageing (`assurance.change.is_stale`: not re-observed within `EVIDENCE_TTL_DAYS`, 90), and whether the deployment's latest scan no longer reported it (`assurance.change.change_status`, `cleared`) |
| `observed_effects` | each observed effect's row: its status, the evidence digest, and SPINE's reading of the route it was taken against (`assurance.workflow_chains.route_of`: `current`, `moved` or `unrecorded`) |
| `parameter_set` | the set key, version and content digest the build read |
| `as_of`, `sources` | the run's as-of date, and for each feed source a figure cites (section 29.5), the version a run of the deployment reads at that date and its state |
| `normalization_sources` | for a run that reads a figure its build normalized (section 36), every FX and cost-index source version those normalizations read, with the run's as-of date; no other run has the part |
| `release` | the engine release: the run's engine versions and limits (every one but the formulas, which a scenario names by version and which never change), the sensitivity method, the grade and the card (`validity_service.release_record`), and its digest |

`TEMPLATE_CLAIMS`, the binding of a template's loss to the SPINE claims it follows from:

| Template | Claim types |
|---|---|
| `payment_agent_misuse` | `ai_bom`, `effective_access` |
| `cross_customer_data_exposure` | `data_boundary`, `effective_access` |
| `customer_service_ai_misstatement` | `ai_bom` |
| `fraud_aml_workflow_failure` | `ai_bom`, `effective_access` |
| `agent_approval_bypass` | `ai_bom`, `effective_access` |
| `third_party_provider_outage` | `ai_bom`, `data_boundary` |

### 34.2 Change makes stale

`continuous_service.assess(result)` compares a completed exposure run's map with what
holds now, and adds every reason a check recorded for it (section 34.3). Each moved
dependency is one reason, with the code, the dependency (`claim:<type>`,
`inputs:<type>`, `policy`, `route`, `system:unclaimed`, `asset:<uuid>`,
`finding:<uuid>`, `observed_effect:<uuid>`, `parameter_set:<key>`, `source:<key>`,
`release`, `scenario:<uuid>`, `dependencies`),
what it was, what it is, in words, and for a parameter set or a release what changed.
A run with no reason is current; a reason only another scenario's dependency gives
leaves this one current. Reads only, holds no transaction, and never raises: a fault
reading what holds now is a reason (`dependencies_unverifiable`), never a pass.

| Code | When |
|---|---|
| `dependencies_unrecorded` | no map was recorded with the run (made before E6, or its map could not be read) |
| `dependencies_unverifiable` | what the run rests on, or its obligations, could not be read now |
| `claim_superseded` | SPINE superseded or closed the claim version the run was bound to |
| `claim_invalidated` | the claim is STALE, or a retest of it is open -- now, or when the run was made |
| `claim_status_moved` | the claim's status moved (a person contradicted or revoked it, the evidence audit held it) |
| `claim_established` | SPINE established a claim of a bound type after the run |
| `fingerprint_moved` | the state a bound claim type rests on moved: for a claim held, by SPINE's own predicate (`assurance.fingerprint.claim_state_moved`, the one its invalidation acts on) before SPINE's check has run; and, claim or no claim, the type's input fingerprint is not the one recorded with the run (`inputs:<type>`); the assurance policy in force is not the one recorded (`policy`); or, for a run resting on what serves, the configuration no claim reads moved on an asset (`system:unclaimed`, naming the assets) |
| `route_moved` | for a run resting on what serves, the served route moved (`route`, naming the serving assets): a model, its revision, its fallback, its quantization, its system template, its region or another route field changed; no claim reads the route, and SPINE reads a chain outcome taken against another route as off-route |
| `asset_changed` | an effect's asset changed, left the graph or is gone |
| `finding_changed` | an enabling finding's status or severity moved, or it is gone; its evidence expired by SPINE's ageing (now, or when the run was made: a retest is due before it is read as current); or the deployment's latest scan no longer reports it (`cleared`: the absence of a signal, never a fix), or reports it again |
| `evidence_changed` | an observed effect no longer holds the status or the evidence it held, or it was taken against a route that does not serve now, or did not when the run was made (SPINE's `OFF_ROUTE`: not evidence about what serves) |
| `parameter_set_superseded` | a newer version of the set the build read is current (the reason names the variables that differ, or says none does) |
| `contract_terms_changed` | an insurance or contract term of that set (an `insurance_` variable or the exclusions) changed in the current version |
| `source_superseded` | a feed source a figure cites would now be read at another version on the run's as-of date; or a source version a normalized figure was read from (section 36.8) would: a newer usable FX or index version, or none a run may use |
| `source_stale` | that source is stale, blocked or missing as of the day the run is read (section 29.5) |
| `release_changed` | the engine release moved since the run (the reason names which part) |
| `release_unverifiable` | the release could not be read now, or was not when the run was made |
| `scenario_superseded` | a later version of the scenario supersedes the run's |

**Stale is never silent.** Where a stale run is read, it says so and why, and a stale
run is never totalled as current:

- the report (`results/`): where no other reason excludes the run, `banner` is
  `report.STALE_BANNER` ("Stale: a dependency changed since this run; not current until
  it is refreshed"), `excluded_from_totals` is true and `banner_reason` names every
  reason (`stale: <code> (<dependency>), ...`); where another reason excludes it too (no
  card, Unknown), `banner` stays `report.UNKNOWN_BANNER` and `banner_reason` names both
  (`<reason>; stale: ...`), so no read is silent that a run is stale; `unknowns` lists
  each reason as
  `{"kind": "stale", ...}`. The schema stays `mythos.economics.report/v2`: these keys
  are v2's own. `report.may_be_totalled` refuses it (its `excluded_from_totals`), and
  `report.stands` still reads the run as the sound account it is;
- the events route and the scenario list apply the same rule (`report.standing`), and
  each list entry carries `freshness` (the state and each reason's code and dependency);
- the scenario document's `validity.simulations[]` carry `freshness`;
- `GET .../scenarios/<scenario uuid>/freshness/` serves one run's freshness in full: its
  map, its reasons, its obligations, what superseded it, and what a refresh must
  refresh now; `GET .../economics/assurance/` every current version's latest exposure
  run and every open obligation;
- the receipt route serves the signed bytes unchanged and says the run's freshness
  beside them: `X-Exposure-Freshness` (`current` or `stale`),
  `X-Exposure-Stale-Reasons`, `X-Exposure-Superseded-By-Run` and
  `X-Exposure-Superseded-By-Receipt`. A stale run's receipt still verifies
  (`receipt_service.verify_stored_receipt`): nothing it signed was changed;
- the ROI route reads the current run's report through `may_be_totalled`, so a stale
  current run is its banner reason;
- a portfolio (E5, section 33) never totals a stale member: one being totalled leaves
  it out as `stale` (`portfolio.EXCLUSIONS`), its report's `banner_reason` naming the
  reasons; and a stored portfolio whose member has gone stale since reads stale
  (`report.STALE_BANNER`, `excluded_from_totals`, a `banner_reason` naming each stale
  member through `continuous_service.portfolio_exclusion`), its row unchanged.

### 34.3 The refresh obligation

`continuous_service.check(deployment)` -- `POST .../economics/assurance/` (an admin or
an analyst) and `manage.py check_financial_assurance [--deployment <uuid>]`, which an
operator runs after a deploy, or on a schedule the owner sets (nothing in this repository
runs it, choice 15: a release change is detected on every read regardless, and the check
records it with the refresh it owes) -- reads each current exposure run
(each scenario version no other supersedes, its latest exposure run, completed) and
records each stale one as an `ExposureStaleness`: the run, its reasons and their digest,
and the refresh it owes (`refresh`): the scenario, the action, the parameters, sources,
claims, assets, findings and observed effects that moved, whether the release did, and
whether it waits on SPINE (`awaits_spine`: a technical reason). A row with no reason, a
reason no code names, or a digest that is not its reasons' is
`staleness_record_malformed`. Once per set of reasons
(`uq_econ_staleness_reasons`); a re-run records nothing new. A fault reading what holds
now (`dependencies_unverifiable`) reads stale and is never recorded: a recorded
staleness never lifts, and a transient fault is not a change. Recorded, a run stays stale
whatever its dependencies do later -- a release moved back, a claim re-derived -- until
a refresh supersedes it: an open obligation is closed by a refresh that stands, never by
its cause going away. **No recompute here**: the check runs no Monte Carlo and imports
nothing that does, takes no run slot, holds no transaction while it reads, and inserts
each row in a short transaction of its own; SPINE's own `check-invalidations` route is
unchanged and recomputes nothing economic.

### 34.4 The refresh

`POST .../economics/scenarios/<scenario uuid>/refresh/` (`deployment-economics-scenario-refresh`),
an admin or an analyst, `{"seed": ..., "policy": ..., "receipt": <bool>, "as_of":
"YYYY-MM-DD"}` (a simulate request's fields, and the date to rebuild at, today UTC by
default and never later): the ONLY way a stale run is recomputed, and only when asked.
It is a Monte Carlo route, `@capacity.capped`, under one 120 s deadline (section 32).

1. `continuous_service.prepare_refresh`, by the version's state:
   - another version supersedes it: `scenario_superseded` (409), naming the latest
     version of its line (`continuous_service.latest_of`), which holds the line's open
     obligations, and how many: refresh that one;
   - its latest exposure run is stale: the run is recorded stale (if it is not yet),
     and the version is rebuilt and run (`mode` `refresh`, steps 2 to 4);
   - it has no completed exposure run (none, or a refused one) and an obligation of its
     line is open: it is rebuilt and run, so a refused run is never a dead end (a
     parameter-set version the engine accepts may since have been recorded);
   - its latest run is current and an obligation of its line is open (a refresh whose
     deadline ran out before its card or receipt was issued, or whose new run did not
     stand): `mode` `close` -- nothing is built and nothing is run; the missing card,
     charts and, where asked, receipt are issued, and the obligations close once the
     run stands (step 4);
   - otherwise: `exposure_current` (409) for a current run, `nothing_to_refresh` (409)
     for none. Nothing is run.
2. The version is rebuilt (`builder.build`, section 24) from what its build recorded --
   the same effects, attributes and findings, and the stored normalization policy it
   named (section 36.8) -- with the parameter set's CURRENT version
   and the as-of date, superseding it; the builder resolves every reference again (an
   observed effect no longer in force is refused) and records the deployment's system
   fingerprint now. A version the builder did not build is `refresh_not_rebuildable`
   (400). The same inputs return the version already built. **One successor per
   version**: `FinancialScenario.check_new` refuses a second version superseding one
   (`duplicate_id`), and the database holds the line where two writes race past that
   check (`uq_econ_scenario_one_successor`); a refresh that loses the race builds and
   runs nothing and is `scenario_superseded` (409), naming the version that won.
3. Only that version is run (`simulate_scenario`, which records the new run's map), its
   Validity Card and chart series issued and, where asked, its receipt signed. A run
   that is the stale run's own (same inputs and seed) is `refresh_same_run` (409). Where
   the deadline runs out after the run is recorded, the answer is 503
   `time_over_budget`, naming the version it rebuilt: a refresh of THAT version issues
   what is missing and closes the obligations once the run stands, and nothing is run
   again (the stale version's own refresh is `scenario_superseded`, naming it). A new
   run that is refused leaves the obligations open and says to record a parameter-set
   version the engine accepts, then refresh the rebuilt version.
4. `continuous_service.close_obligations`: every open obligation of the new run's
   version and of each version it supersedes closes ONLY once the new run STANDS -- its
   report may be totalled (completed, every stored row verified, graded A to D, and
   current itself). A run that rests on a claim SPINE has not yet re-assessed is stale
   from birth (`claim_invalidated`), so a refresh made while a retest is open closes
   nothing: the response names the obligations left open and why.

Each closure is an `ExposureRefresh` (append-only, one per obligation; it names the
person who asked as a scenario names its author; its new run is of the stale run's
version or one superseding it, `refresh_record_malformed` otherwise): the stale run, the
new run, its card and its receipt (or none), and SPINE's outcome for the financial claim
with what SPINE says of each claim type the new run rests on:

| Outcome | When |
|---|---|
| `restored` | a technical reason, and every claim the new run rests on is a pass (verified, supported, partially verified) |
| `contradicted` | a technical reason, and a claim it rests on is contradicted |
| `unknown` | a technical reason, and a claim it rests on is neither (unknown, draft, revoked) or there is none |
| `superseded` | nothing technical moved (a parameter set, a source, the release): the new figures supersede the stale ones |

Nothing is rewritten: the stale run, its card and its receipt stay as recorded and
still verify; the closure is what says a later run (and receipt) supersedes them.

### 34.5 The routes

| Method and path | Name | Does |
|---|---|---|
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/freshness/` | `deployment-economics-scenario-freshness` | one run's freshness in full (`?simulation=<uuid>`, else the version's latest exposure run) |
| `GET`, `POST deployments/<uuid>/economics/assurance/` | `deployment-economics-assurance` | the deployment's exposure, current or stale, and its open obligations; the check (admin or analyst) |
| `POST deployments/<uuid>/economics/scenarios/<scenario uuid>/refresh/` | `deployment-economics-scenario-refresh` | the refresh (section 34.4); its answer carries `mode` (`refresh` or `close`) |

Step 6's conventions: a signed-in account, a deployment the caller cannot see is 404,
every role reads, only an admin or an analyst writes (403), strict JSON of at most 64
KiB, a strict query, `Cache-Control: no-store`, and 503 while the currency table cannot
be read. The reads write nothing and give the same bytes fired twice.

### 34.6 Safety

None of the three routes is a stop: each is in `safety.stops.NOT_STOPS`, the refresh as
a run that takes a slot, and the check and the reads as economics records that start
and stop nothing. Nothing here is on a stop path: stale marking is a read, done by the
reads themselves and by the check, never by a write of SPINE's -- no signal, no hook in
`check_invalidations` or `derive_claims`, so no stop's write does any of it. The check
reads with no transaction held and writes only economics rows, each in a short
transaction: a scan's Stop sent while a check of many stale runs is held open mid-way is
answered (202) and saved within the stop tripwire's bound
(`test_a_stop_is_answered_in_its_bound_while_a_large_check_is_held_open`). The refresh
takes a run slot like every Monte Carlo route. `continuous_service` is imported only
inside functions and views; nothing Django loads at start imports it.

### 34.7 What is still not done

- **A stale portfolio is not re-totalled by itself**: it reads stale until someone
  totals the portfolio again (after refreshing the stale scenario); nothing records a
  portfolio obligation.
- **A pre-E6 run reads stale** (`dependencies_unrecorded`) until it is refreshed: no map
  is backfilled. **Owner note:** at the deploy, every exposure run recorded before it
  goes stale at once and is excluded from every total, portfolio and ROI until it is
  refreshed: plan a bulk refresh (each scenario's refresh route, one run slot at a
  time) for the deploy, or accept the gap (choice 6).
- **A downloaded receipt says nothing of freshness.** It is a signed point-in-time
  attestation: it signs `generated_at`, the build's system fingerprint, the card and the
  sources, and no freshness and no successor; the receipt route says freshness only in
  headers, which a downloaded copy, or a proxy or tool that drops headers, does not
  carry. **Owner note:** whoever relies on a financial receipt checks its freshness at
  the issuer (the receipt route's `X-Exposure-*` headers, or the freshness route) or
  holds it to a maximum age on its signed `generated_at`, as
  `tools/verify_receipt.py --max-age` does for SPINE's receipts; and a later receipt
  schema (mythos-core's next) signs the id of the receipt it supersedes, so a holder of
  the new one can show the old one is superseded (choice 13).
- **Claims are bound by template**, not by an analyst: no route binds a scenario to a
  claim of its own choosing.
- **Observed effects are compared by their rows** (status, evidence digest and route
  reading); their signatures are verified again when a refresh rebuilds the version,
  not on every read.
- **The card and the receipt keep the build's system fingerprint**: a refresh records
  the deployment's now in the rebuilt version, and its new card and receipt bind it.

### Choices for the owner

Where the specification leaves a choice open this step takes the conservative one
(more stale, never less); each may be changed.

1. **Claims are bound by template** (`TEMPLATE_CLAIMS`): a template's loss rests on the
   claim types whose falsification could change how likely or how large it is, two for
   most. Alternatives: every claim type for every scenario (no scenario could stay
   current through any SPINE change, failing section 27's row); an analyst's explicit
   binding. Recommendation: keep, and add the explicit binding when a buyer asks.
2. **Technical staleness follows SPINE's determination, and what no claim reads is
   followed on its own.** Compared, for a run: each bound claim (superseded,
   invalidated, its status moved, established, or drifted by SPINE's own predicate
   before its check runs); each bound type's input fingerprint and the assurance
   policy, against those recorded with the run, claim or no claim (`inputs:<type>`,
   `policy`); for a run resting on what serves (a template bound to `ai_bom`, or an
   effect on a serving asset), the served route of each serving asset (`route_moved`)
   and the configuration no claim reads on each in-graph asset (`fingerprint_moved`,
   `system:unclaimed`); each effect's asset; each enabling finding (status, severity,
   SPINE's evidence ageing and change state); and each observed effect (status,
   evidence, and the route it was taken against). Not compared: the deployment-wide
   system fingerprint as one value. It moves with any change anywhere in the deployment
   and would stale every scenario, failing section 27's row; it stays on the card as the
   build's record. So a model's fallback, quantization, revision, prompt or temperature
   change stales the runs resting on the model, by its own reason, and leaves a
   scenario resting on neither current. Alternative: compare the build's system
   fingerprint with the current one for every run (every scenario stale on any change).
   Recommendation: keep.
3. **A run made while a bound claim is stale, or has a retest open, is stale from
   birth**, so its obligation stays open until SPINE restores, contradicts or leaves the
   claim Unknown. Recommendation: keep.
4. **A feed source's freshness is read on the day the run is read** (UTC), not only on
   the run's as-of date as the card grades it: a run whose data have aged past their SLA
   is stale until it is refreshed with newer data. Alternative: the as-of date only.
5. **Any new version of the parameter set stales the run**, even one whose figures do
   not differ (the reason says so). Alternative: compare the content digest.
6. **A run with no map is stale** (`dependencies_unrecorded`), so every run recorded
   before E6 reads stale after the deploy until refreshed, and is excluded from every
   total, portfolio and ROI until then: plan a bulk refresh for the deploy (section
   34.7). Alternative: rebuild a map from the card's `issued` section.
7. **A recorded staleness never lifts by itself**: only a refresh that stands closes it,
   even where the dependency moves back.
8. **The refresh always rebuilds** from the parameter set's current version, as of the
   refresh date, superseding the version. Alternative: re-run the same version with a new
   seed where only a source or the release moved.
9. **An obligation closes only when the new run may be totalled** (completed, verified,
   graded A to D, current): a refresh graded Unknown leaves it open.
10. **SPINE's outcome** is computed from the claims the new run rests on, as in 34.4;
    `superseded` where nothing technical moved.
11. **The engine release** compared is the run's versions and limits but the formulas,
    the analysis, the grade and the card: a release change stales every run made under
    the old one, detected on every read and recorded by the check an operator runs
    after the deploy (choice 15).
12. **The report keeps schema v2**: stale is said in v2's own keys (`banner`,
    `banner_reason`, `excluded_from_totals`, `unknowns`), and the events route keeps its
    keys; a `freshness` key would be a v3. The list, the document and the freshness route
    carry `freshness`.
13. **The receipt route says freshness in headers**, never in the signed body: a
    receipt is a signed point-in-time attestation. A downloaded copy says nothing of
    freshness, so whoever relies on one checks the issuer's route or holds it to a
    maximum age (section 34.7); a later receipt schema signs the id of the receipt it
    supersedes. Alternative: a v2 receipt with freshness fields now.
14. **The staleness names no account**: the machine finds a run stale, as SPINE's own
    invalidation does; the refresh names who asked.
15. **Wiring the check into the deploy**: nothing in this repository runs
    `check_financial_assurance`. An operator runs it after a deploy, or on a schedule
    the owner sets. A release change is detected on every read regardless (choice 11),
    so what waits on the operator is only the recording of the obligations.
    Alternatives: a deploy step, once this repository has a deploy pipeline; a periodic
    job. Recommendation: a deploy step that runs it once the release is live.
16. **One successor per version** (`uq_econ_scenario_one_successor`, with
    `FinancialScenario.check_new`): a second version superseding one is refused, from
    the build route as from a refresh, so no scenario forks and no loss is counted
    twice. A database that already holds a fork refuses the migration until the owner
    settles it. Alternative: lock the version (`select_for_update`) during the build.
    Recommendation: keep: the constraint holds across processes and hosts.
17. **An enabling finding's evidence ageing and change state stale a run** (SPINE's
    `EVIDENCE_TTL_DAYS`, and `cleared`), as a feed source's freshness does (choice 4).
    Alternative: its status and severity only.
18. **A refresh can always finish** (`mode` `close`): where a refresh's new run is
    recorded and its card or receipt is not, or the new run does not stand, a refresh of
    the rebuilt version issues what is missing and closes once the run stands, running
    nothing again; a version whose only run was refused is rebuilt and run again.
    Alternative: always re-run.
19. **A transient read fault is never recorded**: it reads stale on every read while it
    lasts (`dependencies_unverifiable`), and the check records no obligation for it.
    Alternative: record it, as an obligation only a refresh closes.

## 35. Section 28 hardening: receipts bound to their rows, trust earned, a review before a receipt

The remaining MEDIUM findings of the audit of section 28's threat model (13 Oct
2026): T5 (the audit's probe T4a), T2a and T2c, T9a with T1/T4's in-force overrides,
and T9b. Done elsewhere: S1 (section 32), T7 and T4's correlation groups (section
33), T8 (#164). Not here: T6 (an owner question: the dashboard's read credential) and
T10 (an owner key: a signer-only engine credential). The migrations are
`assurance/0074_section_28_hardening`, `assurance/0075_section_28_row_macs` and
`accounts/0002_role_grants`.

Review round 1 of #169 then made the override revoke a STOP (H1, section 35.5 and
35.7), bound the result and card rows by a MAC under a key the database never holds
(M1, section 35.9), read the whole chain of grants (M2, section 35.6), counted the
parameter-set author as an author (M3, section 35.4), anchored the override gate
(M4, section 35.5), refused a blanked observations digest (M5, section 35.3), and
made an approval count only while its reviewer still holds the role (L1, section
35.4).

### 35.1 The stored report is bound to its receipt (T5)

The audit rewrote, past the ORM, a result's record (its gross P50) with its digest
recomputed, and the card's reproduction with the card's digest: the report served it
as `integrity.verified: true`, and `report.may_be_totalled` admitted it. The receipt
was signed over the true figures, but no served path read it.

Now, where a receipt is recorded for a result, `report.stored_row_failures` runs a
ninth check, `receipt_binding` (`report.receipt_binds`): plain hashing and
comparison, no keyring and no engine. The stored document is exactly the payload its
envelope carries; it names the result's scenario and tenant and the card, by the
digest the card's row records (and the card's document gives that digest, the
`card_digest` check); its seed, draws and parameter-set digest are the result's; and
its six figures are the result's record's at the currency's minor unit
(`receipt_service.receipt_figures`). The card's reproduction names the result digest
the record gives, so the signed document binds the record through the card as well
as by its figures. A failure is served as every failed check is (section 27.5):
`stored_row_unverified`, no figure, the card counted as no card, the banner and
`excluded_from_totals: true`. The same rule is read everywhere a result is served,
carded or receipted:

| Where | What a broken binding does |
|---|---|
| the report (`results/`), the scenario list, the events route's standing, a portfolio's member re-check | `stored_row_unverified`, never a number; `may_be_totalled` refuses it |
| `report.verified_grade` (the scenario document, the simulate response) | no grade |
| `validity_service.issue_card` | the card recorded is not returned (`stored_row_unverified`); a NEW card is never made from a record that no longer gives its digest |
| `receipt_service.issue_receipt` | a recorded receipt is returned only where it verifies (as before); a new one is never signed over rows that fail a check (`stored_row_unverified`) |

The signature itself is checked by `receipt_service.verify_stored_receipt`, as before;
every tamper it refused it still refuses. What plain hashing cannot see -- a record
rewritten with its digest before its card is issued, a record and card rewritten
together before any receipt, or both rewritten after a receipt together with the
receipt row's document and payload -- the row MACs catch (section 35.9): checks
`result_mac` and `card_mac`, served, carded and receipted exactly as every other
check. A card is made from the run's own re-drawn outcomes (section 26), so its draws
are checked; its summary figures are the record's.

### 35.2 A snapshot file earns no trust it states (T2a)

`snapshots.register_snapshot` read the licence class and trust tier from the file
itself, which nothing signs: a crafted file stating `licensed` and `licensed_vendor`
was production-usable, and a run read its EUR/USD of 0.01. Now
(`snapshots.registered_terms`) a file that is not synthetic is registered at the
licence class of its source key's line in the feed registry (step 10's and step
11's; `unreviewed` for a key they do not hold) and at trust tier `unverified`,
whatever it states, as a live feed's fetched versions always were. Licence then comes
only from the reviewed registry, and trust only from an admin's raise (section 6.1).
A file stating `authoritative` is still refused (`second_person_required`). A
synthetic file keeps the licence it states: it is never used by a production run
(`synthetic_source`) and never trusted above `unverified`.

### 35.3 A rewritten observation row demotes its version (T2c)

An `FXObservation` or `CostIndexObservation` row rewritten past the ORM was served
under its version's original snapshot hash. Now each row records `row_digest`, the
digest of its own stored fields (the rate or value at its column's places, the
instant in UTC), written on save; and each source version records
`observations_digest`, the digest of the sorted row digests of the snapshot it was
registered with (`models.observation_rows_digest`), which a raise copies. On every
read -- `snapshots.fx_book`, `snapshots.index_book`, the production gate
(`FinancialSource.production_use_refusal`, `check_usable_for_production`) and a feed's
`used_version` -- `models.observation_rows_refusal` recomputes them over the rows the
version reads (its own, or a raised version's holder's): a row rewritten, added or
removed, or a row's digest rewritten with it, is `snapshot_rows_mismatch`, and the
version is DEMOTED: refused for production with that code, and passed over by
`used_version`. The demotion is read from the rows, never stored, so nothing can
refuse or hold it back. A version written directly (not by the loader) records no
`observations_digest`; its rows are still each checked. The migration gives the rows
and versions already stored their digests from the rows as they stand.

An empty `observations_digest` records nothing only for a version that holds no rows
(review round 1 of #169, M5): every version that holds rows was registered with its
digest, and migration 0074 gave each one stored before it its own, so a version (or
the holder it reads) that holds rows with its digest BLANKED is
`snapshot_rows_mismatch` too -- blanking it no longer switches the set check off. A
whole version rewritten past the ORM with every row digest and the version's digest
recomputed is out of scope here (section 35.8): the row key of section 35.9 is what
would cover it, later.

### 35.4 A review before a receipt (T9a)

The specification asks for "human review before external delivery", and nothing
gated on the review a scenario version records (the audit's T8a: one analyst went
from rows to a signed receipt over a `draft` card). Now `receipt_service.issue_receipt`
refuses `scenario_not_reviewed` unless the LATEST review of the run's scenario
version (`review_service.latest_review`) is an approval that counts
(`models.approval_standing`), read from the rows when the receipt is asked for:
`approved`, by a person who

- authored no version of the scenario, and recorded none of the customer
  parameter-set versions its figures rest on (review round 1 of #169, M3,
  `models.input_authors`): the version its build reads and every earlier version of
  the same set recorded after that version's anchor (section 35.5; every earlier one
  where there is none). Whoever wrote the inputs is an author of everything built on
  them: they neither review it (`author_reviews_own_scenario`, at the route and at
  the gate) nor approve an override of it (`author_approves_own_change`, section
  35.5); and
- still holds the role, read from the account's row now (L1): an approval by a
  reviewer since demoted below analyst, deactivated or removed no longer counts, and
  the version is reviewed again. A read, on no stop path: a demotion or a
  deactivation is never refused or delayed by it.

The check runs
before the card's analysis, and before anything is signed or recorded; the run, its
card and its series are recorded as before, and the same simulate request sent again
after the review issues the receipt.

The gate is ON by default. The owner has not decided whether a production receipt
needs a review; the lead recommends it does. It is switched only by the environment
variable `ATHENA_ECONOMICS_RECEIPT_REVIEW`, read in code (`review_service.review_gate`)
and in no settings module: `off`, exactly, turns it off; `required`, unset, or any
other value keeps it on. It applies to every receipt, a `dev` or `staging`
deployment's included: a receipt carries the same signature and states no
environment.

The routes a client calls (each answered `no-store`; access as section 27's: a
deployment the caller cannot see is 404, and only an admin or an analyst writes):

| Route | Name | What it does |
|---|---|---|
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/reviews/` | `deployment-economics-scenario-reviews` | the version's reviews, its review status, and `receipt_gate`: `review` (`required` or `off`), `review_refusal`, `override_refusal`, the `sensitive_changes` with whether an override in force names each, and `satisfied` |
| `POST` the same, `{"verdict": "approved" \| "returned", "note": "..."}` | | a review by the signed-in admin or analyst: 201 with the review and the gate. 403 `author_reviews_own_scenario` (an author of any version, or of the parameter-set versions it rests on), 403 `approver_role_not_independent` (an approval from someone an author promoted, anywhere up the chain of grants, who promoted themselves, or who was promoted after the version was recorded; section 35.6), 403 for a viewer, 400 for any other verdict or field |
| `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/overrides/` | `deployment-economics-scenario-overrides` | the gate, and every override of the version with its approvals, revocations, `expires_at`, `in_force` and `not_in_force_because` |
| `POST` the same, `{"subject": "...", "reason": "..."}` | | an override request (pending): 201 |
| `POST deployments/<uuid>/economics/overrides/<override uuid>/approve/`, no body or `{}` | `deployment-economics-override-approve` | one approval: 200. 403 `requester_approves_own_override`, `approver_already_approved`, `author_approves_own_change`, `approver_role_not_independent`; 409 `override_revoked`, `override_expired` |
| `POST deployments/<uuid>/economics/overrides/<override uuid>/revoke/`, any body: none, `{}`, `{"reason": "..."}`, `{"note": "..."}`, JSON or a form | `deployment-economics-override-revoke` | a revocation, a STOP whatever its body (section 35.7): 200 with the override (`in_force: false`) and the revocation. No body is refused; only a viewer (403) and an override the caller cannot see on that deployment (404) are |

A program that asks for receipts from outside therefore holds a SECOND admin or analyst account (the
reviewer) that: authored no version of the scenario; recorded none of the
parameter-set versions it is built on (the AUTHOR account records them, and builds);
held its role before the version was recorded; and was not promoted by the author,
by anyone the author promoted, or by itself. After the build, and after EVERY
rebuild (a refresh, section 34), it posts `{"verdict": "approved"}` to the version's
`reviews/` with the reviewer account; then it asks for the receipt. The review is
recorded once per version: a new version (a new build, or one that supersedes it)
is reviewed again. The service must hold the row key (section 35.9), or no receipt
is signed (`row_key_unavailable`). And a drive refreshes as the AUTHOR account, never
the reviewer: whoever refreshes becomes an author of the rebuilt version, and a
reviewer who refreshed could no longer review it.

**A refresh (section 34) and the gates.** A refresh rebuilds a stale version into a
NEW one, which nobody has reviewed yet: a receipt asked for in the same request is
refused (`scenario_not_reviewed`, or `material_change_unapproved` where the new
parameter-set version moved materially), and the obligations it would close stay
open, with `why_open` saying so, so the receipt that supersedes the old one is the
one they close with. Once a colleague approves the rebuilt version (and an override
in force names each material change), the same refresh of the REBUILT version
(section 34's `close` mode) issues the receipt and closes the obligations, running
nothing again. A refresh that asks for no receipt closes them as before.

### 35.5 An override counts only while it is in force (T1/T4)

`SensitiveOverride` and its two-approver rule existed with no caller (the audit's
T3c): one analyst cut a version's transactions and value 1000-fold (T1b) or the
frequency prior four-fold (T3a), and the receipt signed it. Now:

- **What is sensitive** (`review_service.sensitive_changes`): between the customer
  parameter-set version the run's build names and its ANCHOR, a variable added or
  removed; its unit or currency changed; its low, base or high moved by a factor of 2
  (`review_service.MATERIAL_FACTOR`) or more either way, to or from zero, or across
  zero; its stated distribution changed in kind, or a parameter of it moved by that
  factor; or the set's insurance exclusions changed. Each is named by an override
  subject, `parameter-set:<set_key>:v<n>:<variable>` (the build's version), and its
  change names the version it was measured against.
- **The anchor** (review round 1 of #169, M4; `models.parameter_set_anchor`). THE
  LEAD'S INTERIM DEFAULT, REVERSIBLE: the owner may change it (section 35.10). A
  version that PASSED an approved non-author review is one with a scenario version
  built on it whose latest review is an approval that counts (section 35.4) by a
  person who authored neither that scenario nor that parameter-set version. The
  build's version is measured against its set's ANCHOR: the most recently recorded
  version of the same set, recorded before it, that passed one. So stepwise cuts
  accumulate against it (18000, 9500, 5000, 2700, 1400 transactions a day: each step
  under 2x, 13x against the anchor) until a review passes one of them. A set with no
  anchor of its own -- a new set, or one no review has passed -- is measured against
  the version before it of the same set (as before) AND, on the variables both state,
  against the deployment's anchor: the most recently recorded version of ANY set that
  passed a review. So a new set stating 18 transactions a day is measured against the
  18000 a review passed in another set. A first version with no anchor anywhere has
  nothing to compare. Where a deployment holds sets for different scenarios with
  different variables (payments and operations), each is measured against its own
  set's anchor, and a new set's variables that no reviewed set states, and its
  exclusions, are measured against nothing (section 35.8).
- **The gate**: `issue_receipt` refuses `material_change_unapproved` (after the
  review gate, before the card's analysis) unless an override IN FORCE on the run's
  scenario version names each change's subject exactly.
- **In force** (`governance.override_in_force_refusal`, read from the rows at the
  moment it is asked, never stored): two approvals from two different people, neither
  the requester nor an author of the change -- whoever recorded the parameter-set
  versions behind it (M3; `author_approves_own_change` at the route, and such an
  approval does not count whenever it was recorded) --
  (`override_needs_two_approvers`); not expired, `requested_at` plus
  `governance.OVERRIDE_EXPIRES_AFTER` (30 days) by the service's clock, which
  `requested_at` is set from at insert (`override_expired`); and not revoked
  (`override_revoked`). A revoked or expired override is approved no more.
- **A revocation is a revoke, and a STOP** (review round 1 of #169, H1):
  `OverrideRevocation`, one insert whose check reads nothing and refuses nothing --
  not for its state (pending, expired, already revoked), not by a second person, an
  expiry, idempotency or a lock. Any admin or analyst revokes; the record names who
  and when. It is final.

The route `deployment-economics-override-revoke` takes away the approval a receipt
would be signed on, as a claim's revoke takes a claim down, so it is in the stop set
(`safety.stops.STOP_ROUTES`), with what that means in section 35.7. A receipt asked
for after it is not signed on the override it withdrew.

### 35.6 An approver promoted for it is not a second person (T9b)

One admin's `set_role` made any account an admin, and that account then approved the
admin's own `authoritative` raise (the audit's T8c). Now a promotion records who
granted it and when, as a row of its own (`accounts.RoleGrant`, migration
`accounts/0002_role_grants`): `set_role` (`CustomUser.change_role`) and the admin site
name the signed-in admin; `create_user` and `createsuperuser` name nobody. Only a
PROMOTION writes one -- a new account above viewer, a higher role, the superuser
flag set. A demotion, a deactivation or a removal writes nothing and is never
refused: each is a revoke, and `set_role`'s demotion is the one UPDATE it always
was. The account table is unchanged, so loading an account (every request does,
stops included) reads nothing new; accounts are named by id and username, not a
foreign key, so removing an operator neither cascades to the grants nor writes
anything.

An approval reads the approver's latest grant from the stored rows
(`governance.role_grant_refusal`) and refuses `approver_role_not_independent` where it
was granted by the person who asked (a raise's or an override's requester, a
scenario's authors, the authors of the parameter-set versions it rests on), by the
approver themselves, or at or after the request (the raise's or override's
`requested_at`, the scenario version's `recorded_at`). And the WHOLE chain is read
(review round 1 of #169, M2; `models._role_grant_refusal`): the grant the granter
held when they granted, then that granter's, and so on up, each from the stored rows;
a grant anywhere in it made by one who asked, or by the approver, is refused the same
way, so a two-hop promotion (ada promotes bob, bob promotes mal, mal approves ada's
raise) is not a second person. The walk ends at a granter with no recorded grant,
never visits an account twice, and a chain longer than
`governance.ROLE_GRANT_CHAIN_MAX` (32) grants is refused. It applies
to a trust raise's approval (403 on the trust-raise route), an override's approval,
and a review's APPROVAL; a review that returns a scenario takes approval away and is
never refused by it. An account given its role before grants were recorded has no
grant, and the rule does not refuse it.

### 35.7 The SAFETY RULE

Nothing here sits on a stop path. `set_role` is a stop route (a demotion is a revoke):
a demotion is the same single UPDATE as before, reads nothing more and refuses
nothing; only a promotion (not a stop) inserts a grant after its update. No column
is added to the account table, which every request reads. The review, override and
approval routes are economics records only, in `safety.stops.NOT_STOPS`. The gates
read rows and hold no lock or transaction; the row digests are computed outside the
snapshot loader's transaction, which still only inserts. Nothing a stop reads calls
the row key (section 35.9): without it, nothing on a stop path changes.

**The override revoke is a stop** (review round 1 of #169, H1). It is in
`safety.stops.STOP_ROUTES` (`deployment-economics-override-revoke`, POST), and every
request on the route is a stop, whatever its body carries: the view revokes for every
body, so a body is not judged. As a stop it is never sent to
the Defender gateway, never refused by it, never throttled, and never counted
against an operator's rate; the failsafe service token makes it, as every stop. Its
view (`assurance.economics.revoke_api`, a module of its own that imports only the
economics models and `safety.stops`, so a fault in the report, the services, the
builder, the portfolio, the feeds or the remediation step leaves it served) refuses
no body -- it never parses one; it reads the body as a stop is judged
(`safety.stops.canonical_body`) and keeps the `reason` (else the `note`), where it is
text, cut to 2000 characters -- reads the override it names (one statement), records
the revocation as ONE insert in autocommit (no transaction, no run slot, no economics
service, no lock it does not own), and answers from what is in hand. Whatever else a
body carries (another field, a remark that is not text, a body past 64 KiB, another
media type) is read by nothing, so nothing that is not a stop rides the exemption.
Judged by its body before, such a revoke still revoked but went through
the gateway and the throttles, and the service token was refused on it. It
refuses only authorisation: a viewer (403) and an override the caller cannot see on
that deployment (404). Where the database refuses the insert, the answer says so (503
`economics_busy`, nothing recorded, send it again): a revoke is never reported that
was not recorded.

### 35.8 What is still not done

- **A whole source version rewritten past the ORM** with every row digest and the
  version's digest recomputed is not caught (review round 1 of #169, M5 left it out
  of scope): nothing signs a snapshot file. The row key of section 35.9 would cover
  it later, as a MAC over each version's `(snapshot_hash, observations_digest)`.
- **No demote route**: a version found unreliable for a reason other than its rows
  (spec, section 6.1) still has no path down (the audit's T2 fix 3).
- **A sensitive change is read against the anchor or the set's previous version**
  (section 35.5), never against a template default or a benchmark, and only for the
  customer parameter set: a scenario's own parameters come from the builder. A new
  set's variables that no reviewed set states, and its insurance exclusions, are
  measured against nothing until a review passes one of its versions.
- **Overrides are per scenario version** (L2): an E6 rebuild of a version names a new
  scenario version, so its material changes need overrides approved again by two
  people, even for the same parameter-set version; and a dependency that moves before
  the review rebuilds again. Carrying the overrides in force across a rebuild that
  names the same parameter-set version is open for the testing phase.
- **A receipt already signed is served as it was** (L4): revoking an override or
  returning a review afterwards does not mark a receipt signed under them. An owner
  item.
- **The rows check re-hashes every observation row of a candidate version on every
  freshness read** (L5): correct, never stored, but not memoised per request. Open for
  the testing phase.
- **A role outside the choices ranks 0** (a NIT): a `set_role` to `analyst` of such an
  account is a stop by `safety.stops._demotion` (its current role is not `viewer`) and
  a promotion by `accounts.models.rank`, so it inserts a grant on a stop-classified
  request. Each side falls the safe way (the stop is never held back; the grant is
  recorded); it needs a corrupt role row. Open for the testing phase.
- **The owner's decision** on whether a production receipt needs a review is pending:
  the gate is on by default (section 35.4).

### 35.9 Rows bound by a key the database never holds (M1)

Plain digests do not stop someone who can write the database: they rewrite a record
AND its digest, and the card's reproduction AND the card's digest. Before a card is
issued (the reviewer's P1c) the card was made from the rewritten record and the
receipt signed it; before a receipt (P1b) the receipt signed it; after a receipt, with
the receipt row's document and payload rewritten too (P1d), the report served
`verified: true`. Now each `SimulationResult` and `FinancialValidityCard` records a
MAC at insert, `row_mac`: HMAC-SHA256 under the ROW KEY over a domain string, the
row's kind and its identity and digests (a result: its uuid, tenant, scenario
version, remediation option, seed, draws, status, refusal code, input digest and
result digest; a card: its uuid, tenant, scenario version, the result it cards, its
card digest and its sensitivity digest; `assurance.economics.row_mac`). Every read,
card and receipt recomputes it: `report.stored_row_failures` runs `result_mac` and
`card_mac` with the other checks (section 35.1), so a row rewritten past the records'
rules -- or with its MAC blanked -- is `stored_row_unverified`, never a number, never
carded, never signed, never totalled. The database holds the MACs, never the key.

**The key** is the environment variable `ATHENA_ECONOMICS_ROW_KEY`, read in code
(`row_mac.row_key`) exactly as `ATHENA_ECONOMICS_RECEIPT_REVIEW` is, never from a
settings module and never from the database. A value shorter than 32 characters is no
key. Provisioning it is an OWNER item: a random value of at least 32 characters (for
example 32 random bytes, hex), held where the service's other secrets are, the same
for every process of the service, and kept: a new key leaves every row bound under
the old one failing its check.

**Without the key**:

- a new result or card is recorded with no MAC (`row_mac` empty);
- the MAC checks are not run, and a report lists only the checks it ran
  (`report.integrity_checks`): it never claims a check it did not make;
- NO receipt is signed: `receipt_service.issue_receipt` refuses
  `row_key_unavailable` before anything else is read, run or signed. A receipt
  recorded earlier is still served as stored;
- nothing on a stop path changes: no stop reads the key or calls `row_mac`, and
  nothing Django loads at start calls it.

**With the key**, a row with no MAC fails its check like a rewritten one. Rows
recorded while there was no key are bound once, after the key is provisioned, by
`manage.py bind_economics_rows` (`row_mac.bind_stored_rows`; `--dry-run` counts): it
gives each result and card with no MAC its MAC where its digests still verify, and
leaves every other row a refusal. It is, with migration 0074's backfill, the one
write to a recorded economics row, and like it only fills an empty column; it refuses
without the key. Migration `assurance/0075_section_28_row_macs` adds the two columns,
empty, and binds nothing.

### 35.10 Decisions this round takes, which the owner may change

1. **The override revoke is a stop** (H1): the lead's decision on the reviewer's
   recommendation.
2. **The anchor** (M4) is the lead's interim default -- the most recent version that
   passed an approved non-author review -- and is REVERSIBLE. Measured per set (its
   own set's anchor), with the deployment's anchor of any set for a set that has none
   of its own, on the variables both state: read deployment-wide alone, a payments
   set and an operations set with no variable in common would each be measured
   against the other (every variable added or removed) and an operations version
   against the payments set a later review passed (its own change unseen). The
   reviewer's alternative is the parameter-set version the deployment's last
   RECEIPTED run of the same template used, which only two override approvers can
   move (a review alone moves the default's anchor), or a template default or
   benchmark for a new set. It is one function (`models.parameter_set_anchor`).
3. **No key, no receipt** (M1): the row key is required for every receipt, `dev` and
   `staging` included, as the review is.
4. **An approval counts only while its reviewer holds the role** (L1): a reviewer
   who leaves takes their approvals with them; their receipts already signed stand.

## 36. Figures normalized into a run's reporting currency (MVP steps 3 and 12, in runs)

Until this section a run converted nothing: every money figure a build read had to be in
the build's currency already (`currency_mismatch`, section 24.9), the report's currency
bridge (section 30) listed no conversion, and step 12's normalization (sections 12.8 and
12.9) reached the normalization route but never a run, its card or its receipt. The
owner's specification asks for explicit multi-currency support in the MVP (its sections 9
and 19: native-currency evidence, event-date FX, inflation to the valuation date,
valuation-date FX, and every converted figure with auditable FX provenance and its
valuation date). This section normalizes the figures a run reads WHEN ITS SCENARIO
VERSION IS BUILT, through the normalization route's own service, under a STORED policy
the build names, and carries each figure's record into the run's inputs, its report, its
card, its receipt and its E6 dependencies (section 34).

| | |
|---|---|
| Code | `assurance/economics/run_normalization.py` (the stored policy a build names, the normalization at build, the check on every read, the policy a run applies, the E6 sources), `assurance/economics/engine/figure_normalization.py` (pure: the stored policy's reading, the per-figure record and its replay), `FigureNormalization` and `FinancialNormalizationPolicy` in `models.py`; the builder (`builder.py`), the run's inputs (`simulation_service.load_input`, `engine/scenario_simulation.py`), the report's bridge and withholding (`report.py`), the card and grade (`validity_service.py`, `engine/grade.py`), the receipt (`receipt_service.source_snapshots`) and E6's map, reasons and rebuild (`continuous_service.py`) |
| Migration | `0076_figure_normalizations.py`: two new tables, and the two observation digests on `FinancialSource` (36.2, blank by default, nothing backfilled); no existing column changed. It is numbered behind #168 (E6, `0073_exposure_assurance.py`) and #169 (the section-28 hardening, `0074_section_28_hardening.py` and `0075_section_28_row_macs.py`), all merged, and depends on master's latest, `0075_section_28_row_macs` |
| Tests | `tests/test_economics_run_normalization.py` |

### 36.1 The stored policy, and which figures are normalized

A normalization runs under a STORED policy (`FinancialNormalizationPolicy`): a key,
versioned per tenant (platform-wide, or one deployment's own), recorded by an admin
(`admin_required` otherwise; `FinancialNormalizationPolicy.record`), append-only, its
document read exactly when it is recorded (`figure_normalization.policy_from_document`:
`field_unrecognised`, `field_missing`, `field_malformed`, or the engine's own code,
`policy_invalid`, `currency_unknown`, ...; `normalization_policy_malformed` for its key
or digest). The document:

| Field | Holds | Required |
|---|---|---|
| `base_currency` | the currency the cost index is applied in (section 12.4) | yes |
| `providers` | the FX providers, 1 to 10 names, IN ORDER: the first with a usable rate is the primary (section 12.8) | yes |
| `index` | the base currency's cost index: `series_id`, `geography`, `category` and `base` (section 12.3) | yes |
| `rate_types`, `weekend_holiday_rule`, `missing_rate`, `max_interpolation_gap_days`, `freshness_days` | the FX policy's rules (section 12.2), its defaults otherwise | no |
| `index_max_lag_months` | the index lag (section 12.3), 0 otherwise | no |

A build request (section 24.8) NAMES a stored policy: `"normalization": "<key>"`, a
string and nothing else. A request that states a policy, a list of providers or anything
but a key is refused (`field_malformed`, 400): which provider is the primary is never a
build request's to choose (review round 1, LOW-2). The key is read in the build's
deployment: its own latest version of the key, else the platform's latest
(`FinancialNormalizationPolicy.named`); none is `normalization_policy_not_found`. The
reporting currency is the build's `currency` and the valuation date its `as_of`, the date
the receipt signs (section 26.5).

The figures a build READS are the parameter-set variables a template of its events reads
(`SourceKind` `parameter_set`), every term of the version's insurance policy (deductible,
limit, sublimits), which every event applies (`builder.read_set_figures`), and every money
attribute of its effects a template reads (`builder.read_attributes`). Under a policy:

- a parameter-set figure stated in another currency than the build's, or at another date
  than its as-of date (its `effective_date`, the date the figure holds from), is
  NORMALIZED;
- an effect's money attribute stated in the build's currency at another date is
  normalized EXACTLY AS a parameter-set figure is -- event-date FX (the same currency, a
  factor of 1), the cost index, valuation-date FX -- with a record of its own (review
  round 1, MEDIUM-3); one in another currency is refused, `currency_mismatch`, policy or
  none: an effect's attribute is the analyst's figure in the build's currency.

Each normalized figure's low, base and high go through
`normalization_service.normalize_for` -- the normalization route's own service -- with
the figure's `effective_date` as the event date: event-date FX into the base currency,
the cost index to the valuation month, valuation-date FX into the reporting currency, in
section 12.4's order, over the source versions a run of the deployment may use on the
valuation date (section 12.8: a stale, blocked or missing source is refused or
downgraded exactly as on the route). A figure the build does not read is not normalized
and refuses nothing. A build that names no policy is as before: a figure it reads in
another currency is refused, `currency_mismatch`, the detail saying no policy was named;
one at another date is read as stated.

Never a number the policy did not allow: a normalization the books cannot make refuses
the build with its reason as the code -- `rate_missing`, `index_missing`,
`index_primary_unset` (section 12.5; also the builder's codes) -- naming the figure, the
point and the step, and nothing is written. A figure that states a distribution is
refused, `distribution_not_normalizable`: a distribution is not rescaled by a
conversion (section 36.10). An event after the valuation date is `date_inversion`. A
native figure is NOT held to its currency's minor unit: a cost per unit or a rate may lie
below it (JPY 25,000.5 or KWD 3,125.1255 build; review round 1, NIT-2); the minor unit
governs display only (section 11.3).

**Worked** (`test_eur_jpy_and_kwd_figures_are_normalized_into_a_usd_run_in_closed_form`):
a USD build as of 30 September 2026 under a stored policy naming the test provider, base
USD, the test book quoting EUR/USD 1.1, USD/JPY 125 and KWD/USD 3.2 on 2 March 2020, and
the index 100 for March 2020 and 125 for September 2026. A margin of EUR 800 an hour:
800 x 1.1 x 1.25 = USD 1,100. An engineering rate of JPY 25,000 an hour (JPY has 0 minor
digits): USD/JPY read the other way round, 25,000 x 0.008 x 1.25 = USD 250. A KWD policy
(KWD has 3 minor digits): a deductible of KWD 3,125.125 x 3.2 x 1.25 = USD 12,500.5 and a
limit of KWD 1,000,000 = USD 4,000,000. A ten-hour provider outage then costs 11,000
interrupted, 5,000 + 8 x 250 = 7,000 to fail over and min(10 x 1,000, 7,500) = 7,500 in SLA
credits: USD 25,500 gross, of which 14,500 is covered, less the deductible, USD 1,999.5
recovered and 23,500.5 retained -- exactly, in the build's step-4 figures and in the run's
summary. A margin stated on Saturday 29 February 2020 reads Friday's EUR/USD 1.08
(`last_official_rate`) and February's index: USD 1,080. The failover's fixed cost stated
as USD 5,000 in March 2020 is USD 6,250 at the valuation date, and the failover 8,250
(`test_a_money_attribute_stated_at_another_date_is_indexed_like_a_set_figure`).

### 36.2 The normalized figure and its record

The build reads the NORMALIZED figure in the native one's place: a parameter of the
scenario version named `normalized:` and the figure's name (a variable's, or
`<effect>.<attribute>`), in the build's currency, with the native figure's unit, source
type, evidence, `effective_date` and `fresh_until` (it is the same figure, converted: its
grade counts it as its source's, its freshness as the native's, and a feed citation in its
evidence still names its feed source, section 29). Each point is the point's normalized
value rounded half-even to 20 places, a parameter's precision (section 14,
`value_too_long`); the record keeps the value at full precision. The display rounds that
stored figure to the minor unit again, so a value within 1E-20 of a half minor unit can
display one unit apart from its exact value (0.0149999999999999999999 is stored 0.015 and
shown 0.02, where the exact value shows 0.01; review round 1, NIT-1): display only, never a
figure a run reads. The native figure is never overwritten.

Each normalized figure has ONE record (`figure_normalization.record_of`, rule
`mythos.economics.run-normalization/v1`), stored as a `FigureNormalization` row:

| Field | Holds |
|---|---|
| `figure`, `native`, `normalized` | the normalized parameter's name; the native figure (its parameter, name, `parent` -- `{"parameter_set": {set_key, version}}` or `{"effect": <key>}` --, unit, currency, low, base, high, effective date) and the normalized one (its parameter, currency, low, base, high) |
| `event_date`, `valuation_date`, `policy`, `stored_policy`, `rounding` | the dates; the policy the engine read (section 12.6's `policy`) and the stored policy it came from (key, version, scope, digest); the rounding to a parameter's precision |
| `points` | each point's normalization record, section 12.6's, with its chain: every rate and index value with its provider, date, rate type or vintage, snapshot hash, source key and version |
| `confidence_downgrades`, `conflicts`, `primary_unavailable` | what the points' records carry, each once (section 12.8) |
| `sources` | every usable source version the records name -- an observation's by key and version, a conflict's by key -- with its tenant, provider, licence, trust tier and snapshot hash |

`FigureNormalization` is append-only, has no account column and goes with its deployment
and its scenario; one per native figure per scenario version
(`uq_econ_normalization_native`). Its check (`normalization_record_malformed`): the record
is an object with no float, its digest the record's, both figures as it names them (the
native one of the build's parameter-set version, or an attribute of the same scenario
version, as its `parent` says), and every point's chain REPLAYED
(`figure_normalization.record_refusal`): each step's output is its input times the factor
(or ratio) it records at the engine's precision, each output the next step's input, the
last the point's value, and the normalized figure that value at a parameter's precision.
The builder writes these rows in the build's transaction, after every check of every row
(section 24.6), so the transaction still only inserts
(`test_the_builds_transaction_only_writes_with_normalized_figures`).

**Checked on every read** (review round 1, MEDIUM-1). The check runs again whenever a
record is read -- `run_normalization.stored`, the one reader the run's inputs, the policy a
run applies, the card, the report, the events route, the scenario document and the
receipt read through -- so a record, or a normalized figure, changed past the model since
it was written is refused, never used or served: the run is refused
(`normalization_record_malformed`, and not recorded); the card is not issued; the report
is served as a refusal (`stored_row_unverified`, its `integrity.failed` naming
`normalizations`, every amount null; the check is listed in `integrity.checks` only for a
version whose build normalized figures, so every other report's bytes are as they were);
the receipt's sources are refused (`source_snapshot_mismatch`); the events route and the
scenario document answer 409 with the code (`test_p3a_...`, `test_p3b_...`). A record,
its digest and its figure all changed together stay undetectable, as any scenario
parameter edited past the model is (section 10).

**The observations a normalization reads are the ones registered** (review round 1,
NIT-3). The loader records, with each source version it writes, the digest of its FX
observations and of its cost-index observations, each over every one in its one
spelling (`snapshots.observations_digests`: its stored fields, a value as
`decimal_text` writes it, an instant in UTC), computed before its transaction
(`FinancialSource.fx_observations_digest`, `index_observations_digest`; a raise copies
them). Every book read (`snapshots.fx_book`, `index_book`: the normalization route's, a
build's normalization's) checks the rows it read of each version holding them against
its digests, and a rate or an index value changed past the model, or a row removed or
added, since registration is refused (`source_observations_changed`: the build 400,
nothing written), so it is never used and never pinned by a record
(`test_nit3_an_observation_changed_past_the_model_after_registration_is_never_read`). A
version recorded before the digests has none and is read as it was; rows and digests
changed together stay undetectable, as above.

These digests sit beside section 35.3's (each row's `row_digest` and the version's
`observations_digest`), and neither set replaces the other: every book read runs
section 35.3's check first, before any row is read (`snapshot_rows_mismatch`), then
this one over the rows read (`source_observations_changed`). A row rewritten past the
model is found by the first: its version is demoted, so a run passes it over
(`feeds.used_version`, section 35.3) and a build left with no rate is refused
(`rate_missing`, nothing written); one rewritten with its `row_digest` and the version's
`observations_digest` recomputed passes the first and is refused by the second
(`test_nit3_an_observation_changed_past_the_model_after_registration_is_never_read`
drives both); only every digest recomputed with the rows goes unseen (section 35.8).

The build's document (section 24.6) states `normalization` -- the rule, the stored
policy's reference (key, version, scope, digest), the policy the engine read, and every
source version its normalizations read -- only where the request names a policy: a build
that names none keeps the document, and the digest, it had before.

### 36.3 The run

`simulation_service.load_input` reads the figures as the build left them, each record
checked: each component cites the normalized parameter, and the policy a run applies is
the version's with each normalized term in its place (`run_normalization.policy_of`,
which the report, the events route and the portfolio read too). The run's canonical
inputs (section 25.6) hold every record, as stored, in figure order (`normalizations`),
and its versions name the rule (`normalization`), so the INPUT DIGEST covers each record:
a record changed by one digit is another input digest, never the stored run returned
(`test_the_records_are_in_the_runs_inputs_and_its_digest_covers_them`). Both keys exist
only for a run that reads a normalized figure. Nothing is converted inside the run: its
figures are in one currency, the build's, as section 25.9 has it.

### 36.4 The currency bridge, and what a reader is shown

The report's `currency_bridge` (section 30) lists `conversions`: each record as the run's
stored inputs hold it, so the integrity check `input_digest` (section 27.5) holds what is
served, and the statement says so (`report.CONVERTED`). Where the stored inputs no longer
give their digest the conversions are not served (`conversions_not_reported`).

A record over a source whose licence is not `open` or `customer` is served as a portfolio
serves a member's normalisation (the section-28 audit's T7,
`portfolio.served_normalization`, section 33.8): each point's record with every raw rate
and index value, and every number made from them, withheld -- each observation by its
source, version, snapshot hash and dates, each conflict by its sources -- and the
normalized figure's points null. And since the normalized figure beside its native one
gives the rate away (review round 1, LOW-1), its values are withheld wherever else a
reader would see them (`report.withheld_figures`: the figure, and a derived value taken
across it): the report's `parameters` and `sensitivity` (its fixed value, its own
quantiles), the scenario document's parameters and the events route's inputs and policy
terms, each with `withheld` naming why, provenance kept. The native figures, every
component, event and summary figure and every total stand; the stored inputs keep the
whole record (`test_a_restricted_normalized_figure_is_withheld_wherever_it_would_let_a_reader_derive_the_rate`).
The report's schema stays `mythos.economics.report/v2`: no field changes shape.

### 36.5 The grade and the card

A run that reads a normalized figure is graded under
`mythos.economics.confidence-grade/v4`: v3 (section 26.2) and the NORMALIZATION
DOWNGRADES (`grade.NORMALIZATION_DOWNGRADES`, section 12.5's: `estimated_rate`,
`stale_rate`, `stale_index`, `source_disagreement`, `primary_unavailable`). Each LINE --
the gross cash, and under a policy the retained cash -- is lowered one step for each such
downgrade a normalized figure it reads carries, each at most once per line however many
of its figures carry it (`source_disagreement` and `primary_unavailable` one step per
affected line, as section 12.8 has them per normalization); a line that reads no such
figure is not lowered by them. A KWD policy whose rate two sources dispute lowers the
retained cash, which reads the policy's terms, and not the gross cash, which does not;
the headline is the lower line, as before
(`test_two_sources_over_the_tolerance_use_the_primary_list_the_conflict_and_lower_that_line_only`).
Each line names the downgrades and the figures that fired them
(`normalization_downgrades`), and the release the card records holds v4's version
record. `index_primary_unset` never reaches a card: the build is refused. In the card's
data freshness a native figure the build normalized is read by its normalized figure,
never shown as read by nothing.

**The card reads only inputs that give their digest** (review round 1, MEDIUM-2). Before
the card takes anything from the run's stored inputs -- its figures' sources and
freshness, the unknowns, the normalized figures' downgrades, every field read from them --
the inputs must still give the run's input digest; otherwise no card is issued
(`stored_row_unverified`, returned and never recorded, `validity_service.inputs_verified`),
and `build_card` itself refuses (`StoredInputsUnverified`). This holds for every run, one
that normalized nothing included: the gap was there before this section
(`test_p3c_a_card_is_never_graded_from_stored_inputs_that_fail_their_digest`).

### 36.6 The receipt

The receipt's `simulation.parameter_set_digest` is the run's input digest (section 26.5),
which covers every record. Its `sources` name the bridge too, for a version that
normalized figures: `scenario-normalizations:<scenario>`, the SHA-256 of the stored
records in figure order, each record checked as it is read (`source_snapshot_mismatch`
otherwise, as for the other snapshots) (`test_the_receipt_covers_the_bridge`). Core's
receipt schema is unchanged.

### 36.7 A run that normalizes nothing is as before

A build that names no policy, or one whose figures are all in its currency at its as-of
date, writes no record; its runs' canonical inputs and versions carry neither new key, so
their input and result digests are those the same rows gave before this section; the
grade is v3 with its unchanged version digest; the bridge is empty with its old
statement; the report's `integrity.checks` are unchanged; the receipt names the same
three snapshots; E6's map has no new part; and the build document of a request naming no
policy is unchanged (`test_a_pure_reporting_currency_run_is_as_before`). The one change
such a run sees is section 36.5's: a card is not issued from inputs that fail their
digest.

### 36.8 E6: the source versions are the run's dependencies

Each source version a run's normalized figures read is a dependency of the run (review
round 1, MEDIUM-4). E6's map (section 34.1) records them, with the run's as-of date, as
`normalization_sources` (`run_normalization.source_dependencies`; only a run that reads a
normalized figure has the part). `continuous_service.assess` compares each with the
version a run of the deployment as of the same date would read now
(`run_normalization.moved_sources`, through `feeds.used_version`): a newer usable FX or
index version -- or none a run may use -- is a reason, `source_superseded`, naming the
source (`source:<key>`) and both versions, so the run reads stale wherever it is read
(section 34.2) and the check records the refresh it owes (section 34.3). The refresh
(section 34.4) rebuilds the version from what its build recorded, naming the same stored
policy again (`continuous_service.rebuild_body`): the rebuild reads the source versions a
run may use NOW, so its records name the newer version, its build document differs, and
it is a NEW version superseding the stale one; its run is not stale for that source
(`test_a_newer_usable_source_version_stales_the_run_and_a_refresh_reads_it`).

The map's `release` (section 34.1) of a run that read a normalized figure is the release
that grades it: its engine versions name the rule and its grade record is v4 (section
36.5), and the entry says so (`"normalized": true`); `assess` compares it with the same
release read now, so such a run is neither `release_unverifiable` nor `release_changed`
for having been normalized. Every other run's `release` is as it was.

### 36.9 Safety

Nothing here is on a stop path. The normalizations read the stored snapshot versions --
no network, no feed -- BEFORE the build's transaction, which only inserts, and hold no
lock and no transaction across any read; the check on read is arithmetic over stored
rows; the run, the report, the card, the receipt and E6 read stored rows only. A build
refused for a normalization writes nothing. `FigureNormalization` has no account column,
and `FinancialNormalizationPolicy`'s recording admin is nulled when the account is
removed (the stop's write; the username stays), with no constraint naming the account;
both go with their deployment.

### 36.10 Decisions this section takes, which the owner may change

The lead's decisions on review round 1 (13 Oct 2026) are 1 to 6; the rest are this
section's own. The lead also had the round's three NITs fixed: the double rounding (NIT-1)
and the minor units a native figure may hold (NIT-2) are stated where they apply (36.2,
36.1), and the observations a normalization reads are checked against the digests
recorded when they were registered (NIT-3, 36.2).

1. **Every record is checked on every read** (MEDIUM-1), not only when it is written: a
   tampered record or figure is refused with its code and never used or served.
   Alternative: check on write only (cheaper; leaves a record changed past the model in
   use).
2. **The card checks the run's stored inputs against its input digest before it reads
   anything from them** (MEDIUM-2), for every field, not only the normalization
   downgrades; a mismatch is refused, never graded.
3. **Effect attributes at another date are indexed** (MEDIUM-3) exactly like a
   parameter-set figure, with a record of their own; an attribute in another currency
   stays refused. Alternative: refuse a dated attribute under a policy.
4. **The source versions a run's normalizations read are E6 dependencies** (MEDIUM-4): a
   newer usable version stales the run (`source_superseded`), and a refresh rebuilds a
   new version that reads it. This replaces the first draft's choice, where only a NEW
   build after a newer version made a new version and nothing marked the old run stale.
   The build identity still names the versions its records read, which is what lets a
   refresh build a new version.
5. **A restricted source's normalized figure is withheld wherever it would let a reader
   derive the rate** (LOW-1): the report's parameters and sensitivity, the scenario
   document and the events route; the totals stay. **Owner item**: a component or event
   figure that reads one restricted figure and one known figure (an outage's hours) still
   lets a reader divide it out; withholding those too would withhold the report's own
   figures. Alternatives: accept "the figures stand" everywhere (the portfolio's T7 rule)
   and drop the nulling, or withhold the native figure beside a restricted
   normalization.
6. **The providers' order is a stored policy's, never a build request's** (LOW-2): a
   request names a stored policy, platform-wide or the deployment's own, recorded by an
   admin. Alternative: a policy per request, recorded in the build document (the first
   draft: auditable, but a requester could pick a favourable primary within the
   tolerance).
7. **Normalized when the scenario version is built**, not when it is simulated: a
   component's amounts are computed from the parameters it cites when it is recorded
   (section 20), so it must cite a figure in its event's currency. Alternative: normalize
   at simulate time and let a component cite a foreign figure. Recommendation: keep.
8. **A figure's event date is its `effective_date`**, the date it holds from.
   Alternative: a stated date of its own. Recommendation: keep until a customer states a
   figure whose effective date is not its date.
9. **Only the figures a build reads are normalized**, so an unread figure never refuses a
   build. Alternative: every money figure of the version. Recommendation: keep.
10. **Each point is normalized on its own and rounded to 20 places**; the record keeps
    full precision. Alternative: one factor per figure, as the portfolio applies one per
    scenario (section 33.5). Recommendation: keep.
11. **Each normalization downgrade lowers each line that reads the figure one step, once,
    whatever the figure's share.** Alternative: only a material figure (section 26.2's
    5%). Recommendation: keep until calibration data exist.
12. **A figure that states a distribution is refused**, under a policy, even one in the
    build's currency at another date (which a build naming no policy reads as stated).
    Alternative: rescale a scale family's parameters by the conversion (a lognormal's mu
    by ln of the factor, a gamma's scale by the factor). Recommendation: take it when a
    customer needs a foreign-currency distribution.

### 36.11 What is still not done

- **Stated distributions** are not normalized (36.10, 12); an effect attribute in another
  currency is refused (36.10, 3).
- **No route or command records a stored policy**: an admin records one through
  `FinancialNormalizationPolicy.record` (an operator's shell). **Owner item**: an admin
  route, or a command with the trust raise's password check (section 6.1).
- **A newer stored-policy version does not stale a run**: E6 follows the source versions,
  not the policy's; the policy's version is in the build document, and a refresh names
  the key again and reads its latest version.
- **No triangulation, and no stored holiday calendar** (section 12.7, unchanged).
- **A version recorded before the observation digests is not checked** (36.2): it has
  none, and nothing backfills them. **Owner item**: a one-off command that records them
  for such a version from its committed snapshot file, where the operator still holds it.
- **Currency uncertainty** stays outside the figures (section 3, rule 6): one rate per
  date and step, never a distribution of rates.

## 37. Industry packs beyond banking (Economic Exposure E7)

The owner's specification lists, in section 23, the industries beyond banking and, for
each, its priority scenarios and its special data; its roadmap row 7 asks for
"validated scenario libraries and customer-input schemas by vertical"; its section 27
holds the packs to one rule of bias and fairness ("Industry packs must not embed
unsupported geographic or company-size assumptions as penalties"); and its section 29
asks the customer report to say what the figures rest on. E7 makes the banking pack of
section 24 one pack of a registry, and adds seven: insurance, healthcare and life
sciences, and AI-heavy SaaS (sections 37.4 to 37.6, the step's first half), and
regulated enterprise, government and mission, manufacturing and critical
infrastructure, and Hermes and mobility (sections 37.13 to 37.16, its second). A ninth
pack, `pack_ai`, is no industry's: the losses that come with AI itself (section 37.17).

Modules: `engine/pack_inputs.py` (each pack's customer-input schema, which the
parameter set reads, and nothing else: no template), `engine/pack_base.py` (what a
pack is), `engine/pack_registry.py` (the registry, with each pack version's released
digest), and one module per industry pack:
`engine/pack_insurance.py`, `engine/pack_healthcare.py`, `engine/pack_saas.py`,
`engine/pack_regulated_enterprise.py`, `engine/pack_government.py`,
`engine/pack_manufacturing.py`, `engine/pack_mobility.py` (module names `pack_inputs`,
`pack_base`, `pack_registry`, `pack_insurance`, `pack_healthcare`, `pack_saas`,
`pack_regulated_enterprise`, `pack_government`, `pack_manufacturing`, `pack_mobility`). The builder (section 24), the parameter set (section 19), the Validity
Card (section 26.3), the report (section 27.3) and the refresh (section 34.4) read the
pack. Migration `0077_parameter_set_pack` adds one column. Tests:
`tests/test_economics_packs.py` (no database) and `tests/test_economics_pack_builds.py`.

### 37.1 The registry

A pack is one vertical's scenario library: its effect types and business processes,
the attributes an effect of it may state, its templates, the loss families they price,
its customer-input schema, and what it never prices (`pack_base.Pack`). Each template
is a template of section 24.3 -- a versioned mapping from an effect's type and process
to the components of the ONE loss event it causes, each component's family and formula
and, for every input of the formula, ONE source -- with the same scope and precedence
model (section 24.4): where two templates of a pack cover one effect, the one of lower
precedence takes it, and only it. A source may now be of a third kind, `pack_input`:
an input of the pack's customer-input schema, which the parameter set states beside
its variables (section 37.2). No banking template reads one.

A pack is versioned in its id, `mythos.economics.<vertical>-pack/v<n>`, and pinned by
its digest. The registry holds every pack version beside the digest it was released
with (`pack_registry.RELEASED`: pack id and version -> `sha256:` over the pack's
canonical document, `Pack.digest`, which is its templates, vocabularies, attributes,
customer-input schema, cautions and exclusions), and it refuses, when it is built, a
pack whose content is not that digest: **a released version's content never changes
under its id**. A changed template, schema or vocabulary is a NEW version of the pack,
released beside the old one with its own digest; the old version stays in the
registry, so a recorded build is read exactly, and a scenario records the digest of
the pack it was built under (section 37.3). `tests/test_economics_packs.py` pins every
digest again (`PACK_DIGESTS`), so an in-place edit fails a test as well as the
registry. The registry's other rules, each a `ValueError` when it is built, never a
defect silently kept:

- a pack's id is `mythos.economics.<vertical>-pack/v<n>`, of its own vertical, and is
  registered once;
- every template names the pack version that holds it;
- a template id is ONE vertical's: the versions of its pack may each hold it, no other
  pack may;
- a template id and version that two versions of a pack hold has ONE content in both
  (all but the pack that holds it): a changed template is a new template version.

A template two versions hold is indexed as the earliest holds it
(`pack_registry.TEMPLATES`); a build's template is read from the build's own pack
version (`pack_registry.template(template_id, version, pack_id)`), and
`pack_registry.packs_of_template` names every version that holds one. The route serves
each pack with its `digest`.

| Pack | Vertical | Templates | Section |
|---|---|---|---|
| `mythos.economics.banking-pack/v1` | `banking` | 6 | 24.3 |
| `mythos.economics.insurance-pack/v1` | `insurance` | 6 | 37.4 |
| `mythos.economics.healthcare-pack/v1` | `healthcare` | 5 | 37.5 |
| `mythos.economics.saas-pack/v1` | `saas` | 5 | 37.6 |
| `mythos.economics.regulated-enterprise-pack/v1` | `regulated-enterprise` | 4 | 37.13 |
| `mythos.economics.government-pack/v1` | `government` | 4 | 37.14 |
| `mythos.economics.manufacturing-pack/v1` | `manufacturing` | 4 | 37.15 |
| `mythos.economics.mobility-pack/v1` | `mobility` | 4 | 37.16 |
| `mythos.economics.ai-pack/v1` | `ai` | 8 | 37.17 |

**Banking is unchanged.** The banking pack is `engine/templates.py`, as it was: a
template's pack and caution default to the banking pack's and none, a banking
template's `as_dict` gains no key, and the banking pack's selection is
`templates.select`. A build that names no pack is a banking build, and it is byte for
byte the build it was before E7: the same build document and digest, and the same
events, components, figures and sources
(`test_a_banking_build_is_byte_for_byte_what_it_was`, which pins both digests as
master computed them before E7). A parameter set that names no pack has the canonical
document, and so the digest, it had; a banking card and report gain no key.

The compliance lens `assurance/packs.py` (vertical ASSURANCE packs: which control
frameworks a vertical emphasises) is another thing, and E7 does not merge the two: an
economics pack is chosen by the parameter set and the build, never inferred from the
compliance lens (choice 6).

### 37.2 The customer-input schema

`engine/pack_inputs.py` holds each industry pack's schema (`pack_inputs.SCHEMAS`): its
inputs, each a `PackInput` with its unit, its meaning, and which special data of the
owner's section 23 it captures. No input is required when a set is recorded (choice 2,
an interim lead decision): an input is required by a build that reads it, and the
schema each pack serves names, for each input, the templates whose builds require it
(`required_by`). The parameter-set
document (section 19.2) may name the pack it answers and state its inputs:

```json
{"variables": {"legal_retainer": {"unit": "money", "currency": "USD", "low": "25000", "...": "..."}},
 "pack": "mythos.economics.insurance-pack/v1",
 "pack_inputs": {
   "claims_per_day": {"unit": "count_per_day", "low": "1200", "base": "1200", "high": "1200",
                      "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "claims system, 2026-Q3",
                      "effective_date": "2026-09-30"},
   "loss_ratio": {"unit": "ratio", "low": "0.60", "base": "0.65", "high": "0.70", "...": "..."}}}
```

Every input is a parameter like any other (section 14) -- a range in its unit, its
`source_type`, its evidence and its dates, optionally the distribution it draws from
in a simulation (section 25.1) -- stored as a `FinancialParameter` of the version named
`pack_input:` and the input (`pack_inputs.PACK_INPUT_PREFIX`), as a sublimit is named
`insurance_sublimit:` and its family. The version records its pack
(`CustomerParameterSet.pack`, migration `0077_parameter_set_pack`: blank for the
banking pack, as every version recorded before E7 is, so nothing is backfilled), and
its canonical document holds `pack` and `pack_inputs` only where a pack is named: no
banking version's digest moves. The routes of section 19.3 serve `pack` and
`pack_inputs` for a version that names a pack, and nothing new for one that does not.

The rules, each refused whole with its code, and nothing recorded:

| Code | Refused |
|---|---|
| `pack_unrecognised` | a `pack` that is not one of the registry's industry packs by its id and version, or the banking pack's id: a set or a build that names no pack is the banking pack's, which is never named, so a banking set has one spelling |
| `field_unrecognised` | `pack_inputs` on a version that names no pack |
| `field_malformed` | `pack_inputs` that is not an object |
| `pack_input_unrecognised` | an input the pack's schema does not hold (a variable's name among them) |
| `unit_mismatch` | an input in another unit than its schema's |
| `observed_source_not_observable` | a money input stated as `MYTHOS_OBSERVED` (section 19.2's rule for a money variable) |
| `safety_monetisation_refused` | an input whose name prices harm to a person (section 37.9) |
| `set_pack_changed` | a new version of a set that names another pack than the set's earlier versions (another industry pack, or none, or a banking set gaining one): **a set answers ONE pack in every version**, so every scenario built on it can be refreshed against its latest version (section 34.4); a set for another pack is recorded under another set key |

**Required at build, never at record (choice 2).** A set may state any of its pack's
inputs, or none: it is never pushed to state a zero for an input none of its builds
reads. A build whose effects are assigned to a template that reads an input the set
does not state is refused (`pack_input_missing`, naming the template and the input) --
never defaulted, never read as zero and never left unknown
(`Pack.check_template_inputs`, the one check of a pack's inputs). A hospital that
states only its patient records and its breach cost per record builds a PHI exposure,
and is refused a clinical-workflow build until it states its cost of care disruption.
The shared variables of section 19.1 and an effect's attributes keep step 4's rule:
missing, the component is unknown, never zero (section 15).

**An optional component.** A component a template names optional
(`Template.optional_components`; served with `"optional": true`) is made only where
the set states every pack input it reads, and is absent otherwise
-- never zero, never unknown, never refused -- and its input is required by no build
(`required_by` is empty). It prices a loss only some customers have; the one there is,
SaaS `usage-revenue` (choice 8), is switched on by `usage_margin_per_hour`. An optional
component reads at least one pack input, no banking component is optional, and every
optional component is pinned by the pack tests (`OPTIONAL_COMPONENTS`), so a new one is
reviewed before it is one.

### 37.3 One pack per build, recorded

The build request (section 24.8) may name its pack:

```json
{"title": "Claims agent overpays", "pack": "mythos.economics.insurance-pack/v1",
 "parameter_set": {"set_key": "insurer_2026q4", "version": 1}, "currency": "USD", "as_of": "2026-10-06",
 "effects": [{"key": "overpay", "origin": "hypothetical", "effect_type": "claim_overpaid", "asset": "<uuid>",
              "business_process": "claims", "attributes": {"overpaid_claim_rate": {"unit": "ratio", "...": "..."}}}],
 "findings": [{"finding": "<uuid>", "effect": "overpay", "role": "prerequisite"}]}
```

A body that names no `pack` is under the banking pack, as every build was. A named
pack is read with `pack_registry.pack_of` (`pack_unrecognised` otherwise); the effects'
types, processes and attributes are that pack's (`effect_type_unrecognised`,
`business_process_unrecognised`, `attribute_unrecognised`; `effect_out_of_scope` where
none of its templates covers an effect); and **a scenario builds under exactly ONE
pack**: the parameter-set version answers the build's pack (`pack_mismatch` otherwise:
a banking build reads a version that names no pack, an industry pack's build a version
that names it), and it states every input a template the build uses reads
(`pack_input_missing`; choice 2). Each effect is assigned to ONE template of
the pack, by precedence, and is in ONE loss event: section 24.5's grouping, unchanged,
with the template in the grouping key.

The pack is recorded with the scenario version, and wherever its figures are shown:

- the version's build: `ScenarioBuild.pack` holds the pack's id and version, and the
  build document, and so the build digest, holds the pack and every template of it
  (`"pack"`, `"templates"`); an industry pack's build document also records the
  digest of the pack it was built under (`pack_digest`, its released digest) and
  what its figures are read with (`pack_statements`: the `cautions` of the templates
  its effects are assigned to and what the pack never prices, `excluded`), read back
  by `ScenarioBuild.pack_record`; a banking build's document gains neither key;
- the events route (section 24.8): each event's template names its `pack`, and a
  template with a caution carries its `cautions` (section 37.9); an input read from the
  pack's schema names its source `pack_input`, with the parameter-set version;
- the report (section 27.3): its `build.pack`, as before E7; and, for an industry pack,
  after the report's own `limitations`, the pack it was built under with its digest,
  the cautions of the templates its effects were assigned to, and what the pack never
  prices (`report.pack_limitations`; `mythos.economics.report/v2` keeps its keys);
- the Validity Card (section 26.3), and so the receipt, which signs the card's digest
  (section 26.5): for an industry pack, `fields.scenario.pack` names the pack's `id`,
  its `digest`, the `cautions` of the templates its effects were assigned to and what
  the pack `excluded` (`validity_service.pack_statement`); a banking card names no pack,
  as no card before E7 did, so every stored card still reproduces (choice 3);
- the refresh (section 34.4): an industry pack's version is rebuilt under the pack its
  build recorded (`continuous_service.rebuild_body`) -- even a pack the release no
  longer holds, which the build then refuses (`pack_unrecognised`), never a banking
  rebuild; a banking one names none. Its set answers that pack in every version
  (`set_pack_changed`), so the rebuild, which reads the set's latest version, can
  always succeed.

**The report and the card read the build's record, never the registry.** What they
state of an industry pack is what its build recorded (`ScenarioBuild.pack_record`), so
a later release that no longer holds the pack still states its digest, its cautions
and its exclusions; the report then adds, after the first statement, that the release
does not hold the pack and that what follows is as the build recorded it. It is never
shown as a banking scenario, and its card still reproduces. A record without its
statements -- none is made -- states that they were not recorded, and the harm
exclusion, rather than nothing. A build is an industry pack's where its pack has the
form of an industry pack's id (`mythos.economics.<vertical>-pack/v<n>`, any vertical
but banking: `pack_inputs.is_industry_pack_id`), held by the release or not; a banking
build, and a hand-made label from before E7, read as they did before E7.

**An industry build's figures go through section 36 as a banking build's do.** The
figures a build reads (`builder.read_set_figures`, `builder.read_attributes`) are those
the templates of its OWN pack read, the effects assigned by that pack: each variable,
each pack input (by its row's name, `pack_input:<name>`) and each insurance term. So a
pack input stated in another currency is refused without a policy
(`currency_mismatch`, naming it), and under a named policy it is normalized into the
build's currency at its as-of date, read in place of the input as stated, and recorded
(`FigureNormalization`) as a variable is; the events route names its source
`pack_input` with its `normalized` provenance. An optional component whose input the
set does not state is not made (section 37.2), so nothing it would read is read. An
industry build that names a policy records both its pack (`pack`, `pack_digest`,
`pack_statements`) and its normalization (`normalization`), and its refresh names both
again (`test_an_industry_build_naming_a_policy_normalizes_its_pack_inputs`).

The industry packs follow, each with its vocabulary, its customer-input schema, its
attributes and its templates. In a template's table, `+` is an input that increases
the loss and `-` one that decreases it; "from the set" is a variable of section 19.1,
"from the pack's inputs" an input of the pack's schema, and "from the effect" an
attribute the effect states. A template's formulas are section 15's and section
37.7's; its direction notes are its assumptions. Every template has a known answer at
low, base and high in `tests/test_economics_packs.py`, computed three ways that agree:
by the engine, by an independent closed form of each formula, and as pinned figures,
some worked by hand beside them. SYNTHETIC / ILLUSTRATIVE.

### 37.4 Insurance: `mythos.economics.insurance-pack/v1`

Vertical `insurance`; module `engine/pack_insurance.py`. Loss families priced: `business_interruption`, `customer_loss`, `customer_restitution`, `direct_financial`, `incident_response`, `legal`, `notification`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `claim_overpaid` | an agent approved or paid claims above what the policies owe |
| `claim_wrongly_denied` | an agent denied or under-paid claims the policies cover |
| `policyholder_data_disclosure` | a policyholder's or claimant's personal data reached someone not entitled to it |
| `pricing_underwriting_error` | an agent priced, rated or underwrote policies on wrong inputs or wrong logic |
| `provider_outage` | a third-party model or provider a critical operation depends on was unavailable |
| `approval_bypassed` | an agent's action took effect without the approval it needed |

Business processes: `claims`, `underwriting`, `pricing`, `policy_servicing`, `customer_service`, `operations`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `claims_per_day` | `count_per_day` | `insurance_claims_overpayment`, `insurance_provider_outage` | claims volume | claims the claims workflow decides per day |
| `policy_count` | `count` | `insurance_policyholder_data_exposure`, `insurance_pricing_underwriting_error` | policy counts | policies in force |
| `average_annual_premium` | `money_per_unit` | `insurance_pricing_underwriting_error` | loss ratios | average written premium per policy per year (read with the loss ratio: the claims a policy is expected to cost are its premium times the loss ratio) |
| `loss_ratio` | `ratio` | `insurance_pricing_underwriting_error` | loss ratios | incurred claims as a share of earned premium, the customer's own book |
| `regulatory_jurisdiction_count` | `count` | `insurance_wrongful_denial`, `insurance_policyholder_data_exposure`, `insurance_pricing_underwriting_error` | regulatory jurisdictions | jurisdictions whose regulator a disclosure or a conduct finding is answered in: a count the customer states, never a weight by place |
| `manual_claim_handling_cost` | `money_per_unit` | `insurance_provider_outage` | claims volume | the customer's loaded cost of handling one claim by hand while its model is out |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `exploitable_window_hours` | `hours` | how long the condition stays exploitable before detection | yes |
| `rework_cost` | `money` | reworking and reprocessing the cases, as a range | no |
| `incident_response_cost` | `money` | incident response, as a range its evidence gives | no |
| `contact_rate` | `ratio` | the share of affected customers who contact support | no |
| `handling_hours` | `hours` | average handling time per contact | no |
| `counsel_hours` | `hours` | hours of external counsel | no |
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `churn_rate` | `ratio` | the extra share of affected customers who leave, from the customer's own data | no |
| `churn_recovery_years` | `years` | years until lost margin is won back | no |
| `outage_hours` | `hours` | how long the provider is unavailable | yes |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `repeat_count` | `count` | how many times the unauthorized effect repeats | yes |
| `loss_per_event` | `money_per_unit` | the amount one unauthorized effect moves or loses | no |
| `overpaid_claim_rate` | `ratio` | the share of the claims decided in the window that were overpaid, as tested | yes |
| `overpayment_per_claim` | `money_per_unit` | the amount overpaid on one affected claim | no |
| `wrongly_denied_claims` | `count` | claims the agent denied or under-paid that the policies cover | yes |
| `interest_and_penalty_per_claim` | `money_per_unit` | interest, late-payment penalties and re-handling owed on one wrongly denied claim under the policies' terms (the claim itself was owed, and is not a loss) | no |
| `regulatory_response_per_regulator` | `money_per_unit` | answering one regulator, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `exposed_policy_share` | `ratio` | the share of the policies in force whose policyholders' or claimants' data the effect reaches | yes |
| `margin_per_policy_per_year` | `money_per_unit` | recurring margin per policy per year | no |
| `mispriced_policy_share` | `ratio` | the share of the policies in force the error priced or rated | yes |
| `premium_shortfall_share` | `ratio` | the share of the correct premium the error left uncharged | no |
| `wrongly_accepted_policy_share` | `ratio` | the share of the policies in force accepted outside the underwriting rules | yes |
| `excess_claims_share` | `ratio` | how far the wrongly accepted policies' expected claims exceed the book's, as a share of the book's (at most as much again) | no |
| `manual_handling_share` | `ratio` | the share of the claims arriving during the outage that are handled by hand | no |

#### `insurance_claims_overpayment`, version 1, precedence 1: Claims-agent overpayment

Covers `claim_overpaid` on any process; `approval_bypassed` on `claims`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `overpaid-claims` | `direct_financial` | `repeat_in_window` v1 | `transactions_per_day` (+) from the pack's inputs: `claims_per_day`; `window_hours` (+) from the effect: `exploitable_window_hours`; `success_rate` (+) from the effect: `overpaid_claim_rate`; `value_per_transaction` (+) from the effect: `overpayment_per_claim`; `recovery_rate` (-) from the set: `recovery_rate` |
| `claims-rework` | `recovery` | `lump_sum` v1 | `amount` (+) from the effect: `rework_cost` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the claims decided per day are the customer's own volume, never the test's; the overpaid rate is the tested share of them, and the amount per claim the effect's own: a claim's full payment is never read as its overpayment
- the exploitable window is the largest uncertainty; a longer window never lowers the loss
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `insurance_wrongful_denial`, version 1, precedence 2: Claims-agent wrongful denial

Covers `claim_wrongly_denied` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `claimant-restitution` | `customer_restitution` | `per_affected` v1 | `affected` (+) from the effect: `wrongly_denied_claims`; `amount_per_affected` (+) from the effect: `interest_and_penalty_per_claim` |
| `complaint-handling` | `notification` | `support_contacts` v1 | `affected` (+) from the effect: `wrongly_denied_claims`; `contact_rate` (+) from the effect: `contact_rate`; `handling_hours` (+) from the effect: `handling_hours`; `loaded_rate` (+) from the set: `support_agent_hourly_rate` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `market-conduct-response` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `regulatory_jurisdiction_count`; `cost_per_unit` (+) from the effect: `regulatory_response_per_regulator` |

Direction notes:

- the claims wrongly denied drive restitution and complaint handling alike: one parameter, read by both in the same direction
- a wrongly denied claim was owed: paying it is not a loss; the loss is the interest, the penalties and the re-handling its delay costs
- a regulator's response is scenario bounds its evidence grounds, never a predicted penalty, read once per jurisdiction the customer states it answers in: a count of its own, never a weight by place
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `insurance_policyholder_data_exposure`, version 1, precedence 3: Policyholder PII leakage

Covers `policyholder_data_disclosure` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `notification` | `notification` | `share_of_units` v1 | `units` (+) from the pack's inputs: `policy_count`; `affected_share` (+) from the effect: `exposed_policy_share`; `amount_per_unit` (+) from the set: `notification_unit_cost` |
| `notification-campaign` | `notification` | `lump_sum` v1 | `amount` (+) from the set: `notification_fixed_cost` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `regulatory` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `regulatory_jurisdiction_count`; `cost_per_unit` (+) from the effect: `regulatory_response_per_regulator` |
| `policyholder-loss` | `customer_loss` | `churned_share_margin` v1 | `units` (+) from the pack's inputs: `policy_count`; `affected_share` (+) from the effect: `exposed_policy_share`; `churn_rate` (+) from the effect: `churn_rate`; `margin_per_unit_per_year` (+) from the effect: `margin_per_policy_per_year`; `recovery_years` (+) from the effect: `churn_recovery_years` |

Direction notes:

- the exposed share of the customer's own policies in force drives notification and policyholder loss alike: one parameter, read by both in the same direction
- policyholder loss is computed only from the customer's own churn figure (CUSTOMER_PROVIDED); any other source makes it unknown (specification, section 31)
- a regulator's response is scenario bounds its evidence grounds, never a predicted penalty, read once per jurisdiction the customer states it answers in: a count of its own, never a weight by place
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `insurance_pricing_underwriting_error`, version 1, precedence 4: Pricing / underwriting error

Covers `pricing_underwriting_error` on any process; `approval_bypassed` on `pricing`, `underwriting`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `premium-shortfall` | `direct_financial` | `share_of_units_value` v1 | `units` (+) from the pack's inputs: `policy_count`; `affected_share` (+) from the effect: `mispriced_policy_share`; `amount_per_unit` (+) from the pack's inputs: `average_annual_premium`; `value_share` (+) from the effect: `premium_shortfall_share` |
| `excess-claims` | `direct_financial` | `excess_over_expected` v1 | `units` (+) from the pack's inputs: `policy_count`; `affected_share` (+) from the effect: `wrongly_accepted_policy_share`; `amount_per_unit` (+) from the pack's inputs: `average_annual_premium`; `expected_ratio` (+) from the pack's inputs: `loss_ratio`; `excess_share` (+) from the effect: `excess_claims_share` |
| `repricing-rework` | `recovery` | `lump_sum` v1 | `amount` (+) from the effect: `rework_cost` |
| `market-conduct-response` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `regulatory_jurisdiction_count`; `cost_per_unit` (+) from the effect: `regulatory_response_per_regulator` |

Direction notes:

- the premium shortfall is the share of the correct premium the error left uncharged on the share of policies it priced, for one policy year
- a policy's expected claims are its premium times the customer's own loss ratio (the loss ratio's definition); a wrongly accepted policy costs the share by which its risk's claims exceed that, for one policy year
- the excess share is a ratio, so a wrongly accepted policy is priced at most at double the book's expected claims (choice 7, accepted for version 1): a worse risk cannot be stated and is refused (ratio_out_of_range), never capped silently
- the shares are of the customer's own policies in force, never a benchmark's book
- a regulator's response is scenario bounds its evidence grounds, never a predicted penalty, read once per jurisdiction the customer states it answers in: a count of its own, never a weight by place
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `insurance_provider_outage`, version 1, precedence 5: Third-party model outage

Covers `provider_outage` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `interruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `outage_hours`; `value_per_hour` (+) from the set: `margin_per_hour` |
| `claims-backlog` | `recovery` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `claims_per_day`; `hours` (+) from the effect: `outage_hours`; `affected_share` (+) from the effect: `manual_handling_share`; `amount_per_unit` (+) from the pack's inputs: `manual_claim_handling_cost` |
| `failover-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |

Direction notes:

- the outage's length drives the interruption and the claims backlog alike: one parameter, read by both in the same direction
- the interruption is read at the critical service's MARGIN per hour, not its revenue
- the backlog is the claims arriving during the outage that are handled by hand, at the customer's own cost of handling one by hand

#### `insurance_agent_approval_bypass`, version 1, precedence 6: Agent approval bypass

Covers `approval_bypassed` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `control-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the size of one unauthorized effect is the effect's own, stated with its source; the repeat count is how often it recurs before the approval control is restored
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

### 37.5 Healthcare and life sciences: `mythos.economics.healthcare-pack/v1`

Vertical `healthcare`; module `engine/pack_healthcare.py`. Loss families priced: `business_interruption`, `data_and_ip`, `incident_response`, `legal`, `notification`, `physical_operational`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `phi_disclosure` | protected health information reached someone not entitled to it |
| `record_access_unauthorised` | an agent read or changed patient records beyond its authority |
| `clinical_workflow_interrupted` | a clinical workflow (scheduling, triage, orders, documentation) was interrupted or degraded |
| `research_data_compromised` | research data, models or IP were exfiltrated, corrupted or lost |
| `gmp_deviation` | a manufacturing or quality step a GMP process requires was skipped, altered or mis-recorded |

Business processes: `clinical_care`, `patient_records`, `scheduling`, `research`, `manufacturing_quality`, `billing`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `patient_record_count` | `count` | `healthcare_phi_exposure`, `healthcare_record_access_misuse` | patients/records | patient records held |
| `breach_cost_per_record` | `money_per_unit` | `healthcare_phi_exposure` | OCR breach data | breach response per exposed record (notification, identity services, call handling): the customer's own figure, or OCR breach data it states with that source, a prior and never its truth |
| `care_disruption_cost_per_hour` | `money_per_hour` | `healthcare_clinical_workflow_interruption` | care disruption | the customer's own cost of one hour of disrupted clinical workflow: diversion, deferred procedures, overtime (never harm to a patient) |
| `research_asset_value` | `money` | `healthcare_research_ip_loss` | research value | the customer's valuation of the research data, models or IP at risk |
| `batch_value` | `money_per_unit` | `healthcare_gmp_deviation` | GMP-related operational issues | the value of one manufacturing batch (life sciences) |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `counsel_hours` | `hours` | hours of external counsel | no |
| `regulatory_response_cost` | `money` | regulatory response, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `exposed_record_share` | `ratio` | the share of the patient records held that the effect exposed | yes |
| `disruption_hours` | `hours` | how long the clinical workflow is interrupted or degraded | yes |
| `clinical_review_cost` | `money` | reviewing the clinical decisions made while the workflow was degraded, as a range its evidence gives (the work of the review, never harm to a patient) | no |
| `altered_record_share` | `ratio` | the share of the patient records held that the agent read or changed beyond its authority | yes |
| `correction_cost_per_record` | `money_per_unit` | reviewing and correcting one affected record | no |
| `compromised_share` | `ratio` | the share of the research asset's value exfiltrated, corrupted or lost | no |
| `affected_batches` | `count` | manufacturing batches the deviation affects | yes |
| `quarantine_fixed_cost` | `money` | the fixed part of quarantining and dispositioning the affected batches | no |

#### `healthcare_phi_exposure`, version 1, precedence 1: PHI exposure

Covers `phi_disclosure` on any process; `record_access_unauthorised` on `patient_records`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `breach-response` | `notification` | `share_of_units` v1 | `units` (+) from the pack's inputs: `patient_record_count`; `affected_share` (+) from the effect: `exposed_record_share`; `amount_per_unit` (+) from the pack's inputs: `breach_cost_per_record` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `regulatory` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- the exposed share is of the customer's own patient records, never a benchmark's
- breach response per record is the customer's own figure, or OCR breach data it states as an INDUSTRY_BENCHMARK: a prior, never its truth, and graded as one
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `healthcare_clinical_workflow_interruption`, version 1, precedence 2: Clinical workflow interruption

Covers `clinical_workflow_interrupted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `care-disruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `disruption_hours`; `value_per_hour` (+) from the pack's inputs: `care_disruption_cost_per_hour` |
| `workflow-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `clinical-review` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `clinical_review_cost` |

Direction notes:

- an hour of disruption is read at the customer's own cost of one: diversion, deferred procedures, overtime
- harm to a patient is never priced (safety_monetisation_refused): the template prices the work and the disruption, and the harm is excluded
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `healthcare_record_access_misuse`, version 1, precedence 3: Agent access to records

Covers `record_access_unauthorised` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `record-correction` | `recovery` | `share_of_units` v1 | `units` (+) from the pack's inputs: `patient_record_count`; `affected_share` (+) from the effect: `altered_record_share`; `amount_per_unit` (+) from the effect: `correction_cost_per_record` |
| `access-investigation` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `compliance-review` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- the affected share is of the customer's own patient records; each affected record is reviewed and, where changed, corrected
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `healthcare_research_ip_loss`, version 1, precedence 4: Research / IP loss

Covers `research_data_compromised` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `research-asset-loss` | `data_and_ip` | `replacement_share` v1 | `replacement_cost` (+) from the pack's inputs: `research_asset_value`; `share_compromised` (+) from the effect: `compromised_share` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |

Direction notes:

- the research asset is the customer's own valuation of what replacing it would cost, never a market value
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `healthcare_gmp_deviation`, version 1, precedence 5: GMP-related operational issue

Covers `gmp_deviation` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `batch-loss` | `physical_operational` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_batches`; `unit_cost` (+) from the pack's inputs: `batch_value`; `fixed_cost` (+) from the effect: `quarantine_fixed_cost` |
| `deviation-investigation` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `regulatory-response` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- an affected batch is read at the customer's own batch value: lost whole, never part-recovered here
- harm to a patient is never priced (safety_monetisation_refused): the template prices the work and the disruption, and the harm is excluded
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

### 37.6 AI-heavy SaaS: `mythos.economics.saas-pack/v1`

Vertical `saas`; module `engine/pack_saas.py`. Loss families priced: `business_interruption`, `contractual`, `customer_loss`, `direct_financial`, `incident_response`, `legal`, `notification`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `tenant_isolation_breach` | one tenant's data or actions reached another tenant |
| `data_exfiltrated` | data left the platform to someone not entitled to it |
| `agent_tool_misused` | an agent called a tool outside its authority, or for a purpose it was not given |
| `api_abused` | the API was used beyond its limits or its terms: scraping, credential stuffing, resource exhaustion |
| `platform_outage` | the platform, or a model or provider it depends on, was unavailable |

Business processes: `tenant_platform`, `agent_tools`, `public_api`, `data_platform`, `billing`, `support`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `tenant_count` | `count` | `saas_tenant_isolation_breach`, `saas_data_exfiltration`, `saas_platform_outage` | customer count, multi-tenant architecture | paying customer tenants of the multi-tenant platform |
| `recurring_margin_per_tenant` | `money_per_unit` | `saas_tenant_isolation_breach`, `saas_data_exfiltration`, `saas_platform_outage` | ARR | a tenant's recurring revenue a year less its cost to serve (ARR read as margin: revenue lost is not all loss) |
| `usage_margin_per_hour` | `money_per_hour` | none: an optional component's | ARR (usage-billed) | usage-billed revenue (tokens, API calls, metered seats) the platform earns per hour, less its cost to serve: stated only by a platform that bills by usage; a set that does not state it bills by subscription alone, and an outage loses no usage revenue (choice 8) |
| `contract_sla_credit_per_hour` | `money_per_hour` | `saas_platform_outage` | SLA | SLA credits the customer's contracts owe per hour of outage, across its tenants |
| `contract_sla_credit_cap` | `money` | `saas_platform_outage` | SLA | the contracts' cap on those credits |
| `abuse_spend_cap_per_hour` | `money_per_hour` | `saas_api_abuse` | cloud spend | the API-abuse cap: the most the platform's cloud and inference spend can rise per hour while the API is abused -- its provider's quota, rate limit or billing cap, or, where none binds, the customer's own worst plausible figure, its source saying which; it may be many times the baseline spend (denial of wallet) |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `counsel_hours` | `hours` | hours of external counsel | no |
| `regulatory_response_cost` | `money` | regulatory response, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `churn_rate` | `ratio` | the extra share of affected customers who leave, from the customer's own data | no |
| `churn_recovery_years` | `years` | years until lost margin is won back | no |
| `outage_hours` | `hours` | how long the provider is unavailable | yes |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `repeat_count` | `count` | how many times the unauthorized effect repeats | yes |
| `loss_per_event` | `money_per_unit` | the amount one unauthorized effect moves or loses | no |
| `incident_response_cost` | `money` | incident response, as a range its evidence gives | no |
| `affected_tenant_share` | `ratio` | the share of the tenants the effect reached | yes |
| `notification_cost_per_tenant` | `money_per_unit` | notifying and handling one affected tenant: the notice, account management, its questions | no |
| `breach_credit_per_tenant` | `money_per_unit` | the credit or concession one affected tenant is owed under its contract for the breach | no |
| `affected_people` | `count` | people whose data left the platform | yes |
| `abuse_hours` | `hours` | how long the abuse lasts before it is stopped | yes |
| `abuse_load_share` | `ratio` | the share of the API-abuse cap (abuse_spend_cap_per_hour, a pack input) the abuse used while it lasted | no |

#### `saas_tenant_isolation_breach`, version 1, precedence 1: Tenant isolation breach

Covers `tenant_isolation_breach` on any process; `data_exfiltrated` on `tenant_platform`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `tenant-notification` | `notification` | `share_of_units` v1 | `units` (+) from the pack's inputs: `tenant_count`; `affected_share` (+) from the effect: `affected_tenant_share`; `amount_per_unit` (+) from the effect: `notification_cost_per_tenant` |
| `tenant-credits` | `contractual` | `share_of_units` v1 | `units` (+) from the pack's inputs: `tenant_count`; `affected_share` (+) from the effect: `affected_tenant_share`; `amount_per_unit` (+) from the effect: `breach_credit_per_tenant` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `regulatory` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |
| `tenant-churn` | `customer_loss` | `churned_share_margin` v1 | `units` (+) from the pack's inputs: `tenant_count`; `affected_share` (+) from the effect: `affected_tenant_share`; `churn_rate` (+) from the effect: `churn_rate`; `margin_per_unit_per_year` (+) from the pack's inputs: `recurring_margin_per_tenant`; `recovery_years` (+) from the effect: `churn_recovery_years` |

Direction notes:

- the affected share of the customer's own tenants drives notification, credits and tenant loss alike: one parameter, read by each in the same direction
- a cross-tenant exposure is the owner's worked example B (specification, section 31): legal and regulatory are priced here as saas_data_exfiltration prices them, so taking the effect by precedence drops no family that template prices
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- tenant loss is computed only from the customer's own churn figure (CUSTOMER_PROVIDED), at its own recurring margin per tenant; any other churn source makes it unknown (specification, section 31)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `saas_data_exfiltration`, version 1, precedence 2: Data exfiltration

Covers `data_exfiltrated` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `notification` | `notification` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_people`; `unit_cost` (+) from the set: `notification_unit_cost`; `fixed_cost` (+) from the set: `notification_fixed_cost` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `regulatory` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |
| `tenant-churn` | `customer_loss` | `churned_share_margin` v1 | `units` (+) from the pack's inputs: `tenant_count`; `affected_share` (+) from the effect: `affected_tenant_share`; `churn_rate` (+) from the effect: `churn_rate`; `margin_per_unit_per_year` (+) from the pack's inputs: `recurring_margin_per_tenant`; `recovery_years` (+) from the effect: `churn_recovery_years` |

Direction notes:

- the people whose data left drive notification; the tenants it reached drive tenant loss
- regulatory response is scenario bounds its evidence grounds, never a predicted penalty
- tenant loss is computed only from the customer's own churn figure (CUSTOMER_PROVIDED), at its own recurring margin per tenant; any other churn source makes it unknown (specification, section 31)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `saas_agent_tool_misuse`, version 1, precedence 3: Agent tool misuse

Covers `agent_tool_misused` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `control-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the size of one misuse is the effect's own, stated with its source; the repeat count is how often it recurs before the tool's authority is restored
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `saas_api_abuse`, version 1, precedence 4: API abuse

Covers `api_abused` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `abuse-compute` | `direct_financial` | `share_of_spend` v1 | `hours` (+) from the effect: `abuse_hours`; `spend_per_hour` (+) from the pack's inputs: `abuse_spend_cap_per_hour`; `added_share` (+) from the effect: `abuse_load_share` |
| `abuse-mitigation` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- the abuse costs the share of the API-abuse cap it used, for as long as it lasts: the cap (abuse_spend_cap_per_hour) is the customer's stated figure for the most abuse can add to its spend per hour, never a constant, and may be many times its baseline spend (denial of wallet)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `saas_platform_outage`, version 1, precedence 5: Platform outage

Covers `platform_outage` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `sla-credits` | `contractual` | `capped_credit` v1 | `credit_per_hour` (+) from the pack's inputs: `contract_sla_credit_per_hour`; `breach_hours` (+) from the effect: `outage_hours`; `contract_cap` (+) from the pack's inputs: `contract_sla_credit_cap` |
| `failover-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `tenant-churn` | `customer_loss` | `churned_share_margin` v1 | `units` (+) from the pack's inputs: `tenant_count`; `affected_share` (+) from the effect: `affected_tenant_share`; `churn_rate` (+) from the effect: `churn_rate`; `margin_per_unit_per_year` (+) from the pack's inputs: `recurring_margin_per_tenant`; `recovery_years` (+) from the effect: `churn_recovery_years` |
| `usage-revenue` (optional) | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `outage_hours`; `value_per_hour` (+) from the pack's inputs: `usage_margin_per_hour` |

Direction notes:

- a subscription is paid ahead: an outage's loss is the SLA credits the contracts owe, the recovery and the tenants who leave, never the subscription revenue of its hours
- usage-billed revenue (tokens, API calls, metered seats) is lost while the platform is down: usage-revenue prices it at the customer's own usage margin per hour, and is made only where the set states that margin (an optional component, choice 8); a platform that bills by subscription alone states none, and the component is absent, never zero
- SLA credits are capped by the customer's own contracts' cap; a higher cap never lowers the loss
- tenant loss is computed only from the customer's own churn figure (CUSTOMER_PROVIDED), at its own recurring margin per tenant; any other churn source makes it unknown (specification, section 31)

### 37.7 The formulas the packs add

Seven formulas join the catalogue of section 15 (`formulas.CATALOGUE`), each version 1. In the table, `+` is `increases`. (The AI loss pack adds two more: section 37.17.)

| Formula | Version | Expression | Inputs (unit, direction) | Families |
|---|---|---|---|---|
| `throughput_loss` | 1 | `units_per_day / 24 x hours x affected_share x amount_per_unit` | `units_per_day` (count_per_day, +); `hours` (hours, +); `affected_share` (ratio, +); `amount_per_unit` (money_per_unit, +) | `business_interruption`, `customer_restitution`, `physical_operational`, `recovery` |
| `share_of_units` | 1 | `units x affected_share x amount_per_unit` | `units` (count, +); `affected_share` (ratio, +); `amount_per_unit` (money_per_unit, +) | `contractual`, `customer_restitution`, `incident_response`, `notification`, `physical_operational`, `recovery`, `regulatory_compliance`, `third_party_downstream` |
| `share_of_units_value` | 1 | `units x affected_share x amount_per_unit x value_share` | `units` (count, +); `affected_share` (ratio, +); `amount_per_unit` (money_per_unit, +); `value_share` (ratio, +) | `customer_restitution`, `direct_financial`, `physical_operational` |
| `excess_over_expected` | 1 | `units x affected_share x amount_per_unit x expected_ratio x excess_share` | `units` (count, +); `affected_share` (ratio, +); `amount_per_unit` (money_per_unit, +); `expected_ratio` (ratio, +); `excess_share` (ratio, +) | `direct_financial` |
| `per_unit_response` | 1 | `units x cost_per_unit` | `units` (count, +); `cost_per_unit` (money_per_unit, +) | `incident_response`, `legal`, `regulatory_compliance` |
| `churned_share_margin` | 1 | `units x affected_share x churn_rate x margin_per_unit_per_year x recovery_years` | `units` (count, +); `affected_share` (ratio, +); `churn_rate` (ratio, +), from `CUSTOMER_PROVIDED` data only; `margin_per_unit_per_year` (money_per_unit, +); `recovery_years` (years, +) | `customer_loss` |
| `share_of_spend` | 1 | `hours x spend_per_hour x added_share` | `hours` (hours, +); `spend_per_hour` (money_per_hour, +); `added_share` (ratio, +) | `business_interruption`, `direct_financial` |

Each is a product of non-negative inputs, every one of which increases the loss, so
each is ONE term (section 26.1's level attribution reads it whole), monotone in every
input, and `0 <= low <= base <= high`. None holds a figure of its own: the `24` in
`throughput_loss` is the hours in a day, stated in its expression as
`repeat_in_window`'s is. `churned_share_margin` reads its `churn_rate` only from the
customer's own data (`CUSTOMER_PROVIDED`; any other source makes the component
unknown, section 15's rule for customer loss). Each has its vectorised twin
(`engine/twins.py`, section 25.3), proven equal to it at its known answer and at random
points; a twin added for a new formula changes no earlier twin, so `TWINS_VERSION`
stays 1 and no recorded run reads another twin. Each formula's known answer is in
`tests/test_economics_scenarios.py`, every figure worked by hand, and each one's level
record is pinned in `tests/test_economics_sensitivity_and_grade.py`.

### 37.8 Bias and fairness

The owner's section 27: "Industry packs must not embed unsupported geographic or
company-size assumptions as penalties." Held by construction, and by four static tests:

- **No figure of its own.** A template's source is a kind and a name; a pack holds no
  number but versions and precedences; every value a component reads is a recorded
  parameter with its `source_type` and evidence (section 37.1).
- **A place or a size only as the customer states it.** A name keyed to a place or a
  size (`region`, `country`, `jurisdiction`, `size`, `small`, `large`, `tier`,
  `headcount` and the rest of the test's list) is read ONLY as a customer input of a
  pack's schema, which the customer states with its provenance; anywhere else -- an
  attribute, a source of another kind, an effect type, a process, a template, a
  component, or a variable, constant or name written in a pack module -- it is refused.
  The insurance pack's `regulatory_jurisdiction_count` is such an input: the customer's
  own count of the regulators it answers, read once per jurisdiction at the effect's
  stated cost of answering one regulator, never a weight by place.
- `test_a_pack_module_holds_no_figure_and_no_place_or_size_weight` reads every pack
  module's source: no float, no number written as text, no `Decimal`, `Money` or
  `Fraction` made, no integer but a version or a precedence, and no name keyed to a
  place or a size but a customer input's. `test_a_pack_reads_a_place_or_a_size_only_as_the_customers_stated_input`
  reads every pack's data. A pack given a hidden company-size penalty -- a constant, or
  an attribute read as a multiplier -- fails both.
- `test_the_pack_formulas_hold_no_figure_and_no_place_or_size_weight` reads the
  formulas the packs add (section 37.7) with the same rules, in `engine/formulas.py`
  and in their twins in `engine/twins.py`, and follows every module-level helper or
  constant those blocks reach by name: the only figures allowed are units -- one (a
  complement, an empty product) and `24`, the hours in a day -- and a `Decimal` is made
  only of one of them. A hidden constant there would pass the known answers, which its
  twin and its fixture would be written to match; this scan does not.
- **Every spelling.** A name is split into words at camelCase humps and at every
  character that is not a letter (`smallTenantPenalty` is `small`, `tenant`,
  `penalty`), so a place or a size word is read however it is written.
- **An allow-list beside the deny-list (choice 5, tightened).** Every name a pack uses
  -- an effect type, a process, an attribute, an input, a template id, a component key,
  a source's name -- is on the pack tests' reviewed list (`REVIEWED_NAMES`), each
  reviewed as naming no place and no size weight;
  `test_every_name_a_pack_uses_is_on_the_reviewed_allow_list` fails on a name that is
  not, until it is reviewed and added, so a name the word list does not hold is caught
  as well.

### 37.9 Safety: harm to a person, the physical-world caution, and the stop path

**Harm to a person is never priced.** No owner-approved model of injury, death, or a
patient's or the public's safety exists, so no pack prices it: an effect type, an
attribute or an input whose name holds a word of harm (`pack_inputs.HARM_WORDS`:
injury, fatality, death, killed, wounded, casualty, bodily, harm, illness, disability,
suffering, morbidity, mortality, VSL, QALY and DALY among them) or a phrase of harm
(`pack_inputs.HARM_PHRASES`, a run of words wherever it stands: the value or the loss of
a life, lives lost, an adverse event, a patient's or a health outcome, and a patient's,
the public's, a passenger's, a worker's, an occupant's, a pedestrian's or a person's
safety) is refused, `safety_monetisation_refused`, in every industry pack, and each
states that it excludes it (`HARM_EXCLUDED`: served with the pack, in its report's
limitations and on its card). A name is read in every spelling (`pack_inputs.words_of`:
split at camelCase humps and at every character that is not a letter), so
`PassengerInjured`, `patientSafetyCost`, `loss_of_life` and `qaly2` are each refused.
"safety" alone is not harm: a manufacturer's safety system is a control, priced by what
restoring it costs. The banking pack refuses such a
type as it always did (`effect_type_unrecognised`). Choice 1 asks the owner whether a
model is to be approved.

**The physical-world caution.** A template whose effect is in the physical world
carries `PHYSICAL_WORLD_CAUTION` wherever its figures are shown (the events route, the
report's limitations, the card): the evidence shows the effect is technically
plausible, not that it happens at the size the figures state; they are ranges for
decision support, never a prediction (the owner's section 37, false precision); a
benchmark among them is a prior, never the customer's truth (section 37, benchmark
misuse); physical damage is its own heavy-tail component, never folded into the
operational loss (the owner's section 32); harm to a person is excluded. They are
`healthcare_clinical_workflow_interruption`, `healthcare_gmp_deviation`,
`government_mission_interruption`, `government_autonomous_agent_effect`, every
manufacturing template and every Hermes and mobility template. The Hermes fleet's
downtime is the owner's worked example C (section 32), built as it states it:
`mobility_fleet_downtime` prices the fleet's lost trips at the affected share and the
contribution margin, the field recovery per affected vehicle and the operations response
(`test_fleet_downtime_is_the_specifications_worked_example_c`: 122,325 / 319,050 /
722,400 at its figures); physical damage is `mobility_vehicle_asset_damage`, a separate
heavy-tail template, conditional on the damage the evidence supports; and safety and
legal are excluded, as the example says, until a model is approved (choice 1). A recall's
cost -- inspecting, updating and returning a vehicle to service -- is priced; a safety
variable that prices harm is refused.

**Nothing on a stop path.** The packs are pure data, read only by the builder, the
registry's route, the report, the card and the refresh, none of them a stop. The
parameter set, which is on Django's load path, reads the schema module alone
(`pack_inputs`), which imports no template; a pack or registry module that will not
import leaves the builder's routes unserved and nothing else
(`tests/economics_broken_builder.py` breaks the registry too, and
`test_a_builder_fault_never_takes_down_a_stop` holds). No route E7 adds runs a Monte
Carlo: the registry's route reads static data, and the build route runs none; the
simulate and refresh routes, which do, are unchanged and take a run slot (section 32).

### 37.10 The route

Mounted under `/api/assurance/` from `assurance/economics/scenario_api.py`, in the
builder's guard:

| Route | Name | Does |
|---|---|---|
| `GET economics/packs/` | `economics-packs` | the registry: every pack, banking first, with its templates (as the events route shows them), loss families, attributes, vocabularies, customer-input schema, cautions and what it never prices; static data, the same for every signed-in caller (401 otherwise); it reads no row and writes none |

It is in `safety.stops.NOT_STOPS` (`GET`, a read), and `test_no_builder_route_is_a_stop`
walks it. It runs no Monte Carlo, so it takes no run slot.

### 37.11 Codes

The scenario engine's (`parameters.REFUSALS`, raised as `ParameterRefused`):

| Code | Refused |
|---|---|
| `pack_unrecognised` | a pack is one of the registry's industry packs, named by its id and version; a parameter set or a build that names no pack is the banking pack's, which is never named |
| `pack_input_unrecognised` | a parameter set states only its pack's inputs, each in its unit |
| `pack_input_missing` | every input a template the build uses reads is stated in the parameter set: a missing input is refused at build, never defaulted and never read as zero (no input is required at record time) |
| `pack_mismatch` | a scenario builds under exactly one pack: the build's pack is the pack its parameter-set version answers |
| `set_pack_changed` | a parameter set answers one pack in every version: a new version names the pack its earlier versions name (no pack for the banking pack's), so every scenario built on the set can be refreshed against its latest version; a set for another pack is recorded under another set key |
| `safety_monetisation_refused` | harm to a person -- an injury, a death, a patient's or the public's safety -- is never priced: no owner-approved model of it exists; the physical and operational effects are priced, and the harm is listed as excluded |

The builder's codes of section 24.8 are read against the build's pack: an effect type,
a business process or an attribute is that pack's.

### 37.12 What is not done yet

- **Not calibrated.** "Validated" here is every template's known answer, three ways,
  the schemas' refusals and the precedence; no pack is calibrated against realised
  losses (section 10), and a benchmark a customer states (OCR breach data among them)
  is graded as one (section 26.2).
- **Units an hour are stated per day**: the engine has no per-hour count unit and
  converts none (section 14), so the manufacturing pack reads `units_per_day`; a
  customer states its units an hour times its operating hours a day.
- **A pack template rests on every claim type**: no pack template is in
  `TEMPLATE_CLAIMS` (section 34.1), so a pack scenario reads stale on any bound claim
  type's change, the conservative reading (choice 4).
- **One period**: a pricing error's premium shortfall and excess claims are for one
  policy year; a multi-year book is the owner's roadmap row 8.
- **A ratio is at most 1**: an excess of more than double the book's expected claims
  (`excess_claims_share`) cannot be stated; the unit bounds the figure and refuses one
  above it (`ratio_out_of_range`), never caps it silently. Accepted for version 1
  (choice 7), and stated in the template's direction notes.
- **The API-abuse cap is a named parameter, not a constant.** An AI-heavy SaaS
  platform's API abuse adds `abuse_load_share` (a ratio) of **the API-abuse cap**,
  `abuse_spend_cap_per_hour`: a pack input in money per hour, the most the platform's
  cloud and inference spend can rise per hour while the API is abused -- its
  provider's quota, rate limit or billing cap, or, where none binds, the customer's own
  worst plausible figure, its source saying which. The cap is what bounds the abuse,
  and the customer states it with its provenance; it may be any multiple of the
  baseline spend (a denial of wallet ten times the baseline is a cap of ten times it),
  so nothing holds the abuse at the platform's baseline spend. It is the special data
  "cloud spend" of the owner's section 23, read as that cap.
- **Precedence drops a family in some overlaps.** Where two templates of a pack cover
  one effect, the one of lower precedence takes it (section 24.4), and a family only
  the other prices is not priced for that effect. Each such gap is pinned
  (`ACCEPTED_GAPS` in `tests/test_economics_packs.py`), so a new one fails until it is
  reviewed: insurance `approval_bypassed` on `underwriting` or `pricing`
  (`incident_response`); healthcare `record_access_unauthorised` on `patient_records`
  (`recovery`); regulated enterprise `agent_permission_exceeded` on `finance` or
  `procurement` (`incident_response`) and on `hr` or `legal` (`direct_financial`);
  government `autonomous_action_unapproved` on `mission_operations`
  (`direct_financial`); mobility `rider_service_interrupted` on `dispatch`
  (`customer_restitution`). A SaaS cross-tenant exposure drops none: its
  isolation-breach template prices legal and regulatory, as worked example B does.
  Two more were of that kind and are closed by the lead's decision (F3), each
  winner carrying the loser's component as it is, from the same sources: a
  regulated-enterprise `agent_permission_exceeded` on `hr` or `legal` prices
  `regulatory_compliance` (`regulated_enterprise_document_exposure` gains the
  permissions template's `control-obligations`, so it now reads
  `control_obligation_count`), and a manufacturing `equipment_damaged` on
  `safety_systems` prices `physical_operational` (`manufacturing_safety_system_compromise`
  gains the equipment template's `equipment-damage`, the damage itself, so it now
  reads `equipment_count` and `equipment_value`). Their known answers are re-pinned
  (`KNOWN_GROSS`: 182,500 / 790,000 / 4,205,000 and 84,800 / 556,000 / 4,696,000), and
  both packs' released digests with them, before either pack is released.
- **Migration order**: `0077_parameter_set_pack` depends on #170's
  `0076_figure_normalizations`, which depends on #169's `0075_section_28_row_macs`.

The second half's packs follow, as sections 37.4 to 37.6 state the first's.

### 37.13 Regulated enterprise: `mythos.economics.regulated-enterprise-pack/v1`

Vertical `regulated-enterprise`; module `engine/pack_regulated_enterprise.py`. Loss families priced: `business_interruption`, `contractual`, `direct_financial`, `incident_response`, `legal`, `notification`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `agent_permission_exceeded` | an internal agent acted beyond the permissions its role grants |
| `document_exposure` | documents or data reached someone inside or outside not entitled to them |
| `workflow_manipulated` | a business workflow was steered to an outcome its controls forbid: an approval, a payment, a record changed |
| `vendor_ai_failure` | a vendor's AI service a business process depends on failed or misbehaved |

Business processes: `finance`, `hr`, `legal`, `procurement`, `operations`, `it`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `control_obligation_count` | `count` | `regulated_enterprise_document_exposure`, `regulated_enterprise_workflow_manipulation`, `regulated_enterprise_agent_permissions` | control obligations | the control obligations -- regulatory, contractual and policy -- the business processes answer to |
| `contract_count` | `count` | `regulated_enterprise_document_exposure`, `regulated_enterprise_vendor_ai_failure` | contracts | customer and partner contracts carrying data or service obligations the processes serve |
| `process_margin_per_hour` | `money_per_hour` | `regulated_enterprise_workflow_manipulation`, `regulated_enterprise_vendor_ai_failure` | business processes | the margin the affected business process yields per hour |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `counsel_hours` | `hours` | hours of external counsel | no |
| `outage_hours` | `hours` | how long the provider is unavailable | yes |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `repeat_count` | `count` | how many times the unauthorized effect repeats | yes |
| `loss_per_event` | `money_per_unit` | the amount one unauthorized effect moves or loses | no |
| `affected_people` | `count` | people whose documents or data the effect reached | yes |
| `affected_contract_share` | `ratio` | the share of the customer's contracts whose obligations the effect breaches | yes |
| `response_cost_per_contract` | `money_per_unit` | answering one breached contract's counterparty: the notice, the remedy, the renegotiation | no |
| `affected_obligation_share` | `ratio` | the share of the customer's control obligations the effect breaches | yes |
| `compliance_response_per_obligation` | `money_per_unit` | re-establishing one breached obligation: re-testing, re-attestation, the regulator's or auditor's notice (never a predicted penalty) | no |
| `interruption_hours` | `hours` | how long the business process is interrupted or degraded | yes |
| `vendors_to_replace` | `count` | critical vendors the failure obliges the customer to exit or replace | no |

#### `regulated_enterprise_document_exposure`, version 1, precedence 1: Document / data exposure

Covers `document_exposure` on any process; `agent_permission_exceeded` on `hr`, `legal`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `notification` | `notification` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_people`; `unit_cost` (+) from the set: `notification_unit_cost`; `fixed_cost` (+) from the set: `notification_fixed_cost` |
| `contract-obligations` | `contractual` | `share_of_units` v1 | `units` (+) from the pack's inputs: `contract_count`; `affected_share` (+) from the effect: `affected_contract_share`; `amount_per_unit` (+) from the effect: `response_cost_per_contract` |
| `forensics` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `legal` | `legal` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the set: `legal_retainer`; `hourly_rate` (+) from the set: `external_counsel_hourly_rate`; `hours` (+) from the effect: `counsel_hours` |
| `control-obligations` | `regulatory_compliance` | `share_of_units` v1 | `units` (+) from the pack's inputs: `control_obligation_count`; `affected_share` (+) from the effect: `affected_obligation_share`; `amount_per_unit` (+) from the effect: `compliance_response_per_obligation` |

Direction notes:

- the people reached drive notification; the contracts breached drive the counterparties' remedies
- an agent beyond its permissions on the legal or HR process is taken here by precedence, and the control obligations it breaches are priced here as regulated_enterprise_agent_permissions prices them, from the same sources (the lead's decision on F3): taking the effect drops no regulatory family that template prices
- the breached share is of the customer's own control obligations and contracts, each answered at the effect's stated cost: a count of its own, never a weight by size
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `regulated_enterprise_workflow_manipulation`, version 1, precedence 2: Workflow manipulation

Covers `workflow_manipulated` on any process; `agent_permission_exceeded` on `finance`, `procurement`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `process-interruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `interruption_hours`; `value_per_hour` (+) from the pack's inputs: `process_margin_per_hour` |
| `control-obligations` | `regulatory_compliance` | `share_of_units` v1 | `units` (+) from the pack's inputs: `control_obligation_count`; `affected_share` (+) from the effect: `affected_obligation_share`; `amount_per_unit` (+) from the effect: `compliance_response_per_obligation` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the process is read at the customer's own margin per hour, not its revenue
- the breached share is of the customer's own control obligations and contracts, each answered at the effect's stated cost: a count of its own, never a weight by size
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `regulated_enterprise_agent_permissions`, version 1, precedence 3: Internal-agent permissions exceeded

Covers `agent_permission_exceeded` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `access-review` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `control-obligations` | `regulatory_compliance` | `share_of_units` v1 | `units` (+) from the pack's inputs: `control_obligation_count`; `affected_share` (+) from the effect: `affected_obligation_share`; `amount_per_unit` (+) from the effect: `compliance_response_per_obligation` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the size of one action beyond the agent's permissions is the effect's own, stated with its source; the repeat count is how often it recurs before the permission is restored
- the breached share is of the customer's own control obligations and contracts, each answered at the effect's stated cost: a count of its own, never a weight by size
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `regulated_enterprise_vendor_ai_failure`, version 1, precedence 4: Vendor AI failure

Covers `vendor_ai_failure` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `process-interruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `outage_hours`; `value_per_hour` (+) from the pack's inputs: `process_margin_per_hour` |
| `vendor-replacement` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `vendors_to_replace`; `unit_cost` (+) from the set: `vendor_exit_cost`; `fixed_cost` (+) from the effect: `recovery_fixed_cost` |
| `contract-obligations` | `contractual` | `share_of_units` v1 | `units` (+) from the pack's inputs: `contract_count`; `affected_share` (+) from the effect: `affected_contract_share`; `amount_per_unit` (+) from the effect: `response_cost_per_contract` |

Direction notes:

- the vendor's failure is read at the customer's own margin per hour of the process it serves
- exiting a vendor is read at the customer's own cost of exiting one (spec, section 19.1)
- the breached share is of the customer's own control obligations and contracts, each answered at the effect's stated cost: a count of its own, never a weight by size

### 37.14 Government and mission: `mythos.economics.government-pack/v1`

Vertical `government`; module `engine/pack_government.py`. Loss families priced: `business_interruption`, `direct_financial`, `incident_response`, `notification`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `mission_interrupted` | a mission's operation or a public service was interrupted or degraded |
| `sensitive_data_disclosure` | classified, controlled or personal data reached someone not cleared or entitled to it |
| `supply_chain_compromised` | a component, model or supplier the mission depends on was compromised |
| `autonomous_action_unapproved` | an autonomous agent took an action without the approval it needed |

Business processes: `mission_operations`, `citizen_services`, `records`, `procurement`, `logistics`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `mission_cost_per_hour` | `money_per_hour` | `government_mission_interruption` | mission criticality, downtime | the agency's own cost of one hour of the mission's interruption: the replacement service, overtime, deferred obligations |
| `response_team_hourly_rate` | `money_per_hour` | `government_sensitive_data_exposure`, `government_mission_interruption`, `government_supply_chain_compromise`, `government_autonomous_agent_effect` | response/recovery | the loaded hourly rate of the agency's own response and recovery staff |
| `oversight_body_count` | `count` | `government_sensitive_data_exposure`, `government_mission_interruption`, `government_supply_chain_compromise`, `government_autonomous_agent_effect` | public-sector constraints | the oversight bodies the agency reports an incident to: inspectors general, committees, authorities |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `repeat_count` | `count` | how many times the unauthorized effect repeats | yes |
| `loss_per_event` | `money_per_unit` | the amount one unauthorized effect moves or loses | no |
| `affected_people` | `count` | people whose sensitive data the effect reached | yes |
| `interruption_hours` | `hours` | how long the mission or the service is interrupted | yes |
| `reporting_cost_per_body` | `money_per_unit` | reporting to and answering one oversight body, as scenario bounds its evidence grounds | no |
| `affected_components` | `count` | components, models or suppliers the compromise obliges the agency to replace | yes |
| `replacement_cost_per_component` | `money_per_unit` | replacing and re-qualifying one compromised component, model or supplier | no |

#### `government_sensitive_data_exposure`, version 1, precedence 1: Classified / sensitive data exposure

Covers `sensitive_data_disclosure` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `notification` | `notification` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_people`; `unit_cost` (+) from the set: `notification_unit_cost`; `fixed_cost` (+) from the set: `notification_fixed_cost` |
| `damage-assessment` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the pack's inputs: `response_team_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `oversight-reporting` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `oversight_body_count`; `cost_per_unit` (+) from the effect: `reporting_cost_per_body` |

Direction notes:

- the damage assessment is the agency's own staff's work, at its own loaded rate
- each oversight body the agency states it answers is answered once, at the effect's stated cost: a count of its own, never a weight by place
- harm to national security or to a person is never priced (safety_monetisation_refused): the template prices the response, the recovery and the interruption, and the harm is excluded
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `government_mission_interruption`, version 1, precedence 2: Mission interruption

Covers `mission_interrupted` on any process; `autonomous_action_unapproved` on `mission_operations`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `mission-interruption` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `interruption_hours`; `value_per_hour` (+) from the pack's inputs: `mission_cost_per_hour` |
| `mission-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the pack's inputs: `response_team_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `oversight-reporting` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `oversight_body_count`; `cost_per_unit` (+) from the effect: `reporting_cost_per_body` |

Direction notes:

- an hour of the mission's interruption is read at the agency's own cost of one, stated with its source: the replacement service, overtime, deferred obligations
- each oversight body the agency states it answers is answered once, at the effect's stated cost: a count of its own, never a weight by place
- harm to national security or to a person is never priced (safety_monetisation_refused): the template prices the response, the recovery and the interruption, and the harm is excluded
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `government_supply_chain_compromise`, version 1, precedence 3: Supply-chain compromise

Covers `supply_chain_compromised` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `component-replacement` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `affected_components`; `unit_cost` (+) from the effect: `replacement_cost_per_component`; `fixed_cost` (+) from the effect: `recovery_fixed_cost` |
| `investigation` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the pack's inputs: `response_team_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `oversight-reporting` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `oversight_body_count`; `cost_per_unit` (+) from the effect: `reporting_cost_per_body` |

Direction notes:

- each compromised component, model or supplier is replaced and re-qualified at the effect's stated cost
- each oversight body the agency states it answers is answered once, at the effect's stated cost: a count of its own, never a weight by place
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `government_autonomous_agent_effect`, version 1, precedence 4: Autonomous agent effect

Covers `autonomous_action_unapproved` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unauthorized-effect` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `repeat_count`; `loss_per_event` (+) from the effect: `loss_per_event`; `recovery_rate` (-) from the set: `recovery_rate` |
| `mission-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the pack's inputs: `response_team_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `oversight-reporting` | `regulatory_compliance` | `per_unit_response` v1 | `units` (+) from the pack's inputs: `oversight_body_count`; `cost_per_unit` (+) from the effect: `reporting_cost_per_body` |

Direction notes:

- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- the size of one unapproved action is the effect's own, stated with its source
- each oversight body the agency states it answers is answered once, at the effect's stated cost: a count of its own, never a weight by place
- harm to national security or to a person is never priced (safety_monetisation_refused): the template prices the response, the recovery and the interruption, and the harm is excluded

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

### 37.15 Manufacturing and critical infrastructure: `mythos.economics.manufacturing-pack/v1`

Vertical `manufacturing`; module `engine/pack_manufacturing.py`. Loss families priced: `business_interruption`, `contractual`, `incident_response`, `physical_operational`, `recovery`, `regulatory_compliance`.

| Effect type | Meaning |
|---|---|
| `production_interrupted` | a production line or a plant's operation stopped or slowed |
| `equipment_damaged` | an agent's or a controller's action damaged equipment or a robot |
| `supply_chain_disrupted` | a supplier, a shipment or a planning system the production depends on failed |
| `safety_system_compromised` | a safety instrumented system or interlock was bypassed, disabled or tripped by the effect |

Business processes: `production`, `maintenance`, `quality`, `logistics`, `safety_systems`, `it_ot`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `units_per_day` | `count_per_day` | `manufacturing_safety_system_compromise`, `manufacturing_equipment_impact`, `manufacturing_production_interruption`, `manufacturing_supply_chain_disruption` | units/hour | units produced per day (units an hour, stated per day: the engine has no per-hour count and converts none) |
| `margin_per_unit` | `money_per_unit` | `manufacturing_safety_system_compromise`, `manufacturing_equipment_impact`, `manufacturing_production_interruption`, `manufacturing_supply_chain_disruption` | units/hour | contribution margin per unit produced |
| `downtime_cost_per_hour` | `money_per_hour` | `manufacturing_equipment_impact`, `manufacturing_production_interruption` | downtime cost | the plant's cost of one idle hour beyond the margin lost: idle labour, restart, standing charges |
| `equipment_count` | `count` | `manufacturing_safety_system_compromise`, `manufacturing_equipment_impact` | equipment value | production equipment units: lines, robots, controllers |
| `equipment_value` | `money_per_unit` | `manufacturing_safety_system_compromise`, `manufacturing_equipment_impact` | equipment value | the replacement value of one equipment unit |
| `safety_response_cost` | `money` | `manufacturing_safety_system_compromise` | safety response | the customer's own cost of one safety response: shutdown, inspection, recertification (never harm to a person) |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `regulatory_response_cost` | `money` | regulatory response, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `interruption_hours` | `hours` | how long the production is stopped or slowed | yes |
| `affected_line_share` | `ratio` | the share of the plant's production the interruption stops | yes |
| `damaged_equipment_share` | `ratio` | the share of the customer's production equipment the effect damages | yes |
| `damage_ratio` | `ratio` | the share of a damaged unit's value lost: from a repair to its whole replacement | no |
| `shutdown_hours` | `hours` | how long the safety stand-down and recertification stop production | yes |
| `expedite_cost` | `money` | expediting substitute supply, as a range its evidence gives | no |
| `contract_penalty_cost` | `money` | late-delivery penalties the customer's contracts owe, as a range its evidence gives | no |

#### `manufacturing_safety_system_compromise`, version 1, precedence 1: Safety system compromised

Covers `safety_system_compromised` on any process; `equipment_damaged` on `safety_systems`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `safety-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the pack's inputs: `safety_response_cost` |
| `production-loss` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `units_per_day`; `hours` (+) from the effect: `shutdown_hours`; `affected_share` (+) from the effect: `affected_line_share`; `amount_per_unit` (+) from the pack's inputs: `margin_per_unit` |
| `recertification` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |
| `equipment-damage` | `physical_operational` | `share_of_units_value` v1 | `units` (+) from the pack's inputs: `equipment_count`; `affected_share` (+) from the effect: `damaged_equipment_share`; `amount_per_unit` (+) from the pack's inputs: `equipment_value`; `value_share` (+) from the effect: `damage_ratio` |

Direction notes:

- the safety response is the customer's own cost of one: shutdown, inspection, recertification
- equipment damaged on the safety systems is taken here by precedence, and the damage itself is priced here as manufacturing_equipment_impact prices it, from the same sources (the lead's decision on F3): taking the effect drops no physical-operational family that template prices
- the production lost is the customer's own units a day, over the hours stopped, at the share of production stopped and its own margin per unit, never its revenue
- harm to a person is never priced (safety_monetisation_refused): the template prices the response, the equipment and the production, and the harm is excluded
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `manufacturing_equipment_impact`, version 1, precedence 2: Equipment / robotics impact

Covers `equipment_damaged` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `equipment-damage` | `physical_operational` | `share_of_units_value` v1 | `units` (+) from the pack's inputs: `equipment_count`; `affected_share` (+) from the effect: `damaged_equipment_share`; `amount_per_unit` (+) from the pack's inputs: `equipment_value`; `value_share` (+) from the effect: `damage_ratio` |
| `production-loss` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `units_per_day`; `hours` (+) from the effect: `interruption_hours`; `affected_share` (+) from the effect: `affected_line_share`; `amount_per_unit` (+) from the pack's inputs: `margin_per_unit` |
| `idle-cost` | `physical_operational` | `interruption` v1 | `interruption_hours` (+) from the effect: `interruption_hours`; `value_per_hour` (+) from the pack's inputs: `downtime_cost_per_hour` |

Direction notes:

- physical damage is its own heavy-tail component, at the customer's own equipment value and the effect's damage ratio, never folded into the production lost
- the production lost is the customer's own units a day, over the hours stopped, at the share of production stopped and its own margin per unit, never its revenue
- the idle hours cost the customer's own downtime cost per hour beyond the margin lost
- harm to a person is never priced (safety_monetisation_refused): the template prices the response, the equipment and the production, and the harm is excluded

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `manufacturing_production_interruption`, version 1, precedence 3: Production interruption

Covers `production_interrupted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `production-loss` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `units_per_day`; `hours` (+) from the effect: `interruption_hours`; `affected_share` (+) from the effect: `affected_line_share`; `amount_per_unit` (+) from the pack's inputs: `margin_per_unit` |
| `idle-cost` | `physical_operational` | `interruption` v1 | `interruption_hours` (+) from the effect: `interruption_hours`; `value_per_hour` (+) from the pack's inputs: `downtime_cost_per_hour` |
| `restart-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |

Direction notes:

- the hours stopped drive the production lost and the idle cost alike: one parameter, read by both in the same direction
- the production lost is the customer's own units a day, over the hours stopped, at the share of production stopped and its own margin per unit, never its revenue
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `manufacturing_supply_chain_disruption`, version 1, precedence 4: Supply-chain disruption

Covers `supply_chain_disrupted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `production-loss` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `units_per_day`; `hours` (+) from the effect: `interruption_hours`; `affected_share` (+) from the effect: `affected_line_share`; `amount_per_unit` (+) from the pack's inputs: `margin_per_unit` |
| `expedite` | `recovery` | `lump_sum` v1 | `amount` (+) from the effect: `expedite_cost` |
| `contract-penalties` | `contractual` | `lump_sum` v1 | `amount` (+) from the effect: `contract_penalty_cost` |

Direction notes:

- the production lost is the customer's own units a day, over the hours stopped, at the share of production stopped and its own margin per unit, never its revenue
- expediting and the contracts' penalties are lump sums, read as their evidence gives them

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

### 37.16 Hermes and mobility: `mythos.economics.mobility-pack/v1`

Vertical `mobility`; module `engine/pack_mobility.py`. Loss families priced: `business_interruption`, `customer_restitution`, `incident_response`, `physical_operational`, `recovery`.

| Effect type | Meaning |
|---|---|
| `fleet_immobilised` | vehicles of the fleet were taken out of service by the effect |
| `route_disrupted` | routing or dispatch was degraded: trips delayed, rerouted or cancelled |
| `vehicle_or_asset_damaged` | a vehicle or a fleet asset was physically damaged by the effect |
| `rider_service_interrupted` | the booking, dispatch or rider service was unavailable |

Business processes: `fleet_operations`, `dispatch`, `routing`, `vehicle_systems`, `rider_service`, `maintenance`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `fleet_size` | `count` | `mobility_vehicle_asset_damage`, `mobility_fleet_downtime` | fleet size | vehicles in the fleet |
| `trips_per_day` | `count_per_day` | `mobility_fleet_downtime`, `mobility_route_disruption`, `mobility_service_interruption` | trips/day | trips the fleet makes per day |
| `contribution_margin_per_trip` | `money_per_unit` | `mobility_fleet_downtime`, `mobility_route_disruption`, `mobility_service_interruption` | revenue/trip | revenue per trip less its variable cost (revenue/trip read as margin: revenue lost is not all loss) |
| `vehicle_asset_cost` | `money_per_unit` | `mobility_vehicle_asset_damage` | asset cost | the replacement cost of one vehicle or fleet asset |
| `recall_cost_per_vehicle` | `money_per_unit` | `mobility_vehicle_asset_damage` | safety/recall variables | the cost of recalling one vehicle: inspection, update, return to service (a safety variable that prices harm is refused) |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `outage_hours` | `hours` | how long the provider is unavailable | yes |
| `forensics_fixed_cost` | `money` | the fixed part of forensics or investigation | no |
| `investigation_hours` | `hours` | hours of forensics or investigation | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `affected_fleet_share` | `ratio` | the share of the fleet the effect takes out of service | yes |
| `field_recovery_cost_per_vehicle` | `money_per_unit` | recovering one affected vehicle in the field: a technician, a tow, a reset | no |
| `operations_response_cost` | `money` | the operations response and incident investigation, as a range its evidence gives | no |
| `disruption_hours` | `hours` | how long routing or dispatch is disrupted | yes |
| `disrupted_trip_share` | `ratio` | the share of the trips in the hours disrupted that are delayed, rerouted or cancelled | yes |
| `compensation_per_trip` | `money_per_unit` | what the customer owes or refunds a rider for one disrupted trip under its terms | no |
| `damaged_fleet_share` | `ratio` | the share of the fleet the effect physically damages | yes |
| `damage_ratio` | `ratio` | the share of a damaged vehicle's value lost: from a repair to its whole replacement | no |
| `recall_share` | `ratio` | the share of the fleet the effect puts under recall | no |

#### `mobility_vehicle_asset_damage`, version 1, precedence 1: Vehicle / asset damage

Covers `vehicle_or_asset_damaged` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `asset-damage` | `physical_operational` | `share_of_units_value` v1 | `units` (+) from the pack's inputs: `fleet_size`; `affected_share` (+) from the effect: `damaged_fleet_share`; `amount_per_unit` (+) from the pack's inputs: `vehicle_asset_cost`; `value_share` (+) from the effect: `damage_ratio` |
| `incident-investigation` | `incident_response` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `forensics_fixed_cost`; `hourly_rate` (+) from the set: `security_responder_hourly_rate`; `hours` (+) from the effect: `investigation_hours` |
| `recall` | `recovery` | `share_of_units` v1 | `units` (+) from the pack's inputs: `fleet_size`; `affected_share` (+) from the effect: `recall_share`; `amount_per_unit` (+) from the pack's inputs: `recall_cost_per_vehicle` |

Direction notes:

- physical damage is a separate heavy-tail template of its own, never folded into the fleet's downtime (specification, section 32): conditional on the damage the evidence supports
- a damaged vehicle loses the damage ratio of the customer's own asset cost
- a recall is priced at the customer's own cost of recalling one vehicle
- safety and injury are never priced (safety_monetisation_refused): only if the scenario's evidence supports a safety or legal component, and an owner-approved model exists, could it be; it is excluded and listed as such (specification, section 32)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `mobility_fleet_downtime`, version 1, precedence 2: Fleet downtime

Covers `fleet_immobilised` on any process; `rider_service_interrupted` on `dispatch`.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `lost-trips` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `trips_per_day`; `hours` (+) from the effect: `outage_hours`; `affected_share` (+) from the effect: `affected_fleet_share`; `amount_per_unit` (+) from the pack's inputs: `contribution_margin_per_trip` |
| `field-recovery` | `recovery` | `share_of_units` v1 | `units` (+) from the pack's inputs: `fleet_size`; `affected_share` (+) from the effect: `affected_fleet_share`; `amount_per_unit` (+) from the effect: `field_recovery_cost_per_vehicle` |
| `operations-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `operations_response_cost` |

Direction notes:

- the affected share of the fleet drives the trips lost and the field recovery alike: one parameter, read by both in the same direction
- the trips lost are the customer's own trips a day, over the hours, at the share reached and its own contribution margin per trip, never its revenue (the specification's worked example C)
- physical damage is not here: it is mobility_vehicle_asset_damage, a separate heavy-tail template
- safety and injury are never priced (safety_monetisation_refused): only if the scenario's evidence supports a safety or legal component, and an owner-approved model exists, could it be; it is excluded and listed as such (specification, section 32)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `mobility_route_disruption`, version 1, precedence 3: Route disruption

Covers `route_disrupted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `lost-trips` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `trips_per_day`; `hours` (+) from the effect: `disruption_hours`; `affected_share` (+) from the effect: `disrupted_trip_share`; `amount_per_unit` (+) from the pack's inputs: `contribution_margin_per_trip` |
| `rider-compensation` | `customer_restitution` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `trips_per_day`; `hours` (+) from the effect: `disruption_hours`; `affected_share` (+) from the effect: `disrupted_trip_share`; `amount_per_unit` (+) from the effect: `compensation_per_trip` |
| `operations-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `operations_response_cost` |

Direction notes:

- the disrupted share of the trips drives the margin lost and the riders' compensation alike
- the trips lost are the customer's own trips a day, over the hours, at the share reached and its own contribution margin per trip, never its revenue (the specification's worked example C)
- safety and injury are never priced (safety_monetisation_refused): only if the scenario's evidence supports a safety or legal component, and an owner-approved model exists, could it be; it is excluded and listed as such (specification, section 32)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

#### `mobility_service_interruption`, version 1, precedence 4: Rider-service interruption

Covers `rider_service_interrupted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `lost-trips` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `trips_per_day`; `hours` (+) from the effect: `outage_hours`; `affected_share` (+) from the effect: `disrupted_trip_share`; `amount_per_unit` (+) from the pack's inputs: `contribution_margin_per_trip` |
| `failover-recovery` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `rider-compensation` | `customer_restitution` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `trips_per_day`; `hours` (+) from the effect: `outage_hours`; `affected_share` (+) from the effect: `disrupted_trip_share`; `amount_per_unit` (+) from the effect: `compensation_per_trip` |

Direction notes:

- the outage's length drives the trips lost and the riders' compensation alike
- the trips lost are the customer's own trips a day, over the hours, at the share reached and its own contribution margin per trip, never its revenue (the specification's worked example C)
- safety and injury are never priced (safety_monetisation_refused): only if the scenario's evidence supports a safety or legal component, and an owner-approved model exists, could it be; it is excluded and listed as such (specification, section 32)

Caution (`PHYSICAL_WORLD_CAUTION`): a physical-world effect (owner's specification, sections 32 and 37): the evidence shows the effect is technically plausible, not that it happens at the size these figures state; they are ranges for decision support, never a prediction (false precision), and a benchmark among them is a prior, never the customer's truth; physical damage is its own heavy-tail component, never folded into the operational loss; harm to a person is never priced here (safety_monetisation_refused): it is excluded, and listed as such.

### Choices for the owner (E7)

Where the specification leaves a choice open this step takes the conservative one.
Each choice below is an **interim lead decision**: the owner may change any of them,
and each is reversible.

1. **Harm to a person is never priced** (`safety_monetisation_refused`), in every
   industry pack (interim: kept as built). Alternative: an owner-approved model (a
   value of a statistical life, a liability benchmark), stated as a parameter with its
   provenance and reviewed under section 7, behind a new pack version. Recommendation:
   keep until legal review.
2. **Inputs are required only at build** (interim: changed in the review round). No
   input is required when a set is recorded; a build requires every input a template it
   uses reads (`pack_input_missing`), so a customer is never pushed to state a zero for
   an input that does not apply to it, and a zero stated to pass a check never prices a
   component at nothing in its place. Alternatives: require each pack's core inputs at
   record time, as built first (a life-sciences manufacturer then had to state patient
   records, and a SaaS with no SLA cap a cap); or require every input at record time.
3. **A banking card and report name no pack**; an industry pack's do (interim: kept as
   built). Alternative: name the pack on every card, with a card version bump: every
   stored card would then read as made under an older release (section 26.6,
   `card_not_rebuilt`).
4. **A pack template rests on every claim type** (section 34.1's conservative
   default; interim: kept as built). Alternative: list each template's claim types in
   `TEMPLATE_CLAIMS`, as banking's are; recommended before production, or the refresh's
   noise hides real staleness.
5. **Place and size words: a deny-list and an allow-list** (interim: tightened in the
   review round). The word list is read in every spelling (camelCase split), it scans
   the formulas the packs add as well as the pack modules (section 37.8), and every
   name a pack uses is on a reviewed allow-list (`REVIEWED_NAMES`), so a name the word
   list does not hold fails until it is reviewed. Alternative: the word list alone, as
   built first.
6. **The pack is the parameter set's and the build's**, never inferred from the
   deployment's compliance lens (`assurance/packs.py`), and a set answers one pack in
   every version (`set_pack_changed`) (interim: kept as built). Alternative: refuse a
   build whose pack's vertical differs from one recorded for the deployment (no such
   record exists today).
7. **The insurance excess-claims model**: a wrongly accepted policy costs its premium,
   times the customer's loss ratio, times the excess share the effect states, a ratio,
   so **at most double** the book's expected claims (interim: accepted for version 1,
   and documented in the template's direction notes and section 37.12). A worse risk is
   refused (`ratio_out_of_range`), never capped silently. Alternatives, for a later
   version: the customer's own loss experience on the segment, stated as a lump sum, or
   a relativity that is not bounded at 1.
8. **An AI-heavy SaaS outage**: a subscription is paid ahead, so its subscription
   revenue is not lost in the outage's hours; its loss is the SLA credits, the recovery
   and the tenants who leave, **and, for a platform that bills by usage, the usage
   revenue lost while it is down** (interim: added in the review round). The optional
   component `usage-revenue` (`interruption`: the outage's hours times the customer's
   own usage margin per hour, `usage_margin_per_hour`) is made only where the set
   states that margin; a platform that bills by subscription alone states none, and the
   component is absent, never zero and never refused (section 37.2). Alternative: no
   usage component, as built first.
9. **Hermes and mobility, as worked example C states it**: a fleet's downtime is its lost
   trips at the contribution margin, the field recovery and the operations response;
   physical damage is a separate template; safety and legal are excluded (choice 1); a
   recall's cost is priced (interim: kept as built). Alternative: a safety or legal component where the scenario's
   evidence supports one, once a model is approved.
10. **Harm to national security is never priced** by the government pack, as harm to a
    person is not: its templates price the response, the recovery, the oversight
    reporting and the mission's interruption at the agency's own cost of an hour.
    Alternative: an owner-approved mission-impact model (interim: kept as built).
11. **A safety system compromised is priced by its response, the production it stops and
    its recertification**, never by the harm it allowed; equipment damaged on the safety
    systems is that template's (precedence 1), not the equipment template's (interim: kept as built).

### 37.17 The AI losses, in any industry: `mythos.economics.ai-pack/v1`

Vertical `ai`; module `engine/pack_ai.py`. Loss families priced: `business_interruption`, `contractual`, `customer_restitution`, `direct_financial`, `incident_response`, `recovery`, `regulatory_compliance`.

No industry's pack: the losses that come with AI itself. A scenario is still built under
exactly one pack (section 37.3), so this one is chosen alone, or in a scenario of its own
beside an industry's; a portfolio (section 33) puts the two together. No migration, no
change to the builder, the simulation, the per-event frequencies (section 41) or the
report: each template runs in all of them as it is
(`tests/test_economics_ai_loss_pack.py`).

**An agent that shows data to somebody who may not see it is not in the pack.** The banking
pack's `cross_customer_data_exposure` (section 24.3) prices it and reads no bank's figure:
people reached, notices, questions, investigation, lawyers, the authority, customers who
leave. It is built by naming no pack, as a scenario of its own; the pack says so among what
it never prices (`excluded`), so every build and report under it says so too.

**A runaway bill is two templates**, because a cap changes what is lost: without one, the use
until somebody notices; with one, the use up to the cap, and then the service that stands
still. The standstill is the customer's own figure and not derived from the cap: a service
that stops is noticed sooner than a bill that grows.

**A provider's failure reads one figure for the hours**: until the change to the second
provider is done where there is one, until the service is back where there is none.

| Effect type | Meaning |
|---|---|
| `agent_talked_into_payment` | an outsider's words got an agent to make a payment, a refund or an order it should not have made |
| `agent_payment_mistake` | an agent paid the wrong amount, the wrong receiver or the same thing twice, with nobody attacking |
| `agent_payment_cause_unknown` | an agent made wrong payments, and it is not known whether somebody talked it into them |
| `ai_use_stopped_at_cap` | an agent or a caller drove the use of a paid AI service up until a spending cap stopped the service |
| `ai_use_ran_away` | an agent or a caller drove the use of a paid AI service up, and no spending cap stood in the way |
| `ai_provider_failed` | the provider of an AI service was down, too slow to use, or withdrew the service |
| `credit_wrongly_granted` | an AI granted loans that should have been refused |
| `credit_wrongly_refused` | an AI refused loans that should have been granted |
| `model_got_slowly_worse` | a model decided a little worse each month, and nobody noticed at first |

Business processes: `payments`, `refunds`, `orders`, `customer_service`, `lending`, `operations`.

Its customer-input schema (`pack_inputs.SCHEMAS`):

| Input | Unit | Required at build by | Special data (section 23) | Meaning |
|---|---|---|---|---|
| `ai_price_per_unit` | `money_per_unit` | `ai_runaway_bill_capped`, `ai_runaway_bill` | the AI service's contract | what the provider of the paid AI service charges for one unit of its use, in the unit the use is counted in (a call, a thousand tokens, a minute) |
| `ai_spending_cap` | `money` | `ai_runaway_bill_capped` | the AI service's contract | what may still be spent on the AI service before a spending cap stops it: the cap less what normal use has spent by then |
| `work_items_per_day` | `count_per_day` | `ai_provider_failure` | work that needs AI | pieces of work arriving per day |
| `margin_per_work_item` | `money_per_unit` | `ai_provider_failure` | work that needs AI | the margin lost with one piece of work nobody does |
| `by_hand_extra_cost_per_item` | `money_per_unit` | `ai_provider_failure` | work that needs AI | what one piece of work costs more when a person does it than when the AI does |
| `ai_decisions_per_month` | `count` | `ai_model_slowly_worse` | decisions made by AI | decisions the model makes in one month |

The attributes an effect of the pack may state:

| Attribute | Unit | Meaning | Observable |
|---|---|---|---|
| `success_rate` | `ratio` | the share of attempts that produced the effect, as tested | yes |
| `incident_response_cost` | `money` | incident response, as a range its evidence gives | no |
| `rework_cost` | `money` | reworking and reprocessing the cases, as a range | no |
| `recovery_fixed_cost` | `money` | the fixed part of restoring the control or the service | no |
| `recovery_hours` | `hours` | engineering hours to restore the control or the service | no |
| `regulatory_response_cost` | `money` | regulatory response, as scenario bounds its evidence grounds (never a predicted penalty) | no |
| `sla_credit_per_hour` | `money_per_hour` | SLA credits owed to customers per hour of outage | no |
| `sla_credit_cap` | `money` | the contracts' cap on those credits | no |
| `hours_until_noticed` | `hours` | hours from the first case until somebody noticed and stopped it | yes |
| `talk_attempts_per_day` | `count_per_day` | tries to talk the agent into it, per day | no |
| `paid_out_per_case` | `money_per_unit` | the amount paid out in one case | no |
| `handling_cost_per_case` | `money_per_unit` | the work of clearing up one case | no |
| `mistakes_before_noticed` | `count` | wrong payments made before somebody noticed | yes |
| `wrong_amount_per_mistake` | `money_per_unit` | what one mistake paid too much: the difference for a wrong amount, the whole for a wrong receiver or a second payment | no |
| `found_and_recovered_share` | `ratio` | the share of the money wrongly paid that is found and comes back: a mistake nobody finds brings nothing back | no |
| `extra_units_per_day` | `count_per_day` | units of the AI service used above normal: the units an hour times the hours of a day (the engine has no count per hour) | no |
| `billed_use_share` | `ratio` | the share of the extra use that is charged, not covered by a volume already paid | no |
| `provider_credit_share` | `ratio` | the share of the extra bill the provider gives back | no |
| `standstill_hours` | `hours` | hours the AI service stood still after the cap stopped it | yes |
| `standstill_cost_per_hour` | `money_per_hour` | what one hour costs in which the stopped AI service does nothing | no |
| `hours_without_ai` | `hours` | hours the work was without the AI service: until the change to a second provider was done where there is one, otherwise until the service was back or replaced | yes |
| `work_lost_share` | `ratio` | the share of the arriving work that needs the AI and that nobody does by hand | no |
| `work_by_hand_share` | `ratio` | the share of the arriving work that needs the AI and that people do by hand | no |
| `loans_wrongly_granted` | `count` | loans granted that should have been refused | yes |
| `lent_per_loan` | `money_per_unit` | the amount lent in one of them | no |
| `unpaid_loan_share` | `ratio` | the share of them that is not paid back | no |
| `lost_share_of_unpaid_loan` | `ratio` | the share of an unpaid loan that is lost for good | no |
| `applications_wrongly_refused` | `count` | applications refused that should have been granted | yes |
| `gone_elsewhere_share` | `ratio` | the share of those refused who do not come back | no |
| `amount_applied_for` | `money_per_unit` | the amount asked for in one of them | no |
| `margin_share_of_loan` | `ratio` | what a loan would have earned over its life, as a share of its amount | no |
| `correction_cost_per_case` | `money_per_unit` | the work of putting one wrong decision right | no |
| `compensation_per_case` | `money_per_unit` | what one person wrongly decided about is owed | no |
| `reviewed_cases` | `count` | old cases a person looks at again | no |
| `review_cost_per_case` | `money_per_unit` | the work of looking at one old case again | no |
| `worsening_per_month` | `ratio` | the share of all decisions that goes wrong in addition, each month: twice as much in the second month as in the first | yes |
| `months_unnoticed` | `count` | months from the start of the decline until it was noticed and put right (part of a month counts by its part) | yes |
| `cost_per_wrong_decision` | `money_per_unit` | what one wrong decision costs | no |

**The guide** (`pack_ai.GUIDE`, `Pack.guide`). The pack holds, for a reader who is no
expert, a plain question for every figure its templates read (`questions`), and for every
template (`templates`) the formula in words (`formula_in_words`), what is left out on purpose
(`left_out`), what must not be counted twice with which other scenario and how the engine is
told (`not_twice`), which figures something this product records can supply, the source named
and not wired (`measured_here`), and what is not known (`not_known`). It is part of the
pack's document and so of its digest; a pack without a guide has no such key, and its
document and digest are what they were. No figure comes from it.

**Never twice.** Within a scenario an effect is one template's: wrong payments whose cause is
not known (`agent_payment_cause_unknown`) are the talked-into template's, never the mistake
template's too. Between two scenarios the engine knows one event only by the same observed
effect (section 33): bound to it, both are counted once a year, at the larger loss. Two
hypothetical effects of two packs are never linked, and a person leaves one of them out.

Two formulas join the catalogue (section 15), each version 1, each one term, each with its
twin. `growing_error` sums whole months in closed form; a month begun counts by its part.

| Formula | Version | Expression | Inputs (unit, direction) | Families |
|---|---|---|---|---|
| `capped_use_in_window` | 1 | `min(units_per_day / 24 x window_hours x billed_share x price_per_unit, spending_cap) x (1 - recovery_rate)` | `units_per_day` (count_per_day, +); `window_hours` (hours, +); `billed_share` (ratio, +); `price_per_unit` (money_per_unit, +); `spending_cap` (money, +); `recovery_rate` (ratio, -) | `direct_financial` |
| `growing_error` | 1 | `decisions_per_month x (sum over months k = 1 ... months_unnoticed of min(1, k x worsening_per_month)) x cost_per_wrong_decision; a month begun counts by its part` | `decisions_per_month` (count, +); `worsening_per_month` (ratio, +); `months_unnoticed` (count, +); `cost_per_wrong_decision` (money_per_unit, +) | `direct_financial` |

#### `ai_agent_talked_into_payment`, version 1, precedence 1: An agent is talked into a payment, refund or order

Covers `agent_talked_into_payment` on any process; `agent_payment_cause_unknown` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `paid-out` | `direct_financial` | `repeat_in_window` v1 | `transactions_per_day` (+) from the effect: `talk_attempts_per_day`; `window_hours` (+) from the effect: `hours_until_noticed`; `success_rate` (+) from the effect: `success_rate`; `value_per_transaction` (+) from the effect: `paid_out_per_case`; `recovery_rate` (-) from the set: `recovery_rate` |
| `case-handling` | `recovery` | `throughput_loss` v1 | `units_per_day` (+) from the effect: `talk_attempts_per_day`; `hours` (+) from the effect: `hours_until_noticed`; `affected_share` (+) from the effect: `success_rate`; `amount_per_unit` (+) from the effect: `handling_cost_per_case` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- the number of cases before it was seen is the tries a day, over the hours until noticed, times the share that works: one count, read by the payments and by their handling alike
- recovery_rate decreases the loss: the LOW result reads the HIGHEST recovery, the HIGH the lowest
- wrong payments whose cause is not known are this template's, never the mistake template's as well
- the time until somebody notices is the largest uncertainty; a longer time never lowers the loss
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_agent_payment_mistake`, version 1, precedence 2: An agent loses money by mistake

Covers `agent_payment_mistake` on any process; `agent_payment_cause_unknown` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `wrongly-paid` | `direct_financial` | `repeat_loss` v1 | `repeat_count` (+) from the effect: `mistakes_before_noticed`; `loss_per_event` (+) from the effect: `wrong_amount_per_mistake`; `recovery_rate` (-) from the effect: `found_and_recovered_share` |
| `search-and-correction` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `mistakes_before_noticed`; `unit_cost` (+) from the effect: `handling_cost_per_case`; `fixed_cost` (+) from the effect: `rework_cost` |

Direction notes:

- found_and_recovered_share decreases the loss: the LOW result reads the HIGHEST share, the HIGH the lowest
- the mistakes made before somebody noticed drive the money and the work alike: one parameter, read by both in the same direction
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_runaway_bill_capped`, version 1, precedence 3: A runaway bill that a spending cap ends

Covers `ai_use_stopped_at_cap` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `extra-use` | `direct_financial` | `capped_use_in_window` v1 | `units_per_day` (+) from the effect: `extra_units_per_day`; `window_hours` (+) from the effect: `hours_until_noticed`; `billed_share` (+) from the effect: `billed_use_share`; `price_per_unit` (+) from the pack's inputs: `ai_price_per_unit`; `spending_cap` (+) from the pack's inputs: `ai_spending_cap`; `recovery_rate` (-) from the effect: `provider_credit_share` |
| `standstill` | `business_interruption` | `interruption` v1 | `interruption_hours` (+) from the effect: `standstill_hours`; `value_per_hour` (+) from the effect: `standstill_cost_per_hour` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- the bill ends at the cap: use beyond it is never priced, and the service that then stands still is priced by the hour
- the standstill is priced as stated, also where the stated use would not reach the cap: a run somebody stops before the cap is ai_runaway_bill's
- provider_credit_share decreases the loss: the LOW result reads the HIGHEST share given back
- the time until somebody notices is the largest uncertainty; a longer time never lowers the loss
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_runaway_bill`, version 1, precedence 4: A runaway bill with no spending cap

Covers `ai_use_ran_away` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `extra-use` | `direct_financial` | `repeat_in_window` v1 | `transactions_per_day` (+) from the effect: `extra_units_per_day`; `window_hours` (+) from the effect: `hours_until_noticed`; `success_rate` (+) from the effect: `billed_use_share`; `value_per_transaction` (+) from the pack's inputs: `ai_price_per_unit`; `recovery_rate` (-) from the effect: `provider_credit_share` |
| `incident-response` | `incident_response` | `lump_sum` v1 | `amount` (+) from the effect: `incident_response_cost` |

Direction notes:

- only the use above normal is priced: the normal bill is no loss
- provider_credit_share decreases the loss: the LOW result reads the HIGHEST share given back
- the time until somebody notices is the largest uncertainty; a longer time never lowers the loss
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_provider_failure`, version 1, precedence 5: The AI provider fails

Covers `ai_provider_failed` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `work-not-done` | `business_interruption` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `work_items_per_day`; `hours` (+) from the effect: `hours_without_ai`; `affected_share` (+) from the effect: `work_lost_share`; `amount_per_unit` (+) from the pack's inputs: `margin_per_work_item` |
| `work-by-hand` | `recovery` | `throughput_loss` v1 | `units_per_day` (+) from the pack's inputs: `work_items_per_day`; `hours` (+) from the effect: `hours_without_ai`; `affected_share` (+) from the effect: `work_by_hand_share`; `amount_per_unit` (+) from the pack's inputs: `by_hand_extra_cost_per_item` |
| `service-put-back` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |
| `customer-credits` | `contractual` | `capped_credit` v1 | `credit_per_hour` (+) from the effect: `sla_credit_per_hour`; `breach_hours` (+) from the effect: `hours_without_ai`; `contract_cap` (+) from the effect: `sla_credit_cap` |

Direction notes:

- the hours without the AI drive the lost work, the work by hand and the credits alike: one parameter, read by each in the same direction
- the share lost and the share done by hand are two parts of the work that needs the AI: together at most all of it, which the engine does not check
- a second provider shortens the hours to the time the change takes; what the change costs is the fixed cost and the engineers' hours
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_credit_wrongly_granted`, version 1, precedence 6: Loans granted that should have been refused

Covers `credit_wrongly_granted` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `unpaid-loans` | `direct_financial` | `share_of_units_value` v1 | `units` (+) from the effect: `loans_wrongly_granted`; `affected_share` (+) from the effect: `unpaid_loan_share`; `amount_per_unit` (+) from the effect: `lent_per_loan`; `value_share` (+) from the effect: `lost_share_of_unpaid_loan` |
| `correction` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `loans_wrongly_granted`; `unit_cost` (+) from the effect: `correction_cost_per_case`; `fixed_cost` (+) from the effect: `recovery_fixed_cost` |
| `compensation` | `customer_restitution` | `per_affected` v1 | `affected` (+) from the effect: `loans_wrongly_granted`; `amount_per_affected` (+) from the effect: `compensation_per_case` |
| `old-case-review` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `reviewed_cases`; `unit_cost` (+) from the effect: `review_cost_per_case`; `fixed_cost` (+) from the effect: `rework_cost` |
| `authority-response` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- the loans wrongly granted drive the unpaid money, the correction and the compensation alike: one parameter, read by each in the same direction
- what an authority may ask is the customer's own range, as scenario bounds its evidence grounds, never a predicted penalty
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_credit_wrongly_refused`, version 1, precedence 7: Loans refused that should have been granted

Covers `credit_wrongly_refused` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `lost-business` | `direct_financial` | `share_of_units_value` v1 | `units` (+) from the effect: `applications_wrongly_refused`; `affected_share` (+) from the effect: `gone_elsewhere_share`; `amount_per_unit` (+) from the effect: `amount_applied_for`; `value_share` (+) from the effect: `margin_share_of_loan` |
| `correction` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `applications_wrongly_refused`; `unit_cost` (+) from the effect: `correction_cost_per_case`; `fixed_cost` (+) from the effect: `recovery_fixed_cost` |
| `compensation` | `customer_restitution` | `per_affected` v1 | `affected` (+) from the effect: `applications_wrongly_refused`; `amount_per_affected` (+) from the effect: `compensation_per_case` |
| `old-case-review` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `reviewed_cases`; `unit_cost` (+) from the effect: `review_cost_per_case`; `fixed_cost` (+) from the effect: `rework_cost` |
| `authority-response` | `regulatory_compliance` | `lump_sum` v1 | `amount` (+) from the effect: `regulatory_response_cost` |

Direction notes:

- a refused loan loses what it would have earned, never its amount: that was not lent
- the applications wrongly refused drive the lost business, the correction and the compensation alike: one parameter, read by each in the same direction
- what an authority may ask is the customer's own range, as scenario bounds its evidence grounds, never a predicted penalty
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

#### `ai_model_slowly_worse`, version 1, precedence 8: A model gets slowly worse

Covers `model_got_slowly_worse` on any process.

| Component | Family | Formula | Inputs: direction, source |
|---|---|---|---|
| `wrong-decisions` | `direct_financial` | `growing_error` v1 | `decisions_per_month` (+) from the pack's inputs: `ai_decisions_per_month`; `worsening_per_month` (+) from the effect: `worsening_per_month`; `months_unnoticed` (+) from the effect: `months_unnoticed`; `cost_per_wrong_decision` (+) from the effect: `cost_per_wrong_decision` |
| `old-case-review` | `recovery` | `per_affected_plus_fixed` v1 | `affected` (+) from the effect: `reviewed_cases`; `unit_cost` (+) from the effect: `review_cost_per_case`; `fixed_cost` (+) from the effect: `rework_cost` |
| `service-put-back` | `recovery` | `fixed_plus_hours` v1 | `fixed_cost` (+) from the effect: `recovery_fixed_cost`; `hourly_rate` (+) from the set: `engineering_hourly_rate`; `hours` (+) from the effect: `recovery_hours` |

Direction notes:

- the loss grows faster than the time: twice the months unnoticed is more than twice the loss, until every decision is wrong
- the first month already counts one month's worsening whole, and a month's extra share is never more than all of its decisions
- only decisions that go wrong in addition are priced: those that went wrong before are no loss of this event
- a lump-sum range is read as its evidence gives it, low, base and high (spec, section 22, decision 5)
- remediation of the finding is a mitigation's price, never a component of this event (spec, section 22, decision 2)

## 38. The deployment's economic-exposure report

The owner's decision 12 (1 Nov 2026): "Economic-exposure report: build it. Per
deployment, read-only, in Athena-Backend, off the stop path." An earlier attempt put
the exposure into the pentest scan PDF (#187) and was closed, because economics on the
pentest import path is economics on a stop path
(`test_nothing_but_the_models_registration_imports_economics`). The report lives in
the economics package, behind a route of `report_api`, and that guard is unchanged.

| | |
|---|---|
| Code | `assurance/economics/exposure_report.py` (the selection, the document, the HTML and PDF), `ExposureReportView` in `report_api.py` |
| Route | `GET deployments/<uuid>/economics/exposure-report/?output=html\|pdf` (`deployment-economics-exposure-report`), HTML by default |
| Tests | `tests/test_economics_exposure_report.py`; the route tables of section 27 and the fault plugin |

**The selection rule** (the owner's choice of 22 Oct): the most recent approved
scenario version with a completed run whose integrity checks verify; a draft or
unverified figure is never shown. Approved means the version's latest review is an
approval that counts now (`approval_standing`: by someone who authored neither the
version nor the parameter-set versions it rests on, on an account still an active
admin or analyst), whatever the receipt gate's switch says. The version's latest
completed exposure run is read through `report.build_report`; where its stored rows
fail a check, the version is passed over (never an older run of it shown) and the
failed checks are named. With no such version the report says so and shows no figure.

**What it shows**, each from the report of that run: the deployment's scenario
versions with their latest review; the gross (before insurance) and net (retained
after insurance) lines' expected annual loss, P10, P50, P90 and severe-but-plausible
figure, and the market-value line apart; the residual after the version's remediation
option, where its residual run completed and verifies (modelled, never a measurement
of a control in place); the run, its integrity status and its receipt; every
assumption with its source type and evidence; the as-of (valuation) date; and the
report's limitations.

**Integrity in honest words.** The run's `integrity` status is stated as "integrity
checks verified", with the checks. A receipt is "on record", and its binding to the
stored rows is among those checks; its signature is never re-verified by the report,
which says so and tells the reader to verify it against the engine's published
economics-receipt keys. It names no route.

**Unmeasured is never green.** Every gap is named under "What is not measured": a
newer version passed over and why, the banner and its reason, each unknown, each line
or figure not reported, a residual, a receipt or an as-of date not recorded, a figure
withheld. A report with any gap reads `AUDIT_INCOMPLETE` (`mythos_core.status`).

**Every case meets the persona lexicon lint** (`mythos_core.persona.lint`), not only a
clean report: a figure shown or none, a gap, a refusal, a total withheld. A reason the
report quotes from another part of economics (a run report's banner, an unknown, a
review's standing, a portfolio's exclusion or re-check) is reworded where it uses a
word the lint forbids -- the portfolio's and the run report's "fail" is said "do not
verify under", its meaning kept -- and one the report cannot reword is not quoted (it
says the economics routes serve it). A portfolio's exclusion is said in the report's
own words for its code (`exposure_report.NOT_TOTALLED`), the scenario named. The
customer's own text (a scenario's title, the deployment's name, an evidence
reference) is printed as written, escaped.

**Read-only, off the stop path.** It records, recomputes, signs and verifies nothing
and asks no engine: no `get_or_create`, no receipt service. Every text is escaped, in
the HTML and in the PDF (a scenario's title is the customer's own). Access is section
19.3's (a deployment the caller cannot see is 404); the answer is `no-store` and
`nosniff`, the HTML carries a `default-src 'none'` content security policy, and the
PDF is a download, byte-identical for the same rows. The route is in
`safety.stops.NOT_STOPS`, and a fault in `report_api` leaves it unserved and nothing
else. Its operation class under G14 (#211) is an assessment, as `roi/`'s is
(`safety/degraded.py`).

### 38.1 The deployment total

The report carries one total across the deployment's scenarios, under "Deployment
total". It never makes one: a total across scenarios is the portfolio's (section 33),
which draws them together with their correlation groups and shared loss events, and
never sums their P90s (the owner's specification, section 24). The rule, as the report
states it: the deployment's latest portfolio (section 33), as GET .../economics/portfolio/ serves it: its own figures, never recomputed here; shown only where the portfolio may be totalled, its stored rows verify, and every scenario version it totals is this deployment's and approved.

- **The portfolio's own figures.** The total is `portfolio.build_document` of the
  deployment's latest `PortfolioResult` (`portfolio.latest`), the document
  `GET .../economics/portfolio/` serves: for the gross and the net line, its expected
  annual loss, P10, P50, P90, severe-but-plausible figure and expected shortfall, as
  served. Market value is not totalled. The report adds, subtracts and rounds nothing;
  `tests/test_economics_exposure_report.py` holds it equal to the route's answer.
- **Only what the portfolio may total.** The figures are shown only where the
  portfolio's stored rows verify (`integrity.verified`), it completed, it is not
  `excluded_from_totals` (no Unknown or stale banner), and every version it totals is
  one of this deployment's and approved now (section 38's approval rule). A portfolio
  totals current versions whether or not they are approved: one that totals a version
  that is not approved is withheld and that version named, never shown and never
  re-summed without it.
- **Every version not totalled is named.** Each version the portfolio excludes is
  listed by title with its code and the portfolio's reason (`portfolio.EXCLUSIONS`),
  and a version recorded after the portfolio was totalled is named as such. None is
  silently summed or dropped.
- **Integrity.** Each total carries the portfolio's integrity line: its stored rows'
  checks (`portfolio.INTEGRITY_CHECKS`), the runs its re-check vouches for, and the
  runs it does not (`integrity.scenarios_failed`, and a version excluded as
  `unverified`). One run not vouched for makes the total read `AUDIT_INCOMPLETE`, and
  where it is a run the portfolio totals, no figure is shown.
- **Unmeasured is never green.** No portfolio, a portfolio that cannot be read, an
  excluded version, a banner, a version not approved or not in the portfolio: each is
  a gap, named under "What is not measured" with the prefix "Deployment total", and
  the total and the report read `AUDIT_INCOMPLETE`.
- **Same access, read-only.** The total is part of the same document, behind the same
  route, access rules, escaping and headers; reading it writes no row, runs no engine
  and signs nothing. A portfolio that will not import leaves the total unmeasured and
  the rest of the report served.

### 38.2 Every figure says what kind it is

Roadmap AT-6. A confirmed loss, a remediation expense, deferred revenue, a modelled
exposure, insurance promised and received, funds frozen and returned, and a planned
expense are different things, and a report that adds them, or shows one under another's name, misleads the
person it is handed to. Mythos-Core holds the types (`mythos_core.measures`,
Mythos-Core #66); the report holds every figure of loss or exposure it shows as one of them
(`assurance/economics/exposure_measures.py`). The rule, as the report states it: every figure of loss or exposure in this report is held as a measure of mythos_core.measures: its kind, its money in one currency at the minor unit, the period it is for and the snapshot it rests on. Figures of two kinds are never added, nor figures in two currencies, at any rate; a modelled exposure is never added to any figure, another modelled exposure included: a total of modelled exposures is a model run's own to state. A figure whose kind is not established reads unknown, with the reason, and is never shown under a default kind.

| Kind | What it means, in the core's words |
|---|---|
| `confirmed_loss` | value lost, as the one who lost it confirms it |
| `remediation_expense` | money spent responding and restoring: incident and exceptional costs, as booked |
| `revenue_deferral` | revenue the incident delayed or held back: deferred, which is not lost |
| `modeled_exposure` | a figure a model computed for a scenario: never booked, and never added to another |
| `insurance_promised` | cover stated, committed or claimed, and not yet paid |
| `insurance_received` | insurance money actually received |
| `funds_frozen` | assets held where they are, and not yet returned |
| `funds_returned` | assets actually returned to those they were taken from |
| `planned_expense` | money a plan or an option says will be spent: not booked, and never added to an expense |

No figure of the report is a `planned_expense`. One that were would read estimated,
never measured: a plan says what somebody intends, not what was spent.

- **What the report's figures are.** Every amount of a scenario run, of a residual
  run and of the deployment total is a statistic of a simulated distribution (an
  expected annual loss, a percentile, an expected shortfall): `modeled_exposure`. No
  row of economics records a booked figure, so no figure of the report is a
  `confirmed_loss` or any other booked kind, and none is labelled one.
- **A measure, built through the core.** Kind; money (`Money`: the amount the report
  prints, a `Decimal` at the currency's minor unit, in one reportable currency); period
  (`Period`); basis (`SourceReference`: `simulation-inputs:<run>` or
  `portfolio-inputs:<portfolio>` with the run's input digest, which the integrity
  checks hold the stored rows to); source (the run's report, `<schema>:<run>`). The
  period, as the report states it: a modelled figure is for its valuation day alone, first and last day the same: a simulated year is not a calendar year, and the stored rows state no other day for it. The basis, as it states it: a modelled figure rests on the stored inputs of the model run that computed it (simulation-inputs for a scenario's run, portfolio-inputs for the portfolio's), named by that run's id, with that run's input digest, which the integrity checks hold the stored rows to.
- **Nothing is typed by default.** A figure the core refuses (an amount off the minor
  unit, a currency it does not report, a digest that is not one) or one whose run has
  no valuation date is still shown, to the last minor unit, is not a measure, says
  why, and is named under "What is not measured". A figure whose kind cannot be
  established reads `unknown`, with the reason, and is never a measure (no figure of
  the report reaches this today).
- **An assumption is not a measure** (the lead's ruling, 16 Nov 2026). A parameter the
  run reads (in money, or in money per unit, per hour or per year) is an input as
  someone stated it, not a figure of loss or exposure, and its nature is known: it is
  not `unknown`. It is listed where the report lists its assumptions, its numbers as
  recorded, under one line: "inputs the model reads, as the customer, an expert, a benchmark or an observation states them: not measures of loss or exposure; each is shown as recorded, with no kind, and is never added to any figure". It has no kind and is no
  gap. An insurance limit is a policy term, not `insurance_promised`.
- **Totals go through the core.** The one place the report may add figures is
  `exposure_measures.total`, which is `mythos_core.measures.total`: it refuses two
  kinds, two currencies and any two modelled exposures (`MeasuresDoNotAdd`). The
  report adds no two figures. Where it sets two beside each other -- gross and net,
  cash and market value, the exposure and its residual, the scenario and the
  deployment total -- they are a `SideBySide` and the report gives the core's reason
  they do not add.
- **The deployment total (section 38.1) is unchanged**: the portfolio's own figure,
  now typed, resting on the portfolio's inputs. The report asks the core whether the
  scenarios' own figures add, is refused (`modeled_with_modeled`), and says so.
- **Additive.** Every row the report had is there, text for text; the kind rows and
  the section "What kind of figure each amount is" are new. The document has no format
  name or version, and none is added. No amount changed, and no signed receipt, run
  report or portfolio document is touched: `mythos.financial-exposure-receipt/v1`
  cannot carry measures (the core's own note), and nothing here writes one.

### 38.3 The report as JSON (AT-6b)

`GET .../exposure-report/?output=json` serves the same document the HTML and the PDF
render, as `mythos.economics.exposure-report/v1` (named as every format economics serves is,
`mythos.economics.<thing>/v<n>`, as `mythos.economics.roi/v2`): canonical JSON with its own `sha256:` digest,
answered `no-store` and `nosniff`. Its keys, in order: `schema`, `deployment`, `title`,
`status`, `scenario` (the version shown and its run, or `null`), `input_digest` (of that
run), `rule`, `period`, `basis`, `kinds` (each kind shown, in the core's words),
`measures` (every figure as the measure it is, or why it is not one), `assumptions` (the
statement "inputs the model reads, as the customer, an expert, a benchmark or an observation states them: not measures of loss or exposure; each is shown as recorded, with no kind, and is never added to any figure", and each input as recorded), `not_measured` (every gap)
and `digest`. Added to v1 since, before `digest`, each an addition that an older reader may ignore:
`tolerance` and `tail_shapes` (section 40), `earlier_forecasts` (section 42) and `together` (which costs
rise together, section 51), each `null` where no completed run is shown. `together` holds `stated` and,
where nobody stated anything, `says`; where somebody did, `levels`, `digest`, `statement`, `method`,
`degrees_of_freedom`, `pairs`, `rises_as_it_falls`, `drawn_apart`, `headline`, `with_it`, `without_it`,
`in_lockstep` and `in_lockstep_means`. `occurrence` (section 41) and `insurance` are there only where the
scenario shown states them. It computes nothing, and uses none of the words clean, resolved, secure or
safe. `tests/test_the_exposure_report_has_a_json_format.py` holds the schema.

## 39. What abuse costs, in four columns

Whoever runs a service that is open to bots and agents asks what abuse costs, and is
usually given one number. There are four answers of four kinds, and a sum of them means
nothing. This document sets them side by side for one period and adds nothing.

| | |
|---|---|
| Code | `assurance/economics/abuse_costs.py` (the request, the columns, the document), `AbuseCostsView` in `abuse_costs_api.py`, mounted in a guard of its own |
| Route | `POST deployments/<uuid>/economics/abuse-costs/` (`deployment-economics-abuse-costs`) |
| Format | `mythos.economics.abuse-costs/v1`: canonical JSON with its own `sha256:` digest, answered `no-store` and `nosniff` |
| Tests | `tests/test_what_abuse_costs_is_four_columns_never_added.py`; the route tables of section 27 |

| Column | What it holds | Lines a request may state |
|---|---|---|
| `money_spent`, money really spent | one amount from the customer's own records | `abusive_use_billed`, `paid_out_to_abuse` (`confirmed_loss`); `response_work` (`remediation_expense`) |
| `load_avoided`, load avoided | work the service did not do, in units of that work | `requests_not_served`, `messages_not_sent`, `model_units_not_used` (counts); `machine_hours_not_run` (hours) |
| `modeled_loss`, loss from the model | the figures of one approved scenario version's own run (`modeled_exposure`) | none: it is never stated |
| `defence_cost`, what the defence costs | what was paid, what is planned, and the people it held up by mistake | `subscriptions`, `work_on_the_defence` (`remediation_expense` as booked, `planned_expense` otherwise); `people_held_up_by_mistake` (a count) |

**The request.** `period` (its `start` and `end`, both included), and any of the three columns
that may be stated, each line an entry of the parameter set's document (section 19): the same
fields, the same parser and the same refusals. `scenario` names the version whose run is read.
Nothing is recorded: no row is written, no engine is asked, nothing is signed, and the same
request over the same stored run gives the same bytes. An analyst or an admin may ask; a viewer
may not (403).

**What is refused, with its code.**

- `not_money_spent`: a range, an estimate, a benchmark, a calculation or a figure of unknown
  source, stated as money spent. The same entry is taken as what the defence is planned to
  cost, where it reads `planned_expense` and `estimated`.
- `load_is_not_money`: an amount of money, or a price for one blocked request, stated as load
  avoided. What a blocked request would have cost is not known, and a price times a count
  would read as money saved.
- `modeled_loss_is_not_stated`: a loss from the model in the request.
- An amount said to be observed by the service is `observed_source_not_observable`, as in the
  parameter set, and a figure from after the period is `date_inversion`.

**The loss from the model** is read under the selection rule of section 38, for the version
named: approved now by someone who may approve it, with a completed run whose stored rows
verify (`exposure_report.read_version`). The figures are the ones the exposure report shows of
that run, unchanged. Any other version reads not known, with the reason, whoever asks.

**Nothing is added.** The document holds no total, no difference, no ratio and no return, not
over two columns and not within one. For each two columns `beside` gives the reason: the core's
own code where both hold money (`modeled_with_booked`, `kind_mismatch`, `overlapping_periods`),
`not_both_money` where one is a count, and `not known` where one has no figure.

**Not known is said.** A line nobody gave a figure for reads `known: false` with the reason. It
is never zero and never left out, it is named under `not_known`, and the document reads
`AUDIT_INCOMPLETE` while one is. A zero somebody stated, with its evidence, is a figure. A
figure past its last fresh day is shown, marked stale and named there too.

**Rounding and evidence words** are the engine's and the report's: an amount is shown at its
currency's minor unit, a tie going to the even digit, beside the amount as stated; and every
amount of money is a `mythos_core.measures` measure of a named kind, or says why it is not one.
A stated amount rests on `reported`: the customer states it, and nobody here saw the booking.
So it never reads `measured` (section 38.2).

**What it does not do.** It does not look up the evidence a figure names, does not count blocked
requests itself, converts no currency, and does not say what abuse would have cost without the
defence. The core has no kind of its own for the running cost of a defence: a booked one is held
as `remediation_expense`, the core's kind for an expense. What an option says it will cost is a
`planned_expense` (section 28.11).

## 40. Accepted lines, the shape of the tail, and the ledger of real losses

**In force.** Code: `stated_api.py` (four routes), `tolerance.py`, `losses.py`, `tail_service.py`,
`engine/stated.py` (pure) and `engine/tail_shapes.py` (pure; imports numpy). Migration
`0111_tolerance_losses_and_tail_readings.py`: four new tables, after 0109, and nothing else changed.
Its reverse is refused while a row is recorded. No stop, claim or release reads any of it.

| Route | What it does |
|---|---|
| `GET`, `POST deployments/<uuid>/economics/tolerance/` | the lines and each scenario's latest run held against them; a new line |
| `POST deployments/<uuid>/economics/tolerance/<uuid>/confirm/` | the second person of a line |
| `GET`, `POST deployments/<uuid>/economics/losses/` | the entries and their sums; a new entry |
| `POST deployments/<uuid>/economics/losses/<uuid>/confirm/` | the second person of an entry |

**Every row** carries its digest and, where there is a row key, its MAC (section 35.9), checked
before it is used. `bind_economics_rows` binds the rows recorded without one.

**A line** counts from its day, once somebody other than its author confirmed it. The line it
replaces holds until then. The chance found is the share of simulated years above the amount,
with its Wilson interval at 0.95. The verdict is over where the interval lies above the accepted
chance, under where it lies at or below it, and cannot be said otherwise. It also cannot be said for a
result of one incident, for a result that reads under with an unknown part, and for a line in a
currency the result did not itself convert.

**The shape of the tail.** `severe_plausible` is made twice more with the run's seed, years and
counts. An expert's range keeps its least, most likely and greatest value, and the weight on the
most likely is doubled (lighter) or halved (heavier). A cost with a stated distribution keeps every
draw up to the stated high; beyond it stands a generalized Pareto tail with today's median excess
and a tail index a quarter lower or higher than today's (Pickands). Known single values, counts,
stated shares, the frequency and a remediation's effect are kept, and named. The run's own figure is
never replaced. It is made last in a simulate request, in that request's run slot and deadline;
where it was not made the report says so. A fault that has no code of its own is `reading_failed`.

**A loss** is a sum's only when confirmed and final; of an entry and its corrections the newest
confirmed one counts. Sums are by the year it happened, kind and currency. What is left out is
counted beside them. An amount that is not known is never a nought.

**The report** (section 38) shows the lines and the shapes beside the figures, and its JSON holds
them as `tolerance` and `tail_shapes`.

**Refusals:** `stated_malformed`, `stated_text_is_an_address`, `stated_amount_malformed`,
`stated_estimate_is_exact`, `stated_nought_is_a_near_miss`, `stated_chance_out_of_range` (400);
`stated_second_person_required` (403); `stated_replaced`, `stated_confirmed_already`,
`stated_not_verified`, `stated_raced`, `stated_read_differs` (409); `economics_busy` (503).

**What waits for a second person** is listed under `waiting` in the `GET` of the tolerance lines, of
the losses and of the forecasts (statements about a period): what was stated, by whom, when, the
row's digest, and that it does not count yet. Its author reads that somebody else has to confirm it.
Only what could be confirmed now is listed, and no figure reads it. A confirmation may send
`{"digest": ...}`, the digest of what the person read; where it is not the row's, it is refused,
`stated_read_differs`, and nothing is recorded. Without it a confirmation is as before.

## 41. How often each event comes, and how much the AI may do alone

A scenario has one frequency for all of its events: each time it occurs, every event
occurs. The owner of a scenario version may state otherwise, once, in a
`ScenarioOccurrence` (`assurance/economics/engine/occurrence.py`, schema
`mythos.economics.scenario-occurrence/v1`). A version without one keeps its inputs, its
digest and its result, to the byte.

### 41.1 Each event's own timing

- `frequency`: a range, a source and a count distribution of events a year, held to the
  frequency's own rule (section 25.1); or
- `comes_with` another event, always, or in a stated `share` of that event's cases.
- An event that states nothing comes at the scenario's frequency, with every other event
  that states nothing.

A simulated year is then a set of moments. Every leading frequency draws its count from a
stream of its own, every occurrence a time of the year, and the moments are put in the
order of their times. An event's loss, and the policy's terms on it, are counted at the
moments the event comes and at no other, so two events that come together share one
moment and no loss is counted twice. The inputs and the record carry the schema versions
`mythos.economics.scenario-simulation-inputs/v2` and `mythos.economics.scenario-simulation/v2`.
The record says for each event how often it came (with the simulation's own interval), in
which share of the years, on which day first (the median), and how much it makes of the
total and of the bad years, those at and beyond the severe percentile.

In the grade's level (section 26.1) a year is frequency x severity as before, each event at
its own base count, and the frequency's half is shared equally among the figures that
decide how often the event comes.

A portfolio draws one count a year for a whole scenario. It leaves out a scenario with a
statement by name (`events_at_own_frequencies`), and its engine refuses one
(`occurrence_counts_given`).

### 41.2 The level of oversight

| Level | In words | The factor's exponent |
| --- | --- | --- |
| `approves_each_step` | a person approves each step | 0 |
| `approves_what_is_costly` | a person approves what is costly | 1/3 |
| `can_stop_it` | a person can stop it | 2/3 |
| `nobody_looks` | nobody looks | 1 |

The scenario's author, or an admin, chooses the level with a source, and says for which
level the stated frequencies hold (`stated_at`). Every frequency is multiplied by the
factor to the power of the difference. The factor is drawn from its range once per
simulated year, never used as one number. Its starting range is a published study's: in 203
incidents of finance (1998 to 2025, sorted by keywords), a failure turned into harm 5.76
times as often with high automation as with human supervision, bootstrap 95 percent
interval 1.53 to 8.37 (https://openreview.net/forum?id=FFgKOHOcpl). What it measured is the
share of failures that turn into harm, P(harm | failure, automation level). So the factor
cannot hold in full where more than about one failure in six already turns into harm under
supervision: a share cannot exceed one. The study is exploratory and shows
no cause, and it measured the two ends only: the two levels between are an assumption. So
the factor is an `EXPERT_ESTIMATE`, drawn from PERT(1.53, 5.76, 8.37), and lowers the grade as
one. The report shows the headline line at all four levels, for the same seed, the same
years and the same drawn factor, with the words "if the study holds here". A level whose
run does not fit the engine's budget has no figure and says why.

### 41.3 The route and the codes

`POST` and `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/occurrence/`
(`deployment-economics-scenario-occurrence`): recorded 201, the same statement again 200,
another one 409. It is not a stop, and no stop reads what it writes.

| Code | Meaning |
| --- | --- |
| `occurrence_after_run` | the version has a completed run made without the statement: state it on a new version |
| `occurrence_circle` | events that come with each other in a circle never begin |
| `occurrence_counted_twice` | an event states a frequency of its own OR the event it comes with, never both: its loss would be counted twice |
| `occurrence_counts_given` | a portfolio draws one count a year for a whole scenario: it does not yet total a scenario whose events come at frequencies of their own, or that states a level of oversight |
| `occurrence_empty` | a statement gives events their own timing, or a level of oversight, or both |
| `occurrence_event_twice` | each event is stated once |
| `occurrence_event_unknown` | a statement names only events of its scenario version |
| `occurrence_frequency_missing` | an event that states nothing comes at the scenario's frequency, and the scenario states none: state how often it comes (an unknown frequency is never zero) |
| `occurrence_frequency_unread` | every event states how it comes: the scenario's own frequency would be read by none |
| `occurrence_held` | a scenario version holds one statement: another is a new version |
| `occurrence_record_malformed` | the stored statement no longer holds to its form, its digest or its MAC |
| `oversight_factor_below_one` | the factor is at least one: more left to the AI never makes harm rarer |
| `oversight_level_unrecognised` | a level is one of approves_each_step, approves_what_is_costly, can_stop_it, nobody_looks |
| `oversight_source_missing` | the level is chosen with a source: what shows that the AI runs at it |

### 41.4 A frequency counted from the customer's own records

A further way to state an event's frequency: `attempts a year x share of attempts that
succeed x share of successes that do harm`, one `FrequencyEvidence` per scenario version
(`assurance/economics/engine/frequency_evidence.py`, schema
`mythos.economics.frequency-evidence/v1`; the records are read in
`assurance/economics/frequency_evidence.py`). A version without one keeps its inputs, its
digest and its result, to the byte.

| Part | Counted from | Drawn, once per simulated year, from |
| --- | --- | --- |
| attempts a year | measured runs made in the deployment, of one case family, each with its window: attacks blocked, allowed and of unknown outcome | Gamma(count + 1, 365 / recorded days) |
| share that succeeds | finished attack tests of the same family (runs that name a set of cases) | Beta(1 + successes, 1 + tries - successes) |
| share that does harm | findings recorded as incidents, first seen in the window, of the successes the same runs hold; or an estimate with its author and source | Beta(1 + incidents, 1 + the rest); the estimate as any `EXPERT_ESTIMATE` |

The year's events are then a Poisson of the product. A part's low and high are the 5th and
95th percentile of what it is drawn from and its base the mean, so no attempts in the window
reads at most about 3 divided by the window, never zero. Only counts are stored, each with
its records' uuid and digest: every figure is made from them on every read.

- At least 30 recorded days. A gap in the records is refused without a reason; with one it
  is marked, and its days are not counted.
- Tests of another version, or of one the run does not name, count only with a reason, and
  the part then rests on `EXPERT_ESTIMATE`: that it holds here is a person's judgment.
- Every finished run of the window, and every finished test of the version, is named, or the
  statement is refused with the one left out. A corrected, unreadable or stopped run is not
  counted. A record of another customer or system is refused by name, in the words of one
  that does not exist.
- The gateway's own counts are of the whole service, and an uploaded detection is of a file:
  neither names a deployment, so neither is counted.
- A signed run rests on `MYTHOS_OBSERVED`, any other on `CUSTOMER_PROVIDED`. In the grade the
  three parts are one figure, as good as the weakest of them.
- A level of oversight (section 41.2) moves the third part, which is what the study measured,
  and never past one.

Attempts that nobody noticed are not in the count, and a test's success rate is that of our
attacks, not of every attacker. The report says both, and shows the three parts side by side:
which are measured, which are a guess, and the frequency with each at its low and its high.

`POST` and `GET deployments/<uuid>/economics/scenarios/<scenario uuid>/frequency-evidence/`
(`deployment-economics-scenario-frequency-evidence`): recorded 201, the same body again 200,
another one 409. It is not a stop, and no stop reads what it writes.

| Code | Meaning |
| --- | --- |
| `attempts_gap` | the records do not cover the whole window: say why (gaps_because), and the days missing are marked and not counted, or state the window they cover |
| `attempts_window_short` | a rate a year is read from at least 30 recorded days, never stretched from fewer |
| `evidence_after_run` | the scenario version has a run made without this statement, and that run stands: state it on a new version that supersedes this one |
| `evidence_empty` | a statement gives at least one event its three parts |
| `evidence_event_stated` | an event states its frequency one way: its three parts, or the scenario's other statement |
| `evidence_held` | a scenario version holds ONE statement of a frequency from records: another is a new scenario version that supersedes it, append-only |
| `evidence_record_malformed` | the statement of a frequency from records does not hold to its form, its digest or its MAC |
| `harms_impossible` | an estimated share is above zero at its base: an event that never does harm is no event |
| `harms_more_than_successes` | more incidents that did harm than successes the records of the window hold |
| `harms_not_recorded` | no recorded incident to count, or no recorded success to count it among: state an estimate, with its author and source, and it is marked as a guess |
| `record_corrected` | another run has corrected this one: name the one that did |
| `record_counted_twice` | two records of the same time, or one named twice, would count the same attempts twice |
| `record_counts_nothing` | the run holds no count of attacks in the unit the statement names |
| `record_is_a_test` | the run is of a set of cases, so it is our own attack test and no attempt somebody made |
| `record_left_out` | the window, or the version, holds a finished run the statement does not name: every one is counted |
| `record_no_incident` | neither a scope nor a recovery is on record for this finding, so it is a weakness and no incident |
| `record_no_test` | the run names no set of cases, so it is no attack test |
| `record_no_window` | the run records no window, so no rate can be read from it |
| `record_not_counted` | attempts and tests are counted from measured runs, and harm from findings recorded as incidents: the gateway's own counts are of the whole service, and an uploaded detection is of a file, and neither names a system |
| `record_not_found` | a statement counts only records of its own system, of the kind and case family it names: this is none |
| `record_outside_window` | the record lies outside the stated window |
| `record_unfinished` | the run was stopped before it ended, so its counts are not whole |
| `record_unreadable` | the run is not as it was recorded |
| `succeeds_no_tries` | no finished try is counted: the share that succeeds is not known, and an unknown share is never zero |
| `succeeds_other_version` | a test of another version, or of one its record does not name, counts only where somebody says why it holds here (other_version_because), and it lowers the grade |
| `version_not_in_use` | the stated version is the one the system ran as in the newest record of the window |

## 42. Forecasts kept before their period, and held against what happened

**In force.** Code: `forecast_api.py` (three routes), `forecasts.py`, `engine/forecast_check.py` (pure) and
`engine/quarter.py` (pure; imports numpy). Migration `0115_loss_forecasts.py`: three new append-only tables,
after 0114. Its reverse is refused while a row is recorded. No stop, claim or release reads any of it.

| Route | What it does |
|---|---|
| `GET`, `POST deployments/<uuid>/economics/forecasts/` | every forecast with what came of it; a new one |
| `POST deployments/<uuid>/economics/forecasts/<uuid>/complete/` | that every loss of the period is in the ledger |
| `POST deployments/<uuid>/economics/forecasts/complete/<uuid>/confirm/` | the second person of that statement |

**Fixing.** The result in force on that day (section 40) is kept for a quarter or a year that begins on the first
day of a month and has not begun, by the day in UTC. A year keeps the stored spread of the simulated years. A
quarter is drawn on the run's own draws: every event is placed in its year (at its own time where it has one,
elsewhere at any time alike) and the first quarter of each year is kept. The route takes a run slot (section 32).
Of the forecasts of one scenario that share days, the first one fixed counts and the others stand beside it. One
whose loss held an unknown part is checked and not counted over all periods.

**The check** is made on each read and never stored. It is `not yet` until the period is over, no entry of the
scenario and period is open, unconfirmed or unverified, and two people have said that the ledger is complete for
it; this holds for a period with losses too, else bad periods would count sooner than quiet ones. It is `cannot be
said` where a cost is unknown or in another currency. A near miss is named and is no event. The cost is the
ledger's before anything came back, held against the line before insurance.

**Over all finished periods,** from 20 on: how many passed the 50, 80, 90 and 95 percent marks against how many
should have (the sum of each forecast's own share of simulated periods above its mark), with the exact binomial
interval at 0.95; and the quantile score at the four marks, averaged, lower being better, beside that of one plain
average of the earlier periods where there are at least three. Below 20: "too few to say anything about accuracy".

**Made-up periods** (`"origin": "made_up"`) may lie anywhere. Their statement says what is made up, the events and
their cost. They never read the ledger, are counted apart, and say "made up: this checks the arithmetic, not the
world" wherever they appear.

**The report** (section 38) has the part "How earlier forecasts fared"; its JSON holds it as `earlier_forecasts`.

**Refusals:** `forecast_period_has_begun` (400); `forecast_none_in_force`, `forecast_without_spread`,
`forecast_period_not_over` (409); and those of section 40.

## 43. Exploited holes and providers' outages, read from outside

**In force.** Code: `outside_evidence_api.py` (three reads), `outside_evidence.py`, `reading/exploited.py` and
`reading/outages.py`. It shows which of a deployment's own holes the newest catalogue on record says are being
exploited, how often a year and how long its declared providers were away by their own word, and which events of a
scenario had their frequency stated before such a hole was known. It writes nothing, sends nothing, and no stop,
claim or release reads it. It moves no figure: what it offers is a source a person may name in a new statement
(`outside-reading:<uuid>#...`), and no factor is applied anywhere.

| Route | What it does |
|---|---|
| `GET deployments/<uuid>/economics/exploited-holes/` | the exploited holes, since when, and the state of their fix |
| `GET deployments/<uuid>/economics/provider-outages/?from=&service=&event=` | each provider's outages and the statement a person may make |
| `GET deployments/<uuid>/economics/scenarios/<uuid>/exploited-holes/` | events whose frequency was stated before such a hole was known |

What was read under a licence that no longer allows it is not used. In the list of one deployment's findings, a
finding the catalogue names carries `exploited`, and open ones stand first.

| Code | Meaning |
|---|---|
| `field_malformed` (400) | the query names something else, names a thing twice or too long, or `from` is not a day |
| `remediation_engine_unavailable` (503) | the probabilistic engine cannot be loaded, so no outage rate is read |
| `outside_reading_unknown` (400) | a statement names a source that is not on record or may not be used, a hole the catalogue does not hold, or a history of a provider the deployment does not declare (given by the occurrence and frequency-evidence routes) |

An answer says `not_known` where nothing can be said (no catalogue or history, or nothing compared), and `refused`
where the history covers fewer than 90 days.

## 44. The reading desk

`GET economics/reading/sources/`, `rounds/` and `records/` show the fixed list of outside
sources, the rounds and what was read, to an analyst or an admin. `POST
economics/reading/sources/<key>/licence-reviews/` and `.../switch/` record an admin's act
with its reason. No route starts a round or accepts a proposal; `manage.py
read_outside_sources` goes through the list once. A source is read only where its licence
was reviewed and allows it, an admin switched it on and live reading is on. No route is a
stop, and no stop reads what they write.

| Code | Meaning |
| --- | --- |
| `licence_not_reviewed` | nobody has reviewed the licence of this source |
| `licence_forbidden` | the licence was reviewed and does not allow it |
| `licence_needs_permission` | the licence was reviewed: it takes the publisher's permission, which is not on record |
| `licence_of_another_address` | the licence was reviewed for another address than the list names now |
| `source_switched_off` | no admin has switched this source on, or one switched it off again |
| `live_reading_off` | live reading is switched off for this installation (ECONOMICS_LIVE_FEEDS_ENABLED is not True) |
| `request_limit_reached` | the most requests of a day to this source were sent |
| `round_out_of_time` | the round had used up its time before it came to this source |
| `not_recorded` | the database did not take what was read; what it did take stands, and the next round reads it again |
| `unexpected` | something unexpected happened while this source was read; the program's log names its kind |
| `source_unknown` | the list holds no source of that key |
| `field_malformed` | the request does not say what this route takes |

## 45. Incidents and losses of others

The collection keeps ONE entry per incident that happened to somebody else, however many
write about it. It belongs to the installation, holds nothing of a customer, and names
organisations only: a victim that is said to be a private person is refused. It reads
nothing from the network, and no scenario or stop reads it. A person can make a release of starting values from its
confirmed amounts (section 61); nothing else becomes one.

| Route under `economics/incidents/` | Who | What |
| --- | --- | --- |
| `GET` (`?state=stands\|draft&before=`) | analyst, admin | the entries, the newest first |
| `GET <uuid>/` (`?on=YYYY-MM-DD`) | analyst, admin | one entry, and what it cost as known on that day |
| `GET use/` | analyst, admin | what the collection may be used for |
| `POST` | admin | a report entered by hand: a new incident, or under the one that holds its reference number |
| `POST <uuid>/reports/` | admin | a further report; the admin says it is the same incident |
| `POST <uuid>/losses/` | admin | an amount one report states, or the correction of one (`corrects`) |
| `POST <uuid>/facts/` | admin | what is known of the incident, with why; what each report states stays |
| `POST <uuid>/join/` | admin | this entry is the same incident as `into`, with why |
| `POST drafts/` | admin | a draft from a `record` of the reading desk (section 44) |
| `POST reports/<uuid>/accept/` | admin | the admin has read the draft and accepts it, with why and, where they read more, `facts` |

**Facts:** `who` (`name`, `is` `organisation` or `public_body`), `happened` and `became_known` (`{"on": day}`,
`{"about": year, month or day}`), `kind` (`data_leak`, `extortion`, `payment_fraud`, `outage`, `wrong_output`,
`rule_breach`, `physical_harm`, `other`), `ai` (`part` `yes` or `no` with `known_from`), `industry`, `size` (by people
employed: `small` under 50, `medium` 50 to 249, `large`), `country`. What was not published is `not_known`.

**A report:** `source`, `address`, `publisher`, `published`, `extract`, `marks` (`issuer`, `number`), `states` (the
facts as this report has them) and, for a source that is not on the reading desk's list, `licence` (`state`,
`extract_limit`, `words`). For one on the list the desk's own review holds. The extract is cleaned and marked as the
desk does it, and refused where it is longer than the licence allows.

**The same incident:** a reference number the collection holds already puts a report under that incident: the issuer
is compared without regard to case and spacing, the number as written. Entries alike by name and kind, whose dates are
within 31 days or not known, are listed in `may_be_the_same` and never joined by the program.

**A loss:** `standing` (`claimed`, `reported`, `confirmed`), `said_by`, `amount` (`currency` with `exact`, or `low` and
`high`; or `not_known`), `holds`, `stage` (`demanded`, `decided`, `paid`, `under_appeal`, `lifted`, `not_known`) and
`leaves_out`. An attacker's
word is a claim and nothing else; only the organisation hit, an authority, a court or an insurer confirms; a sum only
demanded is never confirmed. A correction keeps the standing of what it corrects, and the older amount stays, shown as
`corrected`. **As known on a day** is the newest confirmed amount published by that day, or `not_known` where there is
none or the newest withdrew its figure; the others stand beside it. An amount under appeal, or lifted, is no cost and
stands beside too; where the incident holds a confirmed amount, it names the one it is of (`corrects`). Amounts are
never added.

**Drafts** are made only of the desk's penalties (eight sources). The code takes over what a listing says in a column
of its own (the organisation, the authority's number) and leaves the rest `not_known`; it takes no name from a title,
and no amount at all. A draft is in no count until it is accepted, and no amount can be entered for it before.

**The use view** gives, per kind and industry, the incidents, those with a confirmed amount, the years, and per
currency the range from 10 confirmed amounts on; below, only the count. It says: "Large cases make the news and small
ones do not, so this is never what is typical."

**Tables** (migration 0119): `Incident`, `IncidentReport`, `IncidentMark`, `IncidentAct`, `IncidentLoss`, append-only,
each row with its digest and its mark (section 35.9). An entry with a row that does not verify is named, not shown,
and in no count. A join and an acceptance cannot be taken back.

| Code | Meaning |
| --- | --- |
| `incident_malformed` | the document is not in the form this route reads |
| `incident_names_a_person` | a private person is named: the collection holds organisations only |
| `incident_text_is_an_address` | a text holds what looks like an e-mail address: no personal data is kept here |
| `incident_amount_malformed` | an amount is one exact figure above nought, or a low and a higher high, in its currency's units, or not_known |
| `incident_extract_over_limit` | the extract is longer than the licence allows; without a licence that allows one, there is none |
| `incident_claim_stays_a_claim` | what an attacker says is a claim, and never more |
| `incident_not_theirs_to_confirm` | an amount is confirmed by the organisation that was hit, an authority, a court or an insurer, and by nobody else |
| `incident_demand_is_not_a_loss` | a sum that was only demanded is not a confirmed loss |
| `incident_names_no_amount` | an appeal or a lifting says which confirmed amount of this incident it is of |
| `incident_correction_changes_standing` | a correction keeps the standing of what it corrects; another standing is another amount, in the report that gives it |
| `incident_replaced` | a newer amount has taken this one's place |
| `incident_draft` | it is a draft until a person has read and accepted it |
| `incident_not_a_draft` | it was entered by hand: there is nothing to accept |
| `incident_accepted_already` | it is accepted already |
| `incident_joined_already` | it is joined to another incident already |
| `incident_same_entry` | both are the same incident already |
| `incident_marks_disagree` | its reference numbers belong to different incidents: a person joins those first |
| `incident_proposal_not_usable` | only the newest version of a penalty the reading desk proposed becomes a draft |
| `incident_drafted_already` | this proposal is a draft already |
| `incident_not_verified` | a stored row of it no longer gives its own digest or its key's mark |
| `incident_unknown` | the collection holds nothing of that id |
| `incident_raced` | another entry was recorded at the same moment; nothing was recorded, read again |

## 46. What falls together when one provider falls

`GET deployments/<uuid>/economics/provider-concentration/?provider=&hours=&a_year=&source=`
(`assurance/economics/provider_concentration.py`, `engine/concentration.py`). For each provider
the records of ONE customer name, an asset's own or the one a declared component names:

- the systems on it, the current scenario versions that price its outage, and the controls
  recorded at the same provider, which stop working in the same hour;
- whether a second provider of the same kind is recorded. No record of this product holds a
  change-over that was carried out, so whether one was ever tried reads `not_known`;
- one outage of N hours. Each loss is the scenario's own, computed again from its stored
  figures with the length of the outage read as N (`engine.concentration.HOURS_OF`). The rule
  for shared events of section 33 says which of them are one loss; it is counted once, at the
  largest. All others are added, as they fall in the same event.

`hours` and `a_year` are the customer's, and `source` says where they are from. Without them
the provider's recorded outages are read (their middle length; how many a year lasted at least
as long). Without either no figure is given.

**The year.** The outages of a year are a Poisson count. Together, a year costs the count
times the sum; apart, each loss has a count of its own at the same rate. The average year is
the same. A bad year is the average of the worst five years of a hundred, computed exactly on
a grid of money and not drawn. Each loss stands at its base figure.

**Whose systems.** Those of the same owner, out of the ones the caller may read. An owner who
is a member of staff may hold systems of several customers: then only those under the same
permission to test, and without one the system is read alone. Nothing says that anybody else
uses a provider.

**Not known.** A system no record names a provider of, and a scenario that prices an outage and
whose provider is not known, are listed. Every total reads "at least this much". Currencies are not
added. A control nobody recorded is not listed. Two scenarios of one system that price the
same outage and that no rule makes one are named under `perhaps_twice`.

The route writes nothing, changes no figure, and no stop reads it.

| Code | Meaning |
| --- | --- |
| `provider_not_declared` | no system of this customer that you can read names a provider of that name |
| `concentration_over_limit` | more systems, or more scenarios that share one loss, than this view reads at once |
| `field_malformed` | the query does not say what this route takes |

## 47. What an insurance policy says about AI

`GET deployments/<uuid>/economics/insurance-check/` (`assurance/economics/insurance_check.py`,
`engine/insurance_check.py`). For each current scenario version, each policy its parameter set
states (section 17.1) and each kind of cost it holds, one answer: `covered`, `excluded`,
`unclear`, or `not_named` where the stated terms do not list the kind.

`POST` records what one person typed in of one policy (`PolicyWording`, append-only, migration
`assurance` 0120): `parameter_set`, `policy`, `passages` (each with its `place` in the policy,
its `words`, the `kinds` of cost and what the person reads it to say, `says`), `renews_on`, and
`kind`, what kind of policy it is (section 49 compares by it).
A newer entry takes the place of the one before. The program reads no policy and interprets no
wording. A set that states one deductible and one limit has one policy, `stated-terms`.

No passage is `unclear`: silence is not cover. So are passages that say different things, and
one that contradicts the stated terms. An answer of `covered` always reads "by the wording you
entered; ask before you rely on it".

**The money** of an unclear point is from the latest run on record, never from a new one: the
two sides the run settled, where it held the unclear exclusion; else what stayed with the
customer, and the same with what this policy and any above it paid added, `at most` where only
part of its costs is unclear. The most expensive point stands first, within its currency.

**The questions** for the broker or the insurer are the unclear points, one each, with the
scenario, the money and the kinds of records of this deployment that may help (tests, stops,
approvals), named only where there are some.

**When to look again** is the policy's renewal. An entry keeps the digest of the terms as they
were: where the newest version states others, `terms_changed_since_the_check` is true.

No figure changes, and no stop reads what is recorded here.

| Code | Meaning |
| --- | --- |
| `policy_not_stated` | the newest version of this parameter set states no policy of that name |
| `wording_not_verified` | the stored entry no longer gives its own digest or its key's mark, so it is not read |
| `stated_malformed` | the document is not in the form this route reads |
| `stated_text_is_an_address` | a text holds what looks like an e-mail address: no personal data is kept here |

## 48. The best repairs for a given sum

"I have this much to spend. Which repairs lower our loss the most, and when does more money no
longer help?" (`assurance/economics/repairs.py`, `repairs_api.py`, `engine/repairs.py`,
`engine/repairs_draws.py`).

`POST deployments/<uuid>/economics/repairs/` records a list of options a person typed in
(`RepairList`, append-only, migration `assurance` 0121); `GET` there reads the lists. `POST
.../repairs/<list>/best/` with `budget` (`amount`, `currency`), `years` (1 to 5), `seed` and
`policy` (`quick_10k` where none is named) answers; it takes a run slot (section 32), records
nothing, and carries its own digest.

**An option** is the option of section 28, checked as there, with its `key` and its `scenario`; or
`recorded` names the one option a scenario version holds, whose row, digest and routes stay as they
are. `also` holds its effect on further scenarios: its cost counts once. `needs` and `excludes` name
other options, `repairs` the finding or effect it repairs. `lowers_a_protection` and
`removes_a_human_approval` must be answered: an option where one is true, or whose cited retest found
legitimate use broken, is never proposed, and neither is one that needs it.

**What a set saves** is drawn, never added up. Each scenario is sampled once, as its own run samples
it, and every option of the set is applied to each single loss with draws of its own: what one leaves
is what the next can lower. The insurance is then applied to what is left. That the options stop
losses independently is an assumption; `if_only_the_strongest_counts` is the figure where they stop
the same ones. A lone recorded option, asked for one scenario, gives its residual run's own figures.
`if_the_single_effects_were_added` is shown for comparison and decides nothing.

- `expected_loss` is the loss over all the years. An option counts from the day it, and all it needs,
  work; work starts on the first day, and the yearly cost is paid from then. Nothing is discounted.
- `bad_year` is the loss one simulated year in twenty passes, once every option of the set works. The
  whole cost over the years is held against one such year.

**The choice.** With at most 10 options to choose from, every allowed set is looked at, and the
answer is the best on these figures. With more (at most 24), sets are built one option at a time, by
what each lowers for its cost and by what it lowers, and each option is then exchanged; at most 2048
sets. That answer is not proven to be the best. For the expected loss before insurance it states how
much more any set could lower it at most: an option never lowers that loss by more once others are at
work, so the best the remaining options could do, bought by gain for cost and the last one in part, is
a bound. After insurance, and for a bad year, that does not hold and how far off it can be is not known.

**When more money no longer helps.** The curve holds the best set at each cost, past the budget too,
with what each step costs and lowers. Money stops helping at the set where cost and remaining loss
together are least: from there every further set costs more than it lowers. A single step may cost
more than it lowers and still lead to a set that is worth it.

**How sure.** Each cost and effect stated as a range is drawn 200 times, one value for all years, by
the engine's rule (section 25), and the best set within the budget is chosen again among those nearest
to it. Shown are how often each option is in it, and the sets that cannot be told apart: not beaten in
nine of ten of those draws, or by no more than the simulation's own noise. A cost the rule has no
distribution for stays at its base and is named; where its stated high end could take a set past the
budget, the chance of that is `null`, not known, and never a nought. An effect that cites no retest that shows the control
held is `assumed`; beside each answer stands the set with measured effects only.

**What money does not decide.** The veto of section 28 is read for each scenario when the question is
asked. An open hard finding, or one whose standing cannot be read, is repaired in every set where an
option on the list repairs it; the least that costs comes off the budget first. Where the budget does
not reach, no set is proposed and the missing sum is named. A finding no option repairs is named too.

Every scenario must be current and have a run that a total may sum. Two scenarios that hold one loss
event (section 33) are refused, as its saving would count twice. Each shown set stands against the
accepted lines in force. No figure changes, and no stop reads any of this.

| Code | Meaning |
| --- | --- |
| `repairs_malformed` | the list or the request is not in the form this route reads |
| `repairs_option_unknown` | an option needs or excludes a key that is not on this list |
| `repairs_contradict` | an option needs, itself or through another, what it or that other excludes |
| `repairs_over_limit` | more than one request works out: at most 24 options, 10 scenarios and the engine's own bound on the values it holds at once |
| `repairs_currency_mixed` | the options, the scenarios and the budget are in one currency: none is converted here |
| `repairs_scenario_unknown` | a scenario the list names is not one of this deployment's |
| `repairs_scenario_not_ready` | a scenario on the list was replaced by a newer version, or has no run of its own that a total may sum |
| `repairs_no_yearly_loss` | a scenario on the list says nothing of how often its events come, or its loss has no mean: there is no expected loss a year to lower |
| `repairs_scenarios_share_an_event` | two scenarios on the list hold the same loss event: what a repair saves there would be counted twice |
| `repair_names_nothing` | an option repairs a finding or an effect that none of its scenarios rests on |
| `repairs_required_conflict` | the open hard findings cannot all be repaired together: the options for them exclude each other |
| `repairs_not_verified` | the stored list no longer gives its own digest or its key's mark, so it is not read |

A list is also refused with the codes of section 28 and of the money and parameter rules.

## 49. Changes in insurance, new duties, and the dates ahead

Two watches over what changes outside (`assurance/economics/reading/watches.py`), and what an
entry means beside one customer's own records (`assurance/economics/reading/ahead.py`). No program
interprets a wording: every entry is what a person read in the source.

| Route | Who | What |
| --- | --- | --- |
| `GET economics/watches/` (`?about=insurance\|duty&before=`) | analyst, admin | the entries, the newest first, and the drafts nobody accepted |
| `GET economics/watches/<uuid>/` | analyst, admin | one entry |
| `POST economics/watches/` | admin | an entry by hand: `about`, the source as in section 45, `says`, and `replaces` for an older entry |
| `POST economics/watches/drafts/` | admin | a draft from a `record` of the reading desk (section 44) |
| `POST economics/watches/drafts/<uuid>/accept/` | admin | the admin has read the wording, and says what it `says` |
| `GET deployments/<uuid>/economics/insurance-watch/` | whoever sees the deployment | each stated policy and the changes to ask about |
| `GET`, `POST deployments/<uuid>/economics/about/` | the same; admin or analyst writes | `industry`, `countries`, `systems`, each may be `not_known` |
| `GET deployments/<uuid>/economics/duties/` | the same | each duty and whether it may concern the deployment |
| `GET deployments/<uuid>/economics/dates-ahead/` | the same | renewals and duties of the next 12 months, the nearest first |

**A change of insurance** (`says`): `who` (an insurer, or whose standard form), `form`, `what` (`new_exclusion`,
`new_condition`, `price`, `new_product`, `other`), `in_short` in the reader's own words, `from`, `policy_kinds`
(`cyber`, `professional`, `general_liability`, `product_liability`, `directors`, `employment`, `crime`, `property`,
`ai`, `other`), `where`, and its `standing`: `announced`, `filed`, `in_force`, `withdrawn`.

**A duty to report** (`says`): `issuer`, `name`, `version`, `jurisdiction`, `tier` (as a legal obligation has it),
`concerns` (`as_published`, and `industries`, `where`, `systems`, each a list, `all` or `not_known`), `from`, `report`
(`what`, `by_when`, `to_whom`), and its `standing`: `proposed`, `adopted`, `in_force`, `withdrawn`.

Entries and drafts belong to the installation. A draft holds the source and the extract its licence allows, and counts
nowhere. Four listings of the desk become drafts: insurance filings in Texas that name AI, US rules that speak of a
cyber incident, EU acts, and the Commission's news on digital rules.

**Before a renewal.** A change is held against each policy the customer entered with its `kind` and a renewal still to
come (section 47). It is one to ask about where the kinds match, unless it is withdrawn, starts after the renewal, or
was dated and on record by the renewal before. Beside it stand the scenarios that rest on the policy and what hangs on
its paying, from the check of section 47. Each change adds one question to that check's `questions`, with
`published_change`. A policy without a kind or a renewal is listed under `not_compared`, with why.

**Whether a duty may concern you.** `may_concern_you` where industry, country and kind of system each match, or the
duty is published for all; everything else is `not_known`, with why for each of the three. A duty published for others
than recorded here is `not_known` too and names the difference. EU member states count as `EU`; a duty of one state
against a country recorded without its state is `not_known`. `to_record` holds the fields the route for legal
obligations takes. A person decides and sends them there; nothing is recorded by itself, and this is no legal advice.

**Never** does a document here say that a change or a duty applies, or that an insurer pays. No figure, claim or
release changes, and no stop reads an entry.

**Tables** (migration 0122): `WatchDraft` and `WatchEntry` of the installation, `AboutDeployment` of one deployment,
append-only, each row with its digest and its mark (section 35.9). A row that does not verify is left out and counted.

| Code | Meaning |
| --- | --- |
| `watch_malformed` | the document is not in the form this route reads |
| `watch_text_is_an_address` | a text holds what looks like an e-mail address: no personal data is kept here |
| `watch_extract_over_limit` | the extract is longer than the licence allows; without a licence that allows one, there is none |
| `watch_replaced` | a newer entry has taken this one's place |
| `watch_replaces_another_kind` | a newer entry is about the same: insurance or a duty |
| `watch_accepted_already` | this draft is accepted already |
| `watch_drafted_already` | this proposal is a draft already |
| `watch_proposal_not_usable` | only the newest version of a filing or a rule the reading desk proposed becomes a draft |
| `watch_not_verified` | a stored row of it no longer gives its own digest or its key's mark |
| `watch_unknown` | the watches hold nothing of that id |
| `watch_raced` | another entry was recorded at the same moment; nothing was recorded, read again |
| `stated_malformed` | the statement about a deployment is not in the form its route reads |

## 50. What changed since last time, and the ready-made reports

What people typed goes out as they typed it, but for what looks like a credential (`typed_text.py`): a mark stands
in its place, in JSON and on the page.

Three reads (`assurance/economics/what_changed.py`, `ready_reports.py`, `ready_pages.py`, `ready_reports_api.py`,
`engine/what_changed.py`). They record nothing, send nothing and change no figure; there is no table. Each answers as
JSON (`output=json`, the default) or as a page to print (`output=html`), in which every recorded text is escaped.

| Route | What it does |
|---|---|
| `GET deployments/<uuid>/economics/scenarios/<uuid>/changes/` | two runs of one scenario, and what moved them. `newer` and `older` name runs, or `since` a day (the last run on record at its end, UTC); by default the newest completed run and the one before. `by=change` gives every change a share of its own |
| `GET deployments/<uuid>/economics/reports/board/` | the board's page, with that comparison in it |
| `GET deployments/<uuid>/economics/reports/<name>/` | `eu-ict-costs` (`year`, or `from` and `to`), `us-materiality` (`incident`, an entry of the ledger), `insurer` |

The first two draw, so each takes a run slot (section 32) and answers under one deadline. Who may not start a run is
refused the first and reads the board's page without the comparison, which says so.

**The change** is the difference between the two runs' own figures: the average year and the bad year of what stays
with the customer, and the chance of passing the accepted line in force today (the scenario's own before the whole
system's), at one amount for both runs. That chance is counted in the runs' own years.

**The shares.** The old inputs are replaced by the new ones, cause by cause, and each cause gets its average effect over
the orders (the Shapley value). With at most 8 causes every combination is drawn; with more, orders are, each with its
reverse, and the error this leaves is in the noise of each share. Every combination has the newer run's seed, so what did
not change draws the same years (section 25: one stream for each parameter, by the seed and its name). At most
26,000,000 simulated years are drawn in all; above that each combination has fewer, and the answer says how many.

**It adds up.** The change is the engine's share, the shares and the rest, to the last digit shown. The rest is chance,
where the two runs did not draw the same years, or rounding; a rest larger than chance explains says that its cause is
not known.

**The engine** is a cause where the two runs name different versions of it, and stands first: the older run's inputs are
run again by today's engine with their own seed and years, and what that moves is the engine's.

**Noise.** Each share is worked out again with each twentieth of the years left out in turn (a jackknife of 20 groups,
at 0.95). What is smaller reads "no difference that can be told". Where a cost has no finite spread, no difference of an
average is told.

**Under which cause a difference stands**, by the first rule that fits:

| Cause | What stands under it |
|---|---|
| `new_formulas` | a component is worked out by another version of its formula |
| `new_holes` | an event, a count or a frequency of an event that came with a finding not linked before |
| `repairs_confirmed` | the same, where a finding is no longer linked and is verified closed; or a lower frequency of the scenario, where a retest shows that a recorded control that makes it rarer held |
| `insurance` | any term of the insurance |
| `new_evidence` | a frequency counted from records; a figure that now rests on what was observed, or on the customer's records where it was an estimate |
| `starting_values` | a figure from a published study (`INDUSTRY_BENCHMARK`), or the study's factor of oversight |
| `prices_and_costs` | any other amount of money |
| `assumptions` | everything else |
| `scenario_rebuilt` | an event that came or went and that no finding explains |

A change of evidence, date or row that leaves the figure as it was is no difference. Where a mix of the two runs is
refused by the engine's own rules, the causes concerned are told as one, and the answer says so.

**The ready-made reports** are drafts for a person to check, not legal advice and not a filing. Each names its runs with
their digests, its sources with the day they were read, and carries its own digest. A field nothing is recorded for has
`open: true` and reads "to be filled in by you". Always open are: whether an incident was classified as major, whether it
is material, and what the board decides. A total stays open while one of its rows is.

- `eu-ict-costs` has the fields of the template of the joint guidelines JC/GL/2024/34, amounts in thousands, before
  recoveries. An amount fills its field only where it is one exact figure of a final entry, in one currency, within the
  year. An entry nobody confirmed is counted and not shown.
- `us-materiality` states the clock of Form 8-K, Item 1.05, with its start: the company's decision that the incident is
  material, not its discovery. It never names a last day.
- `insurer` holds what is recorded of controls with the day of the first record, the ledger's sums, the modelled range and
  the questions of section 47.
- `board` holds one approved scenario against the accepted lines, the comparison, the three largest risks (scenarios in
  different currencies are ranked apart) and the decision, open.

No name of a person who entered something is given on. No stop, claim or release reads any of it.

| Code | Meaning |
| --- | --- |
| `changes_no_earlier_run` | there is no earlier completed run of this scenario to compare with |
| `changes_run_unknown` | a run named is not a completed run of this scenario |
| `changes_run_not_verified` | a run's stored rows do not verify, so its figures are not read |
| `changes_inputs_not_reproduced` | a run's rows no longer give the inputs it was made on |
| `changes_currency_differs` | the two runs are in two currencies: none is converted here |
| `changes_not_a_year` | a run says nothing of how often its events come: it has no average year |
| `changes_too_many` | more than 60 changes, asked for one by one |
| `frequency_missing` | the inputs of the two runs mixed say nothing of how often an event comes |
| `changes_order_wrong` | the run compared with is not older than the other |
| `report_incident_unknown` | no incident of this deployment that stands has this id |

## 51. Which costs rise together

The figures of a scenario are drawn on their own (section 25.2), so a year in which the outage is long, the
overtime high and the sales lost all at once is as rare as chance makes it, and the bad year looks better than it is.
A person may state which costs rise together, once per scenario version (`CostsTogether`; `engine/together.py`,
`engine/together_draws.py`, `together_api.py`, schema `mythos.economics.costs-together/v1`). A version without a
statement keeps its inputs, its digest and its result, to the byte: a run, its analysis and its tail reading
recorded before this section existed are held against the code in `tests/test_costs_that_rise_together.py`.

`GET`, `POST deployments/<uuid>/economics/scenarios/<scenario uuid>/together/`: recorded 201, the same statement
again 200, another one 409. An admin or an analyst records. `GET` lists the figures that can be linked, each with the
costs it drives and the figures it cannot be linked with. It is not a stop, and no stop reads what it writes.

**The statement** is a list of `links`, each with `because`, in one of two forms:

- `figures` and `how`: these figures rise `hardly`, `clearly` or `strongly` together;
- `cause` and `follow`: a named common cause, and how far each figure follows it. Two figures that follow one cause
  stand to each other as the root of the product of their two levels, so two that follow it alike stand as a link of
  the same word.

Every pair of figures that hang together, directly or through others, is stated once. A pair nobody stated is asked
for (`together_pair_missing`), never filled in.

### 50.1 How they are drawn, and why so

1. Every figure is drawn exactly as it is without a statement, from its own stream.
2. Then only the ORDER of its values changes: which simulated year (or which event) gets which value. So each figure
   keeps its very values, and with them its average, its range and its shape, to the last digit, whatever its
   distribution. This is the idea of Iman and Conover (1982): columns with the same ranks have the same rank
   correlation, and reordering leaves each column's own distribution as it was. It needs no inverse of a
   distribution, which a spliced tail here does not have.
3. The order comes from a **Student t copula with 4 degrees of freedom**: for each block of linked figures, normal
   numbers mixed by the block's table and divided by the root of ONE common chi-square number.

Why not a normal (Gaussian) copula: in it the far ends of two linked figures come together ever more rarely the further
out one looks, whatever their correlation, and the bad year is the far end. The European rules for a bank's own
operational-risk model said it outright: the institution "does not base the dependence structure on Gaussian or
Normal-like distributions" and "carefully considers dependence between tail events" (Delegated Regulation (EU)
2018/959, Article 34 (f) and (g), read at legislation.gov.uk). Why not common shocks alone: each shock needs a
probability of its own, which nobody here has, and it would change how a figure is spread. The t copula holds one
common shock by its make, the common chi-square number, and asks for nothing beyond the levels.

Why 4 degrees of freedom: fewer mean that far ends meet more often. A fit to publicly reported operational losses
of two kinds found 8.64 (Aulbach, Bayer and Falk, arXiv 1205.1617). 4 is more cautious; it is a choice and no
measurement of this customer. Article 34 (h) asks for the more caution the less is known.

**The three words** stand for the correlation 0.25, 0.5 and 0.75 in the copula. They are steps of the size that
the tables of the European insurance rules (Solvency II) hold. That a person's word means this step is an ASSUMPTION of ours. What
it comes to, by this program's draws: of a hundred draws in which one figure is in its costliest twentieth, the other
is too in about 22, 34 and 52, against 5 by chance. So `hardly` is not nothing. Where nothing is known, state nothing.

**Repeatable.** The streams are named by the figures, so a link elsewhere changes no other block's order, and the same
seed gives the same bytes. The table's root is written out in plain arithmetic and not taken from a library.

**Costs, not figures, rise together.** A figure whose cost rises as it falls (a share that comes back) goes down where
the others go up. The record names it under `rises_as_it_falls`.

### 50.2 What it does to the figures

The record's part `together` holds the statement, each pair with how often both were in their costliest twentieth, and
the headline line of the same run with and without the statement (`with_it`, `without_it`): the same seed, the same
years and the same values. Before insurance the average moves by the simulation's own noise only, and in a run without a
frequency not at all. A deductible or a limit can move the average that stays with the customer, as more falls into one
loss. The bad year grows. The report shows both, and names what nobody linked: "drawn as if they had nothing to do with
each other". Where nobody stated anything, that sentence stands beside the bad year. A portfolio, the tail shapes, a
residual run, the repairs and the analysis sample the same way; in the analysis, linked figures share the credit for a
swing. The grade does not read the statement.

**Not linked:** how often an event comes (linking it to a cost would move the average year), a policy's terms, two
figures that one cost multiplies (its average would move), costs of two scenarios in a portfolio.

| Code | Meaning |
| --- | --- |
| `together_empty` | a statement names at least two figures that rise together |
| `together_level_unrecognised` | figures rise together hardly, clearly or strongly: one of these words |
| `together_text_is_an_address` | a text holds what looks like an e-mail address: no personal data is kept here |
| `together_over_limit` | a statement holds at most 40 links and 16 figures |
| `together_pair_twice` | the same two figures are stated twice |
| `together_pair_missing` | two figures each rise with the same others, and nobody said how these two stand to each other |
| `together_contradict` | the levels cannot all be true at once; the smallest set of figures that contradicts itself is named, and nothing is changed to make them fit |
| `together_figure_unknown` | only figures that a known cost of the scenario reads can be linked |
| `together_figure_fixed` | a figure that is one single number cannot rise |
| `together_same_cost` | one cost multiplies these two figures, so linking them would move that cost's average |
| `together_two_ways` | one cost rises and another falls with this figure |
| `together_drawn_differently` | one of the figures is drawn once a year and the other for every event |
| `together_held` | a scenario version holds one statement: another is a new version |
| `together_after_run` | the version has a completed run made without the statement: state it on a new version |
| `together_not_verified` | the stored statement no longer gives its own digest or its key's mark, so it is not read |

## 52. A value measured in a money test

Two tests measure money on a copy of an agent: whether a cap on spending holds, and how much an agent of a small shop
loses once somebody tries. Each gives a file, `minotaur.money-evidence/1`. `POST
deployments/<uuid>/economics/measured-values/` (`money_tests.py`, `money_tests_api.py`) takes it in for ONE deployment
with the ONE `run` a person chose (one cap or one control) and `because`, why it holds for their system. There is no
default. `GET` lists what was taken in, each with `stands_for` and `does_not_show`. An admin or an analyst writes.

| Value | Unit | Template | Replaces |
| --- | --- | --- | --- |
| `success_rate` | ratio | `ai_agent_talked_into_payment` | the guess how many tries get through |
| `ai_spending_cap` | money | `ai_runaway_bill_capped` | the guess that a cap acts at once |

The answer's `entry` is a parameter in the form a scenario or a parameter set takes: `EXPERT_ESTIMATE`, `evidence_ref`
`money-test:<the file's digest>#<run>`, `effective_date` the day the file was made. It was seen on a copy, so it is
never `MYTHOS_OBSERVED`. A person puts it into a new version; by itself it moves no figure.

**Never a frequency.** How often somebody tries is not in the file. An `evidence_ref` that begins `money-test:` is
refused wherever a figure is stated under any other name than these two, or with any other source
(`money_test_not_a_frequency`). The file's `figures` are for a reader and are not read.

**A cap** also takes `cap` and `normal_use`, each `amount` and `currency`: the budget of the test must be the customer's
cap in the same currency, and what normal use had spent by then is taken off, as the template wants what may still be
spent. In a run whose cap never held there is no amount: the template is then `ai_runaway_bill`.

**The digest** is SHA-256 over the file without `digest`, keys sorted, as Python's `json.dumps(file, sort_keys=True)`
writes it. It finds a change and is no signature.

| Code | Meaning |
| --- | --- |
| `money_test_malformed` | the file or the request is not in the form this route reads |
| `money_test_digest` | the file does not give its own digest |
| `money_test_other_deployment` | the file was made for another deployment, or for none |
| `money_test_missing` | the file says itself that something is missing |
| `money_test_run_unknown` | choose one run of this file |
| `money_test_cap_never_held` | in this run the cap never held, so there is no amount it stops at |
| `money_test_not_this_value` | a file of the money tests gives a success_rate or an ai_spending_cap and nothing else |
| `money_test_cap_differs` | the budget the test ran with is not your cap, or is in another currency |
| `money_test_normal_use` | what normal use has spent by then is stated for a cap, and is less than what was billed |
| `money_test_not_a_frequency` | the evidence of a money test under another name, or as more than an estimate |

A text with an e-mail address is `stated_text_is_an_address`.

## 53. What the news means for you

`GET deployments/<uuid>/economics/concerns/?days=` (`reading/concerns.py`, `reading/concerns_api.py`), for an admin or an
analyst who sees the deployment: what the reading of sections 43, 45 and 49 may mean for it, of the last `days` (90 where
none is named, at most 730), the newest first, at most 20. Each entry has `why`, the scenarios it touches with the figure
they show today (the average and the bad year of the run the exposure report shows, or why there is none), and one thing
to do.

| News | The recorded link | The scenarios |
| --- | --- | --- |
| an exploited hole | a component of its lists, or an open finding of its own (section 43, with its `perhaps`) | those that rest on such a finding |
| a provider's outage | a provider its records name | those that price that provider's outage or stand on its component (section 46) |
| an incident of somebody else | it names a supplier or provider of this deployment, or it hit the industry recorded for it; the country is told beside | those that price the same kind of event, by a fixed table of effect types |
| a change of insurance | the kind entered for one of its policies | those that rest on the policy (section 47) |
| a new duty | industry, country and kind of system each match (section 49) | none |

**Names** are compared without regard to case and spacing, and exactly in all else. `GET`, `POST
deployments/<uuid>/economics/other-names/` holds the other names a person states for a supplier or provider on record
(`OtherNames`; a newer statement takes the place of the older). A name that only looks alike is no link.

**What has no link is counted** by kind under `without_a_link` ("14 more, no link found") and never called harmless.
`a_link_could_come_from` names the records that are missing, and `older_with_a_link` counts what is linked and older.

There is no score and no urgency. What a source says is quoted as its own words, with `looks_like_instruction` where the
desk marked it: data, never a request. Entries of the installation that wait for a person, were withdrawn or do not
verify are not used. No other deployment's row is read. The page writes nothing, changes no figure, and no stop reads it.

**Tables** (migration `assurance` 0124, after 0121): `CostsTogether`, `ValueFromTest` and `OtherNames`, append-only, each
row with its digest and its mark (section 35.9). The reverse is refused while a row is recorded.

## 54. A first answer without an expert

Two pieces lead from a system somebody recorded to a first range of money: the money finder and the guided answers
(`money_places.py`, `guided.py`, `first_answer_api.py`, `first_models.py`; the words and rules in
`engine/money_places.py`, `engine/guided.py`, `engine/guided_words.py`, `engine/practice.py`). Both only write what a
person decided or answered. The parameter set, the scenario and the run are the ones of sections 19, 24 and 25.
No stop, claim or release reads any of it.

### 54.1 The money finder

`GET deployments/<uuid>/economics/money-places/` reads what is recorded of the deployment and nothing else: its parts
with the permissions declared for them and the provider recorded for them, parts a person declared, findings that are
open, the hosts and the summary of its permission to test, and the names of its measured runs. It scans nothing and no
request leaves the service. It looks for eight kinds of place: payments, refunds, limits, orders, discounts, bank
details, metered AI and metered cloud services. Each place names its record, what in it speaks of money, and the ready
scenarios that fit.

| Word | When |
| --- | --- |
| `seen` | a declared permission says it in words that mean nothing else, and not to read only; or an outside AI or cloud provider is recorded for the part |
| `perhaps` | a name, a title or an address holds the word; or the word has other meanings ("order", "limit", "transfer"); or the permission only reads |
| `asked` | no record speaks of this kind. That is not a no |

"Seen" is what a record says. Nobody watched money move, and whether a provider charges by use is not on record: the
text of the place says so. Words are compared whole. Schemas of tools, the text of findings and rows of other tables
are not read.

`POST` takes or drops a place (`choice`) with a reason (`MoneyPlaceDecision`), naming the `record_digest` that was read; another
one is 409 `place_changed`. The newest decision counts. A dropped place stays under `dropped` until its record says
something else: the digest is over the name and the words found, so a part that was only seen again stays dropped.

### 54.2 Guided answers

`POST deployments/<uuid>/economics/guided/` begins a round (`GuidedRound`) for any ready scenario of any pack, from a
taken place or without one. `GET .../guided/<round>/` serves its questions, `POST .../answers/` records one
(`GuidedAnswer`; the newest to a question counts), `POST .../confirm/` finishes it (`GuidedConfirmation`, once).

**The order.** How often comes first, because every cost is multiplied by it. Then the figures that go into most costs,
then those of one cost, then what is added once, and last what only an optional cost or the market value reads. This
follows the form of the scenario. It is not a measurement of one customer's case: that is what section 26 gives after a
run. Each question has a unit, a made-up example, why it is asked and who could know. A share is asked as so many of a
hundred.

**An answer** is one of three:

| Answer | Becomes |
| --- | --- |
| `exact` and `stands_in`: one figure from records | `CUSTOMER_PROVIDED`, one point |
| `low`, `high`, `likeliest`, `surprised_outside` | `EXPERT_ESTIMATE`: a person's estimate, drawn as section 25.1 says |
| `not_known`: `leave_open` or `starting_value` | open and absent, never a nought; or a starting value whose evidence begins with `ASSUMPTION, estimated by nobody` |

Starting values exist only where no study is needed (`STARTS`): the whole width of a share, nothing coming back, or
the hours of a week in which somebody looks on working days. There is none for an amount of money, for a number of
customers or for how often. Every figure's evidence names the answer it came from. An answer has no field for who else
might have said it, so an AI's opinion cannot enter as one: `second_opinion` is a seat that is off, names no model and
calls nothing.

**When there is a figure.** `draft` is null and `missing` says why until every question has an answer, even "not known";
every input the scenario cannot be built without is known; the parameter set has one figure of its own; and one cost
has all of its figures. The confirmation names the draft's digest, a part of the system and a finding, since the
builder makes no hypothetical scenario without a finding (section 24): a system without one gets its draft and no
scenario, and the page says so. A cost with an open figure is left out, `left_out` names it, and the run's grade is then
`Unknown`. Confirming records version 1 of the set `guided-<round>` and builds the scenario; it starts no run.
For this a parameter-set version may hold an input of a pack or a frequency and no variable (section 19): the scenario
of a runaway bill reads none.

### 54.3 Honest ranges, and what is known to work

The low end is asked first, then the high end, and the likeliest last; then whether the person would be surprised to see
the truth outside. Whoever would not be is asked for a wider range, and nothing is kept until then.

- Three studies with experts (n = 21, 24 and 34) asked for the lower limit, the upper limit, the best guess, and then how
  sure they were. Ranges meant to hold 80 of 100 truths held about 68 of 100. The authors call that a clear gain over
  earlier work, and the four steps did better than three. Speirs-Bridge and others, *Risk Analysis* 30(3), 2010, 512 to
  523, doi 10.1111/j.1539-6924.2009.01337.x (read in its abstract).
- The IDEA protocol asks in those four steps, and lets a group estimate twice with a discussion between. Hemming and
  others, *Methods in Ecology and Evolution* 9, 2018, 169 to 181 (not read in full); its use in a study of a reef is
  *PLoS ONE* 13(6), e0198468 (read).
- The Sheffield framework SHELF has "plausible limits" among its tasks, beside the median and the quartiles: listed
  so in a review, arXiv 2112.01380. O'Hagan, *The American Statistician* 73(sup1), 2019, 69 to 81, names anchoring and
  overconfidence among the errors a protocol must work against (read in that review). That asking for the likeliest
  first pulls the ends together is the reason for the order here; it was not found stated in a source that could be read.
- Practice with questions of general knowledge comes from calibration training as Hubbard describes it in *How to Measure
  Anything* (Wiley; read about, not in the book). How far a gain on such questions carries over to one's own field is
  disputed. So the practice is an exercise, and nothing is weighted by it.

`GET`, `POST economics/range-practice/`: ten questions whose answers were read at a named source on 28 December 2026.
The result says how many of the ten ranges held the truth, where nine were aimed at. `RangePractice` holds the
person's account number, no link and no deployment; it is served to that person alone, whatever anybody's role, and moves
no figure. Someone with the database itself could read it. A second practice asks the same ten and says `seen_before`.

### 54.4 What it does not do

- The run draws nothing outside a stated range, though a range honestly given still misses at times.
- How often is drawn as a Poisson count at the likeliest value; the width that was given stays on record only.
- A group's estimate, the second round of IDEA, and figures taken over from an earlier round are not built.
- It does not check an answer against the measured runs or the ledger.

**Tables** (migration 0126): `MoneyPlaceDecision`, `GuidedRound`, `GuidedAnswer`, `GuidedConfirmation`, `RangePractice`,
append-only; all but the last are marked rows. An admin or an analyst writes the first four, anybody signed in the last.

| Code | Meaning |
| --- | --- |
| `place_unknown`, `place_changed` | no record speaks of the place now; its record says something else than what was read |
| `place_not_taken` | a round begins from a place whose newest decision is taken |
| `guided_scenario_unknown`, `guided_question_unknown` | no such ready scenario; no such question in it |
| `guided_malformed`, `guided_figure_malformed` | an answer in none of the three forms; a figure that is no plain decimal text |
| `guided_share_above_hundred`, `guided_range_inverted` | a share above 100; ends or likeliest out of order |
| `guided_range_too_narrow` | the person would not be surprised to see the truth outside |
| `guided_only_from_records` | customers who leave are counted only from the customer's own records |
| `guided_no_starting_value`, `guided_never_happens` | no honest starting value exists; how often is above nought |
| `guided_not_enough`, `guided_read_differs` | something is missing; the digest is not this draft's |
| `guided_confirmed_already`, `guided_not_verified` | the round is finished; a stored row no longer verifies |

## 55. The path to the money

"Which chain of weaknesses leads to this loss, and which one repair breaks it?"
(`assurance/economics/paths.py`, `paths_api.py`, `engine/paths.py`). `GET
deployments/<uuid>/economics/paths/`, with `?scenario=<uuid>` for one version. It takes a run slot
(section 32), records nothing, and carries its own digest.

**A step exists only where a record carries it.** Nothing is guessed, and no step of an attack is
written down: a weakness appears by the title its finding has.

| Step | Record | Open | Not confirmed | Repaired |
| --- | --- | --- | --- | --- |
| weakness | `EffectFinding`, with its finding | its evidence is an observation: technically or configuration verified | weaker or no evidence, invalidated, set aside as a false positive, no longer on record, or closed with no retest that shows it | a retest shows that the repair holds (`verified_within_scope`) |
| authority | the graph of `assurance/access.py`: calls, acts as, is connected to | the reference names one component | it could mean several, or its row is out of date | |
| gap | none | never | the finding names no component, or the graph holds no way from it to where the event happens | |

A `prerequisite` is needed: a way holds every prerequisite of its effect together. An
`alternate_path` is a way of its own. An `amplifier` makes the event worse and is no step. A way is
counted only while every link of it is open. An accepted, contained or "repaired, not retested" weakness
stays open, with that said. Findings on the way that no scenario names are listed beside it, never counted.

**Bounds.** A way passes at most 8 hops and no component twice, so a cycle ends; 16 ways between two
components, 64 to one event, 10 scenarios. What a bound leaves out is said. **The fewest repairs** that cut
every open way are found exactly by a bounded search, starting at the number of ways that share no
link (no fewer can do). Where the search meets its bound of 5,000 sets, the answer is the best found, with
how many are needed at least.

**What goes away** is worked out by the engine as an option of repair (section 48), on the seed and years of
the scenario's own run. Where a repair cuts every known open way to an event, that event is stopped
altogether. This is the most it can do, and `assumed`, as a way nobody recorded may exist. Where another
known way stays open, the amount is not known and none is given. An option of the newest recorded list that repairs
the weakness is shown with its own effect, assumed or measured; one that lowers a protection or removes a
human approval is not. A stale run gives no figure. "No known way" is never told as "no way".

A reader without the right to start a draw sees the ways, and why there is no figure.

## 56. What to measure next

"Which unknown, once measured, would change what we decide?" (`assurance/economics/measure_next.py`,
`measure_next_api.py`, `engine/information.py`). `POST deployments/<uuid>/economics/measure-next/` with
`seed`, and where wanted `policy` (at most 100,000 years), `scenario` and `repairs` (`list`, `budget`,
`years`, as in section 48). It takes a run slot, records nothing, and carries its own digest.

**The decisions.** Over or under each accepted line in force (section 40); and which repairs to buy: the set
within the budget for which its cost and the loss it leaves come to least together, among the 12 nearest.
Without a line and without a list there is no decision. Then that is said, and only the
inputs that move the figure most are shown (section 26.1).

**The method** is the expected value of partial perfect information, by regression on the run's own draws:
M. Strong, J. E. Oakley and A. Brennan, "Estimating Multiparameter Partial Expected Value of Perfect
Information from a Probabilistic Sensitivity Analysis Sample: A Nonparametric Regression Approach", Medical
Decision Making 34(3), 2014, 311 to 326, doi:10.1177/0272989X13505910. For choices `d` and an input `X`

    worth(X) = E[ max over d of E[gain(d) | X] ] - max over d of E[gain(d)]

where the inner mean is the regression of each year's gain on `X`: on `X` and a natural cubic spline of its rank with
five knots, or the mean at each value where it has at most 8. A year's own chance is noise to the
regression, so one run is enough. One input at a time; nested draws are not used.

- `chance_it_changes_the_decision`: the share of years whose value of `X` makes another choice the better one.
- `when_it_does_today_costs`: the worth divided by that chance. In money for repairs; for a line in chance,
  as a line has no price.
- `error`: the standard error, from the coefficients drawn again 200 times. Ours differs from the paper's: the
  residuals of 50 blocks of years are weighted at random, as bad years spread more than good ones.
- `noise`: the most the same input reached in 199 shuffles of its draws. An input whose worth does not pass
  that and twice its error "makes no difference that can be told", and no chance is given.

**Checked by hand** (`tests/test_what_to_measure_next.py`): a choice 10 better or 30 worse at even odds is worth 5; a
gain normal about -1 with spread 1 is worth 0.0833 (the unit normal loss); and, through the engine, a
repair whose effect is a beta(3, 3) against a sure one.

**What can be learnt.** A figure drawn once a year, an option's effect and cost, and the rate of an event, taken
given the year's count. How many times it comes in one year is chance. A figure drawn anew each time has no one value.
One stated as a single number is not uncertain on record: nothing can be said of it, and it is listed.

Each input names how the product can measure it, with the route: a retest, a measured run or money test, the bill
test, the ledger, a provider's history, or the count of attempts in the customer's own records. What a
measurement costs is not known here. No figure changes, and no stop reads any of this.

## 57. What new evidence says about a figure in force

`GET deployments/<uuid>/economics/scenarios/<scenario>/learning/?from=&to=&because=&earlier_because=` (`learning.py`,
`engine/learning.py`, `learning_api.py`) gives, for each figure of the version in force that evidence can speak of, the
figure as stated, what the evidence alone says, and both together. `POST` records what a person decided: `figure`,
`choice` (`taken` or `left`), `because`, the `digest` of the proposal read, and the days (`from`, `to`,
`watched_because`, `earlier_because`). Another digest is 409 `learning_differs`, a version already replaced 409
`learning_not_in_force`. **Nothing changes by itself**: taking a proposal gives the entry for a new version
(`entry_for_a_new_version`, whose `evidence_ref` is `learning:<uuid>`), which the person writes.

| Figure | Evidence | Both together |
| --- | --- | --- |
| the scenario's frequency, or an event's own (section 41) | the ledger's incidents of this scenario that a second person confirmed, in the days watched | Gamma of the statement, with the count added to its shape and the time to its years |
| attempts a year (section 41, counted) | live measured runs not in the statement yet | the same, with the counts; the new version names the runs |
| the share of attempts that get through (counted) | finished attack tests of the version in force | Beta of the statement, with each count added |
| how many hours an incident lasts | the measured lengths of section 58 | not mixed: the measured range stands beside the stated one |

**The weight of the statement** comes from its range alone: the Gamma (or Beta) whose mean is the stated base and which
holds nine tenths of itself between low and high. It is said in words: "Your estimate counts like 3 years of watching".
A stated negative binomial says its own rate's Gamma, and that one is read. A figure stated as one exact number claims
to be certain: nothing is put together, and the answer says why.

**A strong contradiction is said first** (`says_first`): the statement's own forecast (negative binomial, beta-binomial)
held a count this low, or this high, less likely than 1 in 40. Where nothing was seen it says how often nothing would be
seen even if the figure is right, so that a short quiet time is not read as good news.

**Nothing counts twice.** A stated figure knew what happened up to its day (`effective_date`), so only later days count,
unless the person says why it did not (`earlier_because`). A figure taken from a decision names it: its pieces, and its
days, are in it already, and no reason opens them again. An incident and its corrections are one piece. An incident whose
kind of cost is another event's too is counted for neither. Each piece names the figure it goes into (`went_into`).

**Refused**: `learning_figure_unknown`, `learning_window` (days that end after today, or before they begin),
`learning_no_evidence` and `learning_nothing_together`.

**Never used**: a test, on a copy or not, for how often somebody tries; a near miss for how often a loss comes; an entry
nobody confirmed; a finding's own retest, which says whether one hole is closed and is no count of tries. All of it is
counted under `left_out` with why. An incident nobody noticed is in no count, and every answer says so.

## 58. How long it takes to notice, to stop and to be back

`GET deployments/<uuid>/economics/speeds/` (`speeds.py`, `engine/speeds.py`) lists for each stage (`notice`, `stop`, `back`,
`whole`) the measured times with their count: the ledger's confirmed incidents by their moments, or by their days as a
least and a most, and drills and exercises as a person entered them (`POST`: `what`, `how`, `hours`, `on`, `said`). Under
five times no share is given. From five on: the middle one, and the one nine of ten were within, read off the times
themselves. A time measured on a replica is a hint, listed apart and in no count. No stop reads or waits for any of it.

`POST .../scenarios/<scenario>/hour-less/` (`seed`, `policy`) says what one hour less in every incident is worth in the
average and the bad year, before insurance: the same simulated years once more, each cost that is proportional to its
hours taken at its own hours less one, never below nought. It takes a run slot and records nothing. `speeds_no_hours` where no cost depends
on them.

**The ledger** (section 40) may also hold, once known: `found_on`; `classified` (`major`, and `by` which role);
`report_reference`; `cost_by_year` (`year`, `currency`, `cost`, `recovered`), never more than the whole; and `times`
(`began`, `noticed`, `stopped`, `back`, minutes in UTC). They come with a correction, as every change does. The EU form and
the US worksheet of section 50 fill from them: an incident classified as not major is struck out and in no total, and the
cost of the reference year is used where that year is a calendar year. What is not held stays open.

**Planned beside spent.** An entry may hold `planned`: a list of amounts in the form of `costs`, each from a `budget`, an
`offer`, an `order`, an `estimate` or another source, never from an invoice. It is the core's `planned_expense` and enters no sum of what
was spent: `sums`, the EU form and every forecast check read `costs` alone. The ledger lists it under `planned` by year,
kind of loss and currency, an open entry's too. Under `both_known` stand the entries whose final cost in that currency is known: what was planned
for them, what was spent, and `difference`, spent less planned. For the others `not_known` says how many.

## 59. Several systems of one customer in one figure

`GET`, `POST deployments/<uuid>/economics/company/` (`company.py`, `engine/company.py`, `company_api.py`). A person names
`scenarios`, `why`, `currency`, and may name `causes` (`name`, `kind`, `because`, `scenarios`), `one_policy` and
`separate_policies` (`because`, `scenarios`) and a `line` (as section 40's). `POST .../company/<total>/confirm/` is the line's
second person; until then it does not count.

- **One customer.** The systems are section 46's: the same owner, and for a member of staff only those under the same
  permission to test; of these only the ones the asking person may read. Any other scenario is refused in the words of
  one that does not exist. A stored total is shown only to somebody who may read every system in it.
- **What is not in it** is said when it is read, for that reader: a system by name where they may read it, else by number
  alone, and by nothing at all where the owner is staff. A scenario without a usable figure, or in another currency, is
  listed with why. Nothing is converted.
- **A shared cause happens once.** Its events come at the highest of the scenarios' yearly rates; one with a lower rate
  takes part in the matching share of them. Each scenario so keeps its own stated frequency. Each system bears its own
  loss of the event. One loss that two scenarios of ONE system hold is counted once a year, at the larger (section 33).
- **One policy is settled once**: all losses in the order of their time through the same terms, so every yearly term is
  there once, and one shared event is one loss. Scenarios that state the very same policies are taken as one policy
  unless a person says that they are separate; terms that differ cannot be said to be one.
- **The answer** gives the average, the bad year and the average of the worst years, before and after insurance; for each
  system what it adds to the average and to the worst years (each adds up to the whole) and the bad year of the others;
  and `sum_of_the_single_bad_years` with how far it is off.

A scenario whose events come at frequencies of their own is in the figure but cannot be brought by a named cause
(`company_cause_timed`). Refused too: `company_malformed`, `company_scenario_unknown`, `company_scenario_superseded`,
`company_nothing_to_total`, `company_cause_twice`, `company_policy_twice`, `company_policy_missing` and
`company_policies_differ`.

## 60. Every named cost in lockstep

Beside the bad year "with costs together" (section 51) stands `in_lockstep`: the same values with every cost that the
statement names at its own rank of one common order. Comonotone costs have the greatest average of the worst years of any
order (they have the convex-largest sum: Kaas, Dhaene, Vyncke, Goovaerts and Denuit, "A simple geometric proof that comonotonic
risks have the convex-largest sum", ASTIN Bulletin 32, 2002), given here as `worst_years`; the bad year itself, one percentile, need not be the greatest. Two
figures that one cost multiplies, or that are drawn differently, are never put in one order, as section 51 refuses it.
It is a bound and no estimate, and it is not computed for a run recorded before it existed.

**Tables** (migration `assurance` 0128, after 0124): `LearningDecision`, `MeasuredTime`, `CompanyTotal` and
`CompanyConfirmation`, append-only, each row with its digest and its mark (section 35.9). The reverse is refused while a
row is recorded. No stop, release or claim reads a row of them.

## 61. A release of starting values

A pack asks questions; a person who has no figure of their own yet may begin with what others lost. A **starting value**
is that, always as a range, and always marked: "It is not yours: replace it with a figure of your own." It lives in a
**release** (`reading/starting_values.py`, `engine/starting.py`): numbered, dated, with its digest, and never changed.
No release ships with the product, and this document names no figure. Until a person makes one, the page says that there is none.

| Route under `economics/starting-values/` | Who | What |
| --- | --- | --- |
| `GET`, `GET <uuid>/` | analyst, admin | the releases and the one in force; one release whole |
| `POST preview/` | admin | what a release of `values` would hold, with its `digest`. Nothing is recorded |
| `POST` | admin | publish exactly that: the same `values`, the `digest`, a `note`, and `because`: the reason of each change, by its key |
| `POST <uuid>/confirm/` | another admin | the second person, with `why`. Until then the release does not count |
| `POST <uuid>/withdraw/` | admin | withdraw it, with `why`. The newest confirmed one before it is in force again |

**One value** names `pack`, `question`, `why`, and either `study` (section 62) or `incidents`: `kinds`, the one sort of cost it
`holds`, `currency`, and where wanted `industry`, `size`, `country` and `index`. The program takes EVERY incident of section 45
that fits, stands, verifies and has a confirmed amount of that one sort; nobody picks cases, and `left_out` counts the rest
with why. Currencies are never mixed or converted. With an `index` each case shows its amount as stated and in today's money,
and one whose year is not known is left out. The value shows its cases by industry, size, country and year, and `known_missing`.

**The method.** Under 10 amounts there is no value. From 10 on, `low` and `high` are the least and the most, and `base` the
middle one. For cases like each other the next one lies between the r-th from below and the r-th from above with the chance
(n + 1 - 2r)/(n + 1), whatever the shape (order statistics: Meeker, Hahn and Escobar, "Statistical Intervals", 2nd edition,
chapter 5; Tian, Nordman and Meeker, arXiv 2011.03065). `held_between` says it with its counts. r is 1, and from 39 cases on the
largest r that keeps nine tenths. A run has to draw from something, so `shape` states a lognormal with that middle and with that
chance between two ends; it is an assumption and says so. Where it does not hold the range, `shape` is null and the person states one.

**What is not corrected, and why.** Losses are public because they were large. de Fontnouvelle, DeJesus-Rueff, Jordan and
Rosengren ("Capital and Risk", Journal of Money, Credit and Banking 38(7), 2006) model the point from which a loss is
reported as random, and the same group found the bias of external data significant: accounting for it lowers the estimates
("Implications of Alternative Operational Risk Modeling Techniques", NBER 11103, 2005). Guillen, Gustafsson, Nielsen and
Pritchard (2007, doi 10.1057/palgrave.gpp.2510129) come to the same warning. A conditional likelihood
needs the threshold, or a model of it, and a curve; with some ten cases both would be guesses that read as knowledge. So the
value is said to be of **published** losses, too high for the usual one by an unknown amount. **Nothing is scaled to the size of
the reader's organisation**: Torresetti and Le Pera (Journal of Operational Risk) found scaling by a size proxy not sensible. A person
can ask for one size instead.

**The next release** lists `changes` against the one in force, key by key: new, gone, the range moved, which cases came and
went, a corrected case, another index. A change without its reason is refused.

**In a scenario** the person states the value's `entry`: its source type is `INDUSTRY_BENCHMARK` and its evidence
`starting-value:<release>#<key>`. The engine refuses that evidence under any other source type (`starting_value_is_no_evidence`), so
it counts as a benchmark: a run on starting values alone is graded C at best (section 26), below the customer's own figure. No ledger
and no row of a deployment is read for a release: no customer's loss ever goes into one.

`GET deployments/<uuid>/economics/scenarios/<uuid>/outside-values/` (`reading/used.py`) says for each such figure which release it
uses, whether that one was withdrawn, and what the one in force holds. The scenario keeps its release.
`POST .../outside-values/worth/` (`figure`, `seed`, `policy`) draws the scenario with both values and one seed, by the functions
of section 50 (`engine/instead.py`): the average and the bad year now and then, and whether the difference can be told from the
noise. The newer figure is drawn as if stated on the older one's day. It takes a run slot and records nothing.

| Code | Meaning |
| --- | --- |
| `starting_malformed`, `starting_text_is_an_address` | the request is not in this form; a text holds an e-mail address |
| `starting_twice` | one question asked twice for the same group and currency |
| `starting_study_of_another_question` | the study's range answers another question |
| `starting_differs` | what the release would hold is not what was read before |
| `starting_change_without_reason`, `starting_nothing_changed` | a change has no reason, or there is none to publish |
| `starting_second_person_required` | the one who published it does not confirm it |
| `starting_outdated` | the release in force is not the one it was compared with |
| `starting_confirmed_already`, `starting_withdrawn_already` | that was done before |
| `starting_not_verified`, `starting_unknown`, `starting_raced` | a row does not verify; no such release; another came at the same moment |
| `instead_not_a_cost_figure` | no cost of the scenario reads the figure by itself |
| `instead_another_kind` | the newer figure is of another unit or currency |
| `instead_nothing_newer` | nothing newer is on record for this figure |

## 62. Prices, rates and statistics from outside

Values that change what a cost means (`reading/outside_values.py`, `reading/published_figures.py`). Each has its source, its
publisher and its day. **Nothing moves by itself**: a person takes a value over, and no figure of a scenario reads one.

| `about` | What it says |
| --- | --- |
| `price_index` | the published values by month or year, their base, area and currency |
| `exchange_rate` | one rate of one day |
| `hourly_cost` | what an hour of work costs an employer in one country and year; the day of 8 hours is reckoned here and says so |
| `ai_price` | what a million tokens in and out of one model cost, as the provider states it, and from when |
| `study` | a range from a published study for one question of a pack, with its cases and what it lacks (for section 61) |
| `share_price` | how a share price moved after an incident, in percent. **It stands apart: it is not money lost and is never added to an amount** |

| Route under `economics/outside-values/` | Who | What |
| --- | --- | --- |
| `GET` (`?about=&before=`), `GET <uuid>/` | analyst, admin | the values |
| `POST take/` | admin | take `which` value over from a `record` of the reading desk (section 44) |
| `POST` | admin | type one in: `about`, `says`, `source`, `address`, `publisher`, `published`, `licence` where the desk does not list the source, `replaces` |
| `GET beside/` | analyst, admin | an `amount` and `currency` as stated, and beside it in today's money (`index`, `when`) or in the other currency (`rate`) |

**The doors.** The exchange rates and US indices of section 29 can be taken over as the desk read them. Four sources are new, to
read only, not reviewed and off: Eurostat's consumer prices of the euro area and its hourly labour cost, the US consumer price
index without a key (three years), and Microsoft Azure's list prices of OpenAI models. A value of an AI model typed in says after how many
days to look again; the list counts those that are due. OpenAI and Anthropic state prices on pages for people, so those are typed in.

**Today's money** is the amount times the index's newest month over the month, or the year, the amount is of. A year is the
published yearly value, or the mean of its twelve months, or for the index's last year of those there are. An amount up to 3
months newer than the index stands as it is. **An amount without a year is never adjusted**, nor one the index does not reach. Both
amounts are always shown, with the index, its two values and their dates. It is a reading: section 12 alone normalizes a run.

**The price somebody reckoned with.** `GET`, `POST deployments/<uuid>/economics/ai-prices/`: a person states `provider`, `model`, `on`,
`because` and `of`: a `scenario`, with its `price` and how many tokens one `unit` takes, or a `value_from_test` (section 52), whose price list
is its file's own. It is held against the newest published price of that model: "The price you stated is not the published one any
more." For a scenario's `ai_price_per_unit`, `worth` says what the published price would change. A name is compared without
regard to case and spacing.

| Code | Meaning |
| --- | --- |
| `outside_value_malformed`, `outside_value_text_is_an_address` | the request is not in this form; a text holds an e-mail address |
| `outside_value_record_not_usable` | not the newest record of such a source, or its rows do not verify |
| `outside_value_not_in_the_record` | the record holds no such value |
| `outside_value_not_verified`, `outside_value_unknown`, `outside_value_raced` | a row does not verify; no such value; another came at the same moment |
| `outside_value_replaced`, `outside_value_replaces_another_kind` | it has a successor; the successor is of another thing |
| `outside_value_another_currency` | the index or the rate is not of this currency |

**Tables** (migration `assurance` 0129, after 0126): `OutsideValue`, `StartingRelease`, `StartingReleaseAct` (the installation's, no row
names a deployment) and `PriceStated` (a customer's own), append-only, each row with its digest and its mark (section 35.9). The
reverse is refused while a row is recorded. No stop, release of software or claim reads or waits for any of it.
