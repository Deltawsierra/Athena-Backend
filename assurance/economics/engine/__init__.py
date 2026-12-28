"""The pure core of Economic Exposure: vocabularies, the currency table, the
separation-of-duties rules, money, FX and cost-index normalization, and the
deterministic scenario engine, with no Django and no database.

Everything a calculation will later depend on is stated here once, as data and
pure functions, so the Django half (:mod:`assurance.economics.models`), the
fixtures and the tests all read the same codes:

- :mod:`.taxonomy`: the fifteen loss families, each with a stable code;
- :mod:`.provenance`: where a parameter came from (``source_type``), a source's
  licence class and its trust tier;
- :mod:`.confidence`: the confidence grades A, B, C, D and Unknown;
- :mod:`.currency`: the ISO 4217 table (minor units, active or retired,
  successor), which is mythos-core's one table, read through a thin adapter that
  refuses, on use and never at import, any table but the one pinned;
- :mod:`.governance`: who may review a scenario, how many people approve a
  sensitive override, which sources a production run may use, and the refusal
  code each rule gives;
- :mod:`.money` (E1): ``Money``, a ``Decimal`` and a code; full-precision
  arithmetic, display rounding, and the engine's refusal codes;
- :mod:`.fx` (E1): FX observations, the book and the policy a conversion reads,
  and the conversion with its provenance;
- :mod:`.cost_index` (E1): cost-index observations and the indexing step;
- :mod:`.normalization` (E1): native amount, event-date FX, cost index,
  valuation-date FX, in that order, with the provenance chain; since MVP step 12 the
  policy's primary source, a fallback past it and the sources that disagree with it
  (section 12.8);
- :mod:`.snapshot` (E1): reading a committed observation snapshot and its hash;
- :mod:`.parameters` (scenarios): a parameter's low, base and high, its unit, its
  source type and evidence, and the scenario engine's refusal codes;
- :mod:`.formulas` (scenarios): the versioned formula catalogue, each input's
  direction, and a loss component with its provenance;
- :mod:`.loss` (scenarios): loss events, their totals, insurance applied once,
  and the market-value line kept apart from cash;
- :mod:`.parameter_set` (scenarios): the customer parameter set's typed schema;
- :mod:`.templates` (the builder): the banking pack's six templates, the effect
  attributes and vocabularies, scope and precedence. Imported by the builder only,
  never on Django's load path;
- :mod:`.distributions`, :mod:`.simulation` (phase E2): the distribution catalogue
  and the seeded Monte Carlo sampler; :mod:`.twins` and :mod:`.scenario_simulation`
  (MVP step 7b): the formulas' vectorised twins and a scenario simulated through
  them. These import numpy, and nothing on Django's load path imports them;
- :mod:`.sensitivity` and :mod:`.grade` (MVP step 8): which parameters drive a
  simulated scenario's uncertainty, on the run's own draws (numpy too), and the
  confidence grade its evidence mix gives, weighted by that importance;
- :mod:`.charts` (MVP step 6): a stored run's chart-ready series, each line's
  exceedance curve and histogram, on the run's own draws (numpy too);
- :mod:`.tail_shapes`: a stored run's bad-year figure under a lighter and a heavier tail,
  and how its years are spread, on the run's own draws (numpy too);
- :mod:`.stated`: what a person states by hand, a tolerance line, a real loss and the
  period of a forecast, read strictly;
- :mod:`.forecast_check`: a forecast held against what happened, its marks, its score and
  the exact binomial interval; :mod:`.quarter`: how a quarter of a stored run's years is
  spread, on the run's own draws (the second with numpy);
- :mod:`.remediation` (MVP step 13): a remediation option's form and digest, and its
  economics from two stored runs;
- :mod:`.occurrence` and :mod:`.occurrence_draws` (spec section 41): how often each event
  of a scenario comes and how much the AI may do alone, as its owner states it, and the
  draws of such a run (the second with numpy);
- :mod:`.frequency_evidence` (spec section 41.4): an event's yearly frequency as attempts
  a year x share that succeeds x share that does harm, made from counted records;
- :mod:`.insurance_terms` and :mod:`.insurance_draws` (spec section 17.1): the terms of real
  insurance policies as the customer states them, one loss through every policy exactly, and
  the same over every simulated year (the second with numpy);
- :mod:`.concentration` (spec section 46): what one outage costs where many losses depend on
  one provider; :mod:`.insurance_check` (spec section 47): what a policy says about AI, beside
  its stated terms;
- :mod:`.repairs` and :mod:`.repairs_draws` (spec section 48): the best repairs for a given
  sum, the list and the question, and each set of options applied to each single loss (the
  second with numpy);
- :mod:`.what_changed` (spec section 50): what moved a loss between two runs of one scenario,
  each cause with its share (numpy);
- :mod:`.starting` (spec sections 61 and 62): a range read off amounts others lost, and an old
  amount in today's money;
- :mod:`.instead`: a scenario drawn once more with one newer figure in the place of the older;
- :mod:`.together` and :mod:`.together_draws` (spec section 51): which costs rise together, as
  a person states it, and the order the draws of such a run take (the second with numpy);
- :mod:`.paths` (spec section 55): the ways recorded weaknesses lead to a costly event, and
  the fewest repairs that cut them; :mod:`.information` (spec section 56): what it is worth to
  know one figure before deciding, by regression on a run's draws (numpy);
- :mod:`.money_places`, :mod:`.guided`, :mod:`.guided_words` and :mod:`.practice` (spec
  section 54): which words of a record say that money moves, the questions a ready scenario
  is asked with and the strict reading of an answer, their plain words, and ten practice
  questions; the second imports the pack registry, so only guarded modules import it;
- :mod:`.learning` (spec section 57): what new evidence says about a figure in force;
- :mod:`.speeds` (spec section 58): how long it took to notice, to stop and to be back, from
  measured times; :mod:`.company` (spec section 59): the scenarios of several systems of one
  customer in one figure, year by year. These three import numpy;
- :mod:`.portfolio` (E5): a deployment's scenarios totalled from their draws, year by
  year, with their correlation groups and shared events (numpy too);
- :mod:`.figure_normalization` (spec section 36): the stored normalization policy a
  build names, and the record of each figure it normalizes, replayed on every read;
- :mod:`.feeds` (MVP step 10): the four official publishers' adapters (ECB SDMX,
  the Fed's H.10, FRED/ALFRED, BLS), the feed registry, the normalised payload hash
  and the freshness table. It parses an answer; it never sends a request;
- :mod:`.catalogs` (MVP step 11): the AWS, Azure and GCP price catalogs', SEC
  EDGAR's (a filing watch, companyfacts, a filing's segment revenue) and the
  regulators' enforcement listings' adapters, their registry, records and SLA
  table; and :mod:`.context`, what those records may do: a cloud price or an EDGAR
  fact prefills a parameter only as a suggestion a person accepts, and an
  enforcement record is precedent with its citation, never a figure;
- :mod:`.pack_inputs`, :mod:`.pack_base`, :mod:`.pack_registry` and the industry
  packs (E7, spec section 37: :mod:`.pack_insurance`, :mod:`.pack_healthcare`,
  :mod:`.pack_saas`, :mod:`.pack_regulated_enterprise`, :mod:`.pack_government`,
  :mod:`.pack_manufacturing`, :mod:`.pack_mobility`; and :mod:`.pack_ai`, the losses
  that come with AI itself, in any industry): each vertical's scenario
  library and customer-input schema beside the banking pack. :mod:`.pack_inputs` is
  the schema alone, which the parameter set reads; the registry and the packs import
  the templates, and only the builder and the route modules imported GUARDED import
  them.

No module in this package may import Django, the REST framework, any part of
mythos-core but :mod:`mythos_core.currency`, or any other part of
:mod:`assurance` (which does). ``tests/test_economics_engine.py`` imports it in a
fresh interpreter with all of those poisoned and fails if any import reaches one.
"""
