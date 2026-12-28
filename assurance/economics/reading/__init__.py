"""The reading desk: what is read from outside for the economics part comes in here.

- :mod:`.sources`: the fixed list of sources, in code, each with its lane and its limits;
- :mod:`.desk`: whether a source may be read now and why not, the two acts of an admin (a
  licence review, a switch), and what the routes show;
- :mod:`.rounds`: one round through the list, for ``manage.py read_outside_sources``;
- :mod:`.exploited` and :mod:`.outages`: the readers of the two kinds of answer that are kept
  as facts: holes that are being exploited, and providers' own status histories;
- :mod:`.text`: what is done to a text from outside before it is kept;
- :mod:`.models`: the tables, all append-only;
- :mod:`.api`: the routes;
- :mod:`.incidents`: the collection of incidents that happened to others, with its own words
  (:mod:`.incident_words`), tables (:mod:`.incident_models`) and routes (:mod:`.incident_api`).

A source is read only when a person reviewed its licence and allowed it, an admin switched
it on, and live reading is on for the installation. The three lanes are three ways through
the code (:mod:`.rounds`): official figures go where the feeds of
:mod:`assurance.economics.feeds` already go and nowhere else; a proposal is kept and waits;
what is to read only is kept as text. Nothing of the engine imports this package.

It does not run by itself: nothing here schedules a round. It accepts no proposal, except
that a person may accept a penalty as an entry of that collection. It holds
nothing of a customer. No stop, pause or revoke reads it or waits for it.
"""
