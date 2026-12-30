"""What a scan may do, as switches an administrator sets for all scans and a person sets for one.

- :mod:`.rule`: the permissions there are and their words. What follows from a default, a lock, a scan's own
  setting and the levels above them is the shared core's one rule. Pure: no Django, no database.
- :mod:`.models`: the tables, whose rows are only added.
- :mod:`.asking`: the question, put at the moment of use. It never raises: what cannot be read is off.
- :mod:`.starting`: what a launch asks for, checked and kept with the scan it starts.
- :mod:`.signing`: what the engine is told a launch may do, signed, and signed again where something was turned off.
- :mod:`.for_the_engine`: the engine's question for the newest set while a run goes on.
- :mod:`.retesting`: the set of a retest, which the console sends to the engine.
- :mod:`.sign_in`: the test account a scan signs in with, and how briefly it is kept.
- :mod:`.changing`: who may change what, and the one insert that does it.
- :mod:`.showing`: the page of defaults, the panel of one scan and the history, as they are served.
- :mod:`.api`: the routes.

**No stop reads any of it.** A Stop, a pause, a stand-down, a revoke and a withdrawal of an engagement
load of this package the tables' columns alone, ask nothing here, and go through while the tables cannot
be read. Turning a permission off is not a stop: a scan that runs goes on.
"""
