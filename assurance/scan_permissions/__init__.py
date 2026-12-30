"""What a scan may do, as switches an administrator sets for all scans and a person sets for one.

- :mod:`.rule`: the permissions there are, and the one place that says what follows from a default,
  a lock, a scan's own setting and the levels above them. Pure: no Django, no database.
- :mod:`.models`: three tables whose rows are only added.
- :mod:`.asking`: the question, put at the moment of use. It never raises: what cannot be read is off.
- :mod:`.starting`: what a launch asks for, checked and kept with the scan it starts.
- :mod:`.changing`: who may change what, and the one insert that does it.
- :mod:`.showing`: the page of defaults, the panel of one scan and the history, as they are served.
- :mod:`.api`: the routes.

**No stop reads any of it.** A Stop, a pause, a stand-down, a revoke and a withdrawal of an engagement
load of this package the tables' columns alone, ask nothing here, and go through while the tables cannot
be read. Turning a permission off is not a stop: a scan that runs goes on.
"""
