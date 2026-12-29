"""Which watchers of a deployment should be heard, which were, and what waits for a person.

- :mod:`.expected`: what a person said should be heard, and how often;
- :mod:`.heard`: the record of what was heard, as joined spans, and its two writers;
- :mod:`.spans`: the reading of one watcher's window, arithmetic alone;
- :mod:`.waits`: what waits for a person, worked out at each reading;
- :mod:`.last_hours`: the answer the routes give.

No stop, pause, stand-down, terminate or revocation imports, asks or waits for any of it, and no
release decision reads it.
"""
