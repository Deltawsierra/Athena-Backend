"""Guards of Athena's own that somebody turned off, lowered or paused, until a second person has looked.

The change itself is in force at once and waits for nobody. What is written here comes after it.

- :mod:`.models`: what a console told, and who looked. Rows are only added.
- :mod:`.acts`: every such change. What this service records of its own guards is read from those records, so no
  change can be made past the list and none writes to it; what a console did elsewhere it tells.
- :mod:`.api`: the list, "I have seen this", and the console's word.

An entry stays open, and counts its days, until somebody else has said that they saw it or put the guard back.
Whoever made the change cannot close it. Where nobody knows who did, two different people have to look. Nobody is
sent a message: there is no channel for one yet.

**No stop, pause, kill switch or resume reads, writes or waits for any of it.**
"""
