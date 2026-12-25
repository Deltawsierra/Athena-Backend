"""Published advisories beside what a deployment is built from.

- :mod:`.product_ids`: the one spelling of a product id, and of an instant.
- :mod:`.osv`: one downloaded copy of a public advisory file, read as a stream.
- :mod:`.lists`: a customer's own list of components, in six formats.
- :mod:`.models`: the lists, the copies and the readings on record, append-only;
  :mod:`.packing`: the bounded form a row holds them in.
- :mod:`.intake`: a list, read and recorded. :mod:`.holdings`: the copies, on disk and on
  record. :mod:`.readings`: each newest list read against the copies in force.

The first three are pure readers: no Django, no database, no network. Three commands call the
rest (``import_owned_list``, ``load_advisory_copy``, ``read_owned_lists``), and nothing here
sends a request. A reading changes no finding, claim or decision. The table for the secrets
Achilles finds in a file a customer hands in is here, and nothing writes it yet.

Nothing here is on a stop path. :mod:`assurance.models` loads :mod:`.models`, which
holds columns and the append-only guard, and no module a stop runs through loads the readers.
"""
