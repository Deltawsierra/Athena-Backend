"""Published advisories beside what a deployment is built from.

- :mod:`.product_ids`: the one spelling of a product id, and of an instant.
- :mod:`.osv`: one downloaded copy of a public advisory file, read as a stream.
- :mod:`.lists`: a customer's own list of components, in six formats.
- :mod:`.models`: the lists, the copies and the readings on record, append-only;
  :mod:`.packing`: the bounded form a row holds them in.
- :mod:`.intake`: a list, read and recorded. :mod:`.holdings`: the copies, on disk and on
  record. :mod:`.readings`: each newest list read against the copies in force.
- :mod:`.secrets_found`: which secrets a handed-in file holds, by kind and place, as Achilles
  wrote it. :mod:`.ai_products`: which components are part of an AI stack.
  :mod:`.ai_stack`: the two together, for its route (:mod:`.api`).
- :mod:`.watch`: promised fixes, and how each stands on a day, for its two routes and
  ``list_due_promises``.

The first three are pure readers: no Django, no database, no network. Five commands call the
rest (``import_owned_list``, ``load_advisory_copy``, ``read_owned_lists``,
``import_secrets_found``, ``list_due_promises``), and nothing here sends a request. A reading
changes no finding, claim or decision.

Nothing here is on a stop path. :mod:`assurance.models` loads :mod:`.models`, which
holds columns and the append-only guard, and no module a stop runs through loads the readers.
"""
