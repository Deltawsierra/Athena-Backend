"""What this service holds about one customer, and taking it out of the service.

A customer here is what an order names: permissions to test (``pentest.Engagement``, by id)
and systems (``assurance.Deployment``, by uuid). Nothing is ever guessed from a name.

- :mod:`~assurance.customer_data.models`: the order and its steps. Rows of ids, counts and
  digests, with no key to anything they speak of, so they outlive it.
- :mod:`~assurance.customer_data.catalogue`: every table of this service, and what a removal
  does with it: remove it, keep it and why, or say that nobody can tell whose it is.
- :mod:`~assurance.customer_data.holdings`: whose rows an order names, how many of each kind
  there are, and what stands in the way of removing them. Only reads.
- :mod:`~assurance.customer_data.removal`: the order asked by one administrator, approved by
  another, and carried out.
- :mod:`~assurance.customer_data.evidence`: the customer's whole record, taken out in an open
  form, with ``check_evidence.py``, which checks it and needs none of our services.

THE SAFETY RULE. No stop reads, writes or waits for any of this. A removal is refused while a
scan of the customer may still run or a Stop is still owed. It removes a few rows in each
transaction and holds nothing between two (:mod:`assurance.short_writes`). It never removes a
record of a stop: a scan that was asked to stop keeps its row without what it found, and a
system that is paused keeps its row and its pause.
"""
