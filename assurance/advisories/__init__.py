"""Published advisories beside what a deployment is built from: the readers.

- :mod:`.product_ids`: the one spelling of a product id, and of an instant.
- :mod:`.osv`: one downloaded copy of a public advisory file, read as a stream.
- :mod:`.lists`: a customer's own list of components, in six formats.

Pure readers: no Django, no database, no network. Nothing calls them yet, nothing here is on
a stop path, and nothing a stop loads imports this package.
"""
