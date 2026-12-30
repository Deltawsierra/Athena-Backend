"""The register of customers' signed contracts: entered once by our people, and asked ever after.

A customer signs one contract at the start and is asked for nothing again. What it agreed to is one signed
document of the shared core (:mod:`mythos_core.standing_authorization`), vouched for by two of our people
with two keys: one read the contract, the other checked the document against it.

- :mod:`.models`: the one table, whose rows are only added.
- :mod:`.register`: who may sign, what is taken in, and what a customer takes back.
- :mod:`.standing`: what a record covers now, asked at the moment of use.
- :mod:`.words`: the same in plain words.
- :mod:`.api`: the routes.

What it does not show: that the customer agreed. Two of our people vouch for a contract with this digest;
the contract itself is the consent, and stays where it is kept.

**No stop reads any of it.** A Stop, a pause, a kill switch and a revoke load of this package the table's
columns alone, and go through while the table cannot be read. A taking back is one added row and waits for
no signature. It ends no scan by itself: Stop does.
"""
