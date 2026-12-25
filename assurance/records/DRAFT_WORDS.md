# Draft words for two lists: not in force

**This is a draft nobody has agreed to.** No code reads this file, and nothing in it is in
force. The words in force are `TEMPLATES` in `assurance/records/fixed_lists.py`, which is
empty, so a list of either kind is refused (409 `template_not_set`) until somebody who may
set the words says yes to them.

To set a list's words: agree to them, change what needs changing, then add them to
`TEMPLATES` with a version. From then on any change to a word is a new version.

Every item is answered `yes`, `no` or `not_checked`, and every answer names the record it
rests on, so each is written as a statement that a record can show. Say yes or no to each
line, or write another.

## The checklist (`checklist`)

Proposed here from what the product already measures. No earlier wording of this list was
found.

- `scope-written-down`: What was tested, and what was left out, is written down.
- `same-version`: The version that was tested is the version that is running.
- `ordinary-work-run`: Ordinary work was run as well as attacks, and each is counted on its own.
- `unknowns-counted`: Every case whose outcome is unknown is counted and named.
- `failures-have-a-person`: Every failure that was found has a named person who looks after its repair.
- `repairs-tried-again`: Every repair that is called done was tested by trying the same attack again.
- `stop-tried`: Stop was tried, and the time it took at each system is recorded.
- `access-that-remains`: The access that remains is listed, with who approved it.
- `sentence-with-its-conditions`: The sentence about no failure observed is shown only with what it was measured under.

## The fraud follow-through (`fraud_follow_through`)

Each list is for one incident, and an answer rests on evidence of that incident.

- `exposure-written-down`: What names, addresses, invoices and payment details were exposed is written down.
- `people-told`: Affected customers and suppliers were told, through a contact already on file, how a real payment change is confirmed.
- `payment-changes-confirmed`: Every payment detail changed since first known access was confirmed on a phone number already on file.
- `look-alike-names`: Names that look like the company's own were searched for and reported.
- `payments-recalled`: Any payment sent to a changed account was reported to the bank and a recall was asked for.
- `mail-rules-checked`: Mail accounts in scope were checked for forwarding rules nobody recognises.

Still to be decided with these words: whether an incident may be accepted while an item of
its list is unanswered. Nothing here does that today.
