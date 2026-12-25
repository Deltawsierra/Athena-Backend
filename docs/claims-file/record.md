# The record of claims files

A claims file states what may be said outward about the product, or about one
deployment, and how far each sentence has been earned. Its format, its rules and its
signature are Mythos-Core's (`mythos.claims-file/v1`, `docs/claims-file/v1.md` in that
repository). This page is about the record of them kept here: the `claimsfile` app.

Its tests are `tests/test_no_stop_waits_on_a_claims_file.py`,
`tests/test_a_claims_file_version_is_recorded_whole_or_refused.py`,
`tests/test_a_claims_file_reads_in_one_named_state.py`,
`tests/test_the_claims_file_format_loads_when_it_is_used.py`,
`tests/test_a_deployment_line_stands_only_while_its_assurance_claim_does.py`,
`tests/test_a_report_says_only_what_its_claim_line_holds.py`,
`tests/test_a_reverse_that_would_drop_a_recorded_claims_file_is_refused.py`,
`tests/test_a_claims_keyring_is_read_by_the_claims_app_alone.py` and
`tests/test_the_claims_files_table_comes_back_after_a_restore.py`.

## 1. What the record is

One row per signed version of one subject's file. A subject is `product`, or
`deployment:` and the deployment's uuid. A row holds the file's canonical bytes, the
signed envelope, the digest, the digest of the version it replaces, the signer's key id,
when it was recorded, and the account that recorded it (its number and username).

A row is never changed and never deleted. A change to a file is its next version. A
deployment with recorded versions cannot be deleted, so its history outlives its use.

A row is bounded by the format: at most 1 MiB of canonical bytes, and the envelope that
carries them, which is at most about 1.4 MiB because it spells the same bytes in base64.

A reverse of the app's first migration drops the table. While one version is recorded,
`migrate` refuses any plan that holds that step, before anything is unapplied, whether the
app is named or goes back with the `assurance` migration it depends on. With no version
recorded the reverse is allowed.

## 2. What the record cannot check yet

- **That a change merged, or that a test passed.** This service has no checkout of the
  code and no report of a test run. Of a `change` id and of a `test` id it can say only
  that it cannot tell, so a version that brings a new one is refused
  (`evidence_unverifiable`), whoever signed it. A line can be recorded at `planned`, and
  no line can be recorded at `built`, `tested` or `audited`.
- **That a signed record supports a line.** A `record` id is read through the core's
  verifiers, and no record format states everything the core asks of one yet. The route
  and the command take the file alone, so an `audit` or a `record` id in it is refused
  unless code in this service hands in the signed document beside it.

A `plan` id is held to its shape only. Nobody checks that the plan exists.

What it can check is a deployment's own assurance claim. An `assurance-claim` id names one
version of a claim of that deployment. It is found when that version is the claim's current
one, reads `verified`, is not past its evidence's age and has a `current` footing, as the
assurance app reads them. Otherwise it is not found, and a version that brings it is
refused (`evidence_unresolved`). A claim version that a later one replaced is not found,
even when the later one is verified: the next version of the file names the later one. When
the claims cannot be read, nobody can tell, and the version is refused
(`evidence_unverifiable`).

## 3. Who writes, and how

- `POST /api/claims-files/<subject>/versions`, with the signed envelope as the JSON body.
- `manage.py record_claims_file <path> --as <username>`, with the envelope in a file. The
  subject is the one the file names. The account's password is typed at the terminal.

Both are for an admin only, and run the same checks (`claimsfile.recording.record`). This
service signs no claims file and holds no signer's key.

Every check runs before anything is written, with no transaction open. Then one insert
records the version, in a transaction of its own. A version is recorded whole or not at
all: a refusal has a code, a sentence and the list of every reason found
(`{"code", "detail", "refusals": [{"code", "field", "reason"}], "recorded": false}`).

### The keys

The setting `CLAIMS_FILE_KEYRING` holds public keys, in the form the engine publishes its
own keyring in:

```
{"roles": {"claims-signer":  {"keys": {"<key id>": {"public_key": "<base64>", "status": "active"}}},
           "claims-auditor": {"keys": {...}},
           "<any other role>": {"keys": {...}}}}
```

An `active` and a `retired` key verify; a `revoked` one verifies nothing. When the signer's
key changes, the old one stays as `retired`: the next version is refused unless the one
before it still verifies. The setting is not set by default. Then there are no keys, no
version can be recorded, and no recorded file reads `current`.

## 4. Refusal codes

This service's own:

| Code | Status | When |
|---|---|---|
| `envelope_too_large` | 413 | The envelope is larger than the largest one the format allows. |
| `subject_unknown` | 404 | The subject is neither `product` nor `deployment:` and a uuid in lower case. |
| `deployment_unknown` | 404 | No deployment here has that uuid. |
| `version_not_recorded` | 404 | The version asked for is not recorded. |
| `subject_mismatch` | 400 | The file is about another subject than the address names. |
| `format_unavailable` | 503 | Mythos-Core's `claims_file` could not be loaded. Any of the three routes and the command answer this, and the record cannot be read until it loads. The service's log says why. |
| `keyring_unreadable` | 503 | The setting is there and no keys can be read from it. The reason names the key at fault and never repeats its text. |
| `already_recorded` | 409 | This very version is on record. |
| `version_not_next` | 409 | The version is not one more than the newest on record (1 for the first). |
| `supersedes_not_head` | 409 | `supersedes` is not the digest of the newest version on record. |
| `head_moved` | 409 | Another version was recorded while this one was being checked. |
| `previous_not_readable` | 409 | The newest version on record does not verify now, or is not as it was signed. A rule about wording, patterns or the work of matching that was made stricter since it was signed is no such reason: the version that puts it right is recorded. |
| `removed_id_reused` | 409 | A line enters under an id that an earlier version held and a later one took out. |
| `product_file_required` | 400 | A deployment's file names no product file. |
| `product_file_not_recorded` | 409 | No version of the product's file is recorded. |
| `product_file_not_current` | 409 | A deployment's file names another product file than the newest on record. |
| `product_file_not_verified` | 409 | The product's file on record does not verify now. |

Mythos-Core's, each answered with 400. Its page gives a sentence for each:

- the signature: `no_envelope`, `no_signature`, `envelope_malformed`, `signature_count`,
  `forged`, `unknown_key`, `wrong_role`, `wrong_type`;
- the file: `payload_too_large`, `not_json`, `duplicate_key`, `out_of_bound`,
  `not_an_integer`, `not_a_number`, `not_canonical`, `wrong_field_type`, `wrong_schema`,
  `unknown_field`, `missing_field`, `unknown_word`, `list_not_canonical`, `list_too_long`,
  `bad_subject`, `bad_version`, `bad_digest`, `supersedes_at_first_version`,
  `supersedes_required`, `product_file_on_product`, `bad_instant`, `bad_id`, `reserved_id`,
  `bad_text`, `variant_is_text`, `no_evidence`, `bad_evidence_id`, `kind_not_for_scope`,
  `evidence_below_level`, `wrong_scope`, `bad_move`, `moved_after_issue`, `bad_reason`,
  `travels_with_itself`, `unknown_companion`, `line_text_forbidden`, `pattern_required`,
  `pattern_not_allowed`, `examples_without_pattern`, `too_few_examples`,
  `pattern_too_long`, `bad_pattern`, `pattern_misses_own_example`,
  `pattern_catches_own_pass`, `too_much_matching`, `text_too_long`;
- what moved since the version before: `previous_not_valid`, `other_subject`,
  `not_next_version`, `supersedes_other`, `move_misstated`, `moved_before_previous`,
  `text_changed_above_planned`, `audited_at_first_version`, `audited_not_from_tested`,
  `evidence_unresolved`, `evidence_unverifiable`, `auditor_moved_the_line`;
- beside the product's file: `product_not_valid`, `other_product_file`,
  `forbidden_entry_dropped`, `product_line_id`.

## 5. Who reads, and the states

- `GET /api/claims-files/<subject>/current`: the newest version.
- `GET /api/claims-files/<subject>/versions/<n>`: one version.
- `claimsfile.read(subject, *, at_least=None)`, for code in this service. It never raises.

The routes are for an admin only. A file holds internal lines, evidence ids that name
repositories, and the names of the people who moved each line. No public copy is served.

Each answer names one state, and its reasons:

| State | When |
|---|---|
| `current` | The version verifies, it is the newest on record, and the row is as it was recorded. |
| `missing` | Nothing is recorded for the subject. |
| `unreadable` | The envelope cannot be read, or the file breaks a rule of the format as the core holds it now; or the row is not as it was recorded (`not_as_recorded`), the setting cannot be read (`keyring_unreadable`), or the read itself failed, a format that could not be loaded included (`record_not_read`). |
| `unsigned` | The envelope carries no signature. |
| `not_verified` | The signature does not hold, or its key is not held here in the signer's role. |
| `behind` | A newer version is recorded, or the version is older than the one the caller asked for at least. |
| `product_file_moved` | A deployment's file names a product file that is no longer the newest on record. |

In a file that is `current`, a line that rests on an assurance claim is asked about again at
every read. When the claim it names no longer stands, or cannot be read, the core's check
refuses a citation of that line as `evidence_no_longer_stands`. The other lines of the file
are not touched. The routes list those lines under `evidence_no_longer_stands`.

Only `current` hands the file over to code in this service. No other state means that
nothing stands in the way: the core's check refuses every sentence that cites a line of a
file in any of them. The routes serve the envelope in every state, as recorded, so the
state is to be read before the envelope is.

A version that was fine when it was signed can stop reading `current` without being
touched. When the core's word list comes to forbid a word that one of its lines uses, it
reads `unreadable` with the reason `line_text_forbidden`, and so it does, with that rule's
code, when a rule about patterns, their examples or the work of matching is made stricter.
The routes then say in `way_out` what the next version has to do, and are `null` there
otherwise. The next version can still be recorded: the version before it is held to its
signature and its shape, and the new one to every rule.

## 6. How a report cites a line

The scan report (`pentest/report_mythos.py`) and the economic-exposure report
(`assurance/economics/exposure_report.py`) hold their fixed sentences about the product in
a table, `CITED`. Each has its text, the line it cites, the level it states the line at, the
block it is printed in and a fallback. When a report is built, `claimsfile.said` reads the
product's file once and gives them all to the core's check. A sentence is printed when the
check refuses nothing about it. In every other case its fallback is printed: when the file
is in any state but `current`, when the line is at `planned`, when the wording is not the
line's own, when a companion of the line is not printed beside it, and when the file lists
wording that only a person can judge (`review_only`), since nobody has acknowledged that for
a report made on request.

The exposure report asks `claimsfile.said` itself. The scan report imports nothing outside
the standard library and its renderer, so its caller (`pentest/utils.py`) hands it the check.

Every fallback is the sentence itself today, so a report reads the same whatever the file
says. A weaker fallback is a change to what a customer reads, and is agreed first.

A report never fails with the claims file. A read or a check that raises is logged, and the
report prints its fallbacks. What a scan found, what the stored rows hold and what follows
from them are not sentences about the product, and cite nothing.

## 7. Nothing here holds back a stop

A stop needs the database's one write lock, and so does recording a version. The lock is
held for the one insert, after every check is done. No module a stop runs through imports
this app or the core's `claims_file`. The root URL configuration names the app's routes, and
a fault in them leaves those routes unserved and every other one standing. That
configuration loads the routes and not `claims_file`, which loads when a claims file is
first asked for: a fault in it is `format_unavailable` on these routes, `unreadable` to code
in this service, and nothing to any other request. No stop reads
its table, and removing the account that recorded a version, which is a stop, touches no
row of it. A claims file that cannot be
read is a state in its own answer and no other request's failure.

A check still uses the processor. In one process, a stop shares the interpreter with a
check that runs at the same moment, as it does with any other request.
