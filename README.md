# Mythos platform

Django REST backend and React frontend for the Mythos security platform. It
drives a separate scanning engine over HTTP.

In the platform's words: Athena looks, Achilles tests, SPINE records and decides,
Minotaur measures. SPINE is the platform record; in this repository it is the
`assurance/` app.

## Three engagement modes, kept distinct

The platform is used in three ways. What one of them shows is not evidence for
another, and a record should say which one it came from.

- **Assessment** -- tests and reports. Scans are launched through the engine, and
  their findings and reports are kept (`pentest/`).
- **Release assurance** -- binds a recommendation to an exact deployment. SPINE holds
  a deployment's claims, evidence and approvals, derives its decision, and signs the
  Assurance Receipt for it (`mythos.assurance.receipt/6.0`; see "Verifying a receipt").
- **Runtime enforcement** -- mediates supported paths. The defender gateway
  (`audit/middleware.py`) asks the engine for a decision on the requests that pass
  through it. `DEFENDER_MONITOR_ONLY` defaults to on, so decisions are logged and not
  enforced until enforcement is turned on deliberately, and a stop is never held back
  in either mode ("The engine", below). A path that does not pass through the gateway
  is not mediated.

## Running it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt      # enough to run and test the backend
cp .env.example .env                     # then fill in DJANGO_SECRET_KEY
export $(grep -v '^#' .env | xargs)
python manage.py migrate
python manage.py runserver               # for development only
```

`runserver` is for development only. To serve it to anybody else, start it with
`./serve.sh` ("Serving it", under "Before deploying").

In a second terminal:

```bash
npm install
npm run dev                              # http://localhost:3000, proxying to :8000
```

`npm run build` writes the site to `dist/`. The site routes its addresses in the browser, so
a host that serves `dist/` answers each of them with `index.html`, but for the ones that were
retired (`frontend/src/lib/views.ts`): `/mission-view`, `/gnss-drone`, `/compliance`,
`/attack-paths` and `/investigations` answer 410 with one sentence that says so, as
`npm run dev` and `npm run preview` do (`frontend/retired-addresses.ts`).

On Windows (PowerShell, Python 3.12) the same steps, with the environment's own
interpreter so no script policy is involved (these forms have not yet been run on a
Windows host). `.env` is read into the session by the loop, which skips blank lines and
`#` comments and takes each value as written:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt   # enough to run and test the backend
Copy-Item .env.example .env                                         # then fill in DJANGO_SECRET_KEY
Get-Content .env | Where-Object { $_ -match '^\s*[^#\s][^=]*=' } | ForEach-Object {
    $name, $value = $_ -split '=', 2
    Set-Item -Path "Env:$($name.Trim())" -Value $value.Trim()
}
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py runserver
```

and in a second PowerShell window, `npm install` then `npm run dev`, as above.
`.\.venv\Scripts\Activate.ps1` activates the environment if your execution policy
allows scripts.

`requirements.txt` is the full runtime set. It no longer pulls torch,
transformers, spaCy or datasets, nor the spaCy model wheel that was served from
a GitHub URL: nothing in this repository imports them, and they made a fresh
install several gigabytes (torch alone brings the CUDA wheels) that would not
install behind a proxy or in an air-gapped build. `requirements-dev.txt` is
what the tests and CI actually need.

The tests run on SQLite, which has no row locks. The cases that need them
(`tests/postgres_lock_cases.py`: no stop waits for a row another transaction is
inserting) run where `ATHENA_TEST_POSTGRES_URL` names a PostgreSQL server
(`postgresql://role@host:port/database`, a role that may create a database) and a
driver is installed (`pip install "psycopg[binary]"`). Elsewhere they are skipped, and
the run says so.

A leap day, the turn of a year or 20 January 2038 can be tried before it comes:
`sudo tools/on_a_far_day.sh 2028-02-29 python -m pytest tests/` runs a command, and
everything it starts, on that day. The machine's own clock stays as it is, and so do
the dates the system writes on files: one test that judges a file by its age
(`tests/test_a_component_list_and_an_advisory_copy_are_kept_as_they_came.py`) is red
there for that reason alone.

## The engine

The backend calls the engine with an operator key and enforces its decisions in
`audit/middleware.py`. Set `CYBERENGINE_URL` and `CYBERENGINE_OPERATOR_KEY`.
Without a key the gateway allows every request and says so in the log.

Financial Exposure Receipts are signed with a second engine credential,
`CYBERENGINE_ECONOMICS_SIGNER_KEY`: a receipt-signer key, which the engine issues
with `python tools/start_engine.py --signer-key` and accepts on its receipt-sign
route alone (it cannot scan, stop, pause or approve). The receipt service signs and
reads the engine's published keyring with it
(`CyberEngineClient.for_receipt_signing`), and never sends the operator key for a
receipt: without the signer key a receipt is refused `signer_unavailable` and
nothing is recorded. Every other engine call, the stops among them, keeps the
operator key. The setting is read by that literal name; like the other keys, it
is a settings line reading the owner's key from the environment.

Recovery receipts (SPINE SP-4) are signed with a third, `CYBERENGINE_RECOVERY_SIGNER_KEY`:
a recovery-receipt-signer key (`ce_rr_`), which the engine issues with `python
tools/start_engine.py --recovery-signer-key` and takes on its recovery-receipt sign route
ALONE (an operator key is refused there). The issuer signs and reads the keyring with it
(`CyberEngineClient.for_recovery_receipt_signing`); a value that is missing, not `ce_rr_`,
or the operator key itself is refused here, nothing is sent, and no other key is sent
instead (`signer_unavailable`). It is read by that literal name, and needs the same kind
of settings line as the economics signer key.

`DEFENDER_MONITOR_ONLY` defaults to on: block and throttle decisions are logged
but not enforced. Turning it off is not enough to block: that takes a record two people
signed, below.

### Who turns blocking on

The gateway is delivered watching. It blocks only while a record is in force that names what
it may refuse and that two people have each signed, with a key of their own.

1. Both people make a key on their own machine (`python -m mythos_core.approval_statement
   keygen --out dana`) and are enrolled, by the public half alone, in the file of approvers
   (`achilles.approvers/1`, one customer to a gateway), each with the obligation
   `gateway-enforcement`. `ATHENA_GATEWAY_APPROVERS` names that file, and
   `ATHENA_GATEWAY_TENANT` the customer where it holds more than one. A key that also stops
   the engine is refused there.
2. The gateway watches. What the engine's rules matched is counted by type and by route.
3. An admin draws up a record: `POST /api/audit/gateway/records/` with `blocks`, a list of
   `sql_injection`, `xss`, `command_injection`, `path_traversal` and `request_rate`, and
   `days`, 90 at most. It is refused until those rules were watched on 14 different days, and
   it turns nothing on. The answer has a draft for each approver, with what was seen.
4. Each signs their own draft (`... sign --key dana.key --decision approve --draft draft.json`)
   and the `envelope` it prints is posted to `records/<uuid>/signatures/`.
5. With the second signature the gateway refuses what is listed, where the setting lets it,
   until the day the record ends. No other type, no learned score, no held address and no
   request without an address is refused, and an engine that does not answer by the list
   blocks nothing.

`GET /api/audit/gateway/` says how it stands: whether it blocks, why, who signed, until when, what
was seen, and every change recorded with who made it. Anything missing, ended, changed or
unreadable is watching, and it says which. A pause, a stand-down or a terminate of the engine
ends the record too: two people sign again.

**One person turns it off, at once.** One press of an admin or an analyst ends blocking:
`POST /api/audit/gateway/watch/`, which asks for no body, no reason and no second person. It is a
stop, so neither the gateway nor a throttle holds it, and the failsafe service token may send it.
The process that takes it watches from its next answer, before anything is read or written; every
other process follows within about a second. It lasts over a restart, whatever the setting says,
and no one person undoes it: only two signatures made after it do. When the database does not let
the press in, the answer is a 503 that says this process watches and the others do not yet; the
press is kept and written as soon as it can be (`safety/gateway.py`,
`tests/test_one_person_turns_blocking_off.py`).

**An installation that blocked before records were kept** goes on as it was. It is logged as
an error at every start and once a day, because no named person approved it, until two people
sign, a person turns it off, or the day its operator names in
`ATHENA_GATEWAY_RECORD_REQUIRED_FROM` (YYYY-MM-DD) comes. A new installation needs a record
from its first day.

The gateway sends the engine the first `DEFENDER_MAX_BODY_BYTES` (64 KiB) of a body.
At most 80 Ki characters are sent whatever the setting says, and a higher setting is
logged as an error: the engine refuses a request past 1 MiB whole, and a character can
take twelve bytes there. A longer body is "truncated for inspection", and that is a
failure: it counts toward the gateway's one alert, the ERROR an engine outage raises
("Defender engine unavailable for N of the last 60s"). The engine is told of every body
whether it was cut (`body_cut`), how long it was (`body_bytes`, null where not known) and
how much of it was sent (`body_bytes_sent`); it does not read these fields yet. A request
let through on part of its body is logged as `inspected in part` with both lengths, never
as allowed alone, and with blocking on as a warning each time. It is let through: no
record says yet that such a body should be held. Six routes take signed records larger than that
as their normal traffic: the observed effect (560,355 bytes, read from Mythos-Core),
the signed-outcome batch, the reconciliation receipt, the Achilles scan result, and the
sign-in and delegation records. The gateway holds each one's bound in a table built
when it is loaded (`audit.middleware.DECLARED_BODY_BOUNDS`), from the route's URL name
and method to the very constant its own 413 compares against, imported by name from
the route's module: never a copy and never a number, and nothing is imported or looked
up by a name built at runtime while a request is served. A body
within its route's declared bound is logged at INFO as `inspected in part: within the
route's declared bound` and counted (`DefenderMiddleware.inspected_in_part`); it is
never a failure. The engine is still sent the same first 64 KiB: its `/defend` states
no bound of its own, and sending more would put more work before authentication in
front of requests allowed today. A body over its route's bound (which the route still
refuses 413 before parsing), one on a route or method that declares no bound, and one
whose route's bound cannot be read count toward the alert exactly as before, as does
every other reason a body could not be fully inspected. Stops are judged before any
of this and never reach it (`tests/test_a_body_within_its_routes_bound_is_not_hidden.py`).

### Requests the gateway got no decision for

The gateway lets a request go on when the engine gives no decision. Each one is counted
(`audit/unanswered.py`), by hour, by why there was none, and by the class
`safety/degraded.py` gives its route, for the last 48 hours. There are seven reasons:
`no_answer`, `late`, `error_code`, `unreadable`, `says_neither` (an answer without a yes
or a no, which used to pass for a yes and for a healthy engine), `no_free_call` and
`not_asked`. `GET /api/audit/gateway/no-answer/` serves the counts to an admin, with what
asking the engine adds to a request, and with how many of these requests would have waited
had the gateway been told to hold what it cannot judge: the ones that change something,
signing in excepted. Each worker process counts for itself, and a restart begins the counts
again; the answer says both.

What a route does then is chosen beforehand. `GET /api/audit/gateway/routes/` lists every route
and method a choice is taken for, what it does (`go_on` or `wait`), who chose it, and the delay
this gateway added in the last hour, the middle and the worst, as measured by the process that
answers. `POST` to the same, by an admin, with `route`, `method`, `choice` and `why`, chooses for
one. Until then a route goes on, as it always has. A request that waits is refused for now: 503
with `Retry-After`, nothing done. It is counted as `held`. No choice is taken for a route with a
stop on it, a way to a stop, the sign-in, the two probes, the admin site or this page, and the
press that turns blocking off ends every wait chosen before it (`audit/gateway_routes.py`,
`tests/test_a_route_waits_without_a_decision_only_where_that_was_chosen.py`).

Somebody who is signed in sees it on the answer itself: `X-Athena-Gateway: not-judged;
reason=late`. A caller who is not signed in is not told. A stop is never put to the engine,
so it is never counted, held or marked here. Nor is a way to a stop, which waits for no
answer: the sign-in and the reads that show what to stop
(`tests/test_a_request_without_a_decision_is_counted_and_said.py`).

### What a scan's PDF report draws

A report draws a part of a fixed size of what the engine answered
(`pentest/report_bounds.py`): the 100 most severe findings, 2,000 characters and 40 lines
of each text of one, and 1,200 lines of text in all, given to the most severe first.
Whatever is left out is counted in words where it would have stood, and the reader is told
where the whole is: `GET /api/pentest/scans/<uuid>/`. Every count of findings is of all of
them, and the scan's record is not changed.

### Testing against a loopback target (`ATHENA_PENTEST_TEST_TARGETS`)

A scan's target is held to a scope guard (`pentest/views.py`
`target_is_out_of_bounds`): loopback, private, link-local, metadata and reserved
addresses are refused, in every spelling, before anything reaches the engine.
That is correct for a deployment that scans real customer systems, and it means
the assurance flow cannot run against a deliberately vulnerable test target
(Minotaur) that is reachable only on loopback.

`ATHENA_PENTEST_TEST_TARGETS` is a testing affordance for exactly that: a
comma-separated list of `host` or `host:port` entries (for example
`127.0.0.1:8100` or `127.0.0.1,minotaur.local`) that are permitted despite being
loopback or internal, so the whole flow -- consent, engagement, record, the
dashboard's adoption and findings -- can run against them. It mirrors the
engine's own egress allowlist (`config/engine.loop.yaml`), which the engine
needs set to the same host for the scan to reach it.

- **Empty by default.** Unset (the shipped state) it has no effect: the scope
  guard is exactly as before, and every loopback/internal target is refused.
  `manage.py check --deploy` is unaffected.
- **Exact, never broad.** Only a host (or host:port) that an entry names is
  permitted; a different port, a different host, or another spelling of loopback
  is refused as before. It never widens the engagement scope, and the engine's
  own egress policy still applies.
- **Never a cloud's metadata service or a link-local address.** Neither is permitted
  though it is listed: by any spelling of the address, by the clouds' own names for the
  service, or by any address a listed name resolves to when it is looked at. The rule is
  Mythos-Core's, asked and not copied. A listed name that does not resolve here goes on
  to the engine, whose own policy decides.
- **Audited.** Every target permitted this way is logged at WARNING
  (`pentest.views`) naming the variable, so the deviation is visible.
- **Never a production setting.** A deployment that scans anything real leaves it
  unset. Setting it is an operator's deliberate decision to scan a loopback or
  internal host they control, and nothing else relaxes.

The engine client (`ai_engine/services/cyberengine_client.py`) bounds every answer
it parses. An answer longer than 8 MiB is not parsed at all. Every other answer is
checked for nesting depth in one linear pass before it is parsed: an answer cut off
inside a string used to take seconds to reject, and blocked every other thread of
the worker while it did. An answer that fails either check is reported as
unreadable. A scan or retest answer may name no run in its body while the engine's
`X-Run-Id` header names one. The run is then kept under the header's id. A scan is
collected by that id and, while it cannot be collected, stays pending under it. A
retest whose answer names no end state reads as running, stoppable by that id.

A stop is never sent to the engine and never refused by it, in either mode, and
no throttle refuses or counts one. The stops are listed in `safety/stops.py`:
a pause (`{"paused": true}`; a lift is start-direction and is not a stop), a
claim revoked or contradicted, a failsafe pause, stand-down or terminate drafted
(not a resume or release), a signature on a pause, stand-down or terminate (not
on a resume or release), a resume or release cancelled (cancelling a pause,
stand-down or terminate withdraws a stop, so it is not one), the three
stop-lane reads (the failsafe state, the command list, and a command's detail),
the engines' poll with its token, a deployment's automated dispatch switched
off, an engagement's authority withdrawn (moved off running, scope emptied or made
smaller, or window closed -- deleting an engagement destroys its record and is not a stop),
a scan's Stop (`POST /api/pentest/scans/<uuid>/stop/`, below), and an operator
demoted (never promoted) or removed. A token refresh whose
refresh token verifies, for an account that exists and is active, and has not
been spent is exempt the same way; a refresh spends its token exactly once,
however many refreshes of it arrive together (`safety/refresh.py`), so a used
one is judged like any other bad token.
A sign-out is a stop too: `POST /api/token/revoke/` with `{"refresh": ...}`
revokes that refresh token for good (`safety/revoke.py`). It only takes access
away, so for a token that verifies it is exempt the same way, and it is never
refused: revoking a token already spent or revoked, or one of an operator since
removed, is the same answer. It authenticates nothing else (a stale bearer header
beside it cannot refuse it), and the failsafe service token is not taken on it.
A token that does not verify is answered 401, writes nothing, and is not exempt.
The athena-dashboard server sends it when a person's session ends: it signs each
person in to this backend as themselves (T6), and so it holds their refresh tokens.
A stop is recognised only in its canonical form: JSON or a URL-encoded form in
UTF-8 or ASCII, at most 64 KiB, under a `Content-Type` of at most 256 characters, which
is read here and not by the framework. It is told by what the request does. An empty body
is a stop where the route needs none, and a field the view never reads, or a `note`
or `reason` of any length within that bound, changes nothing. A field the view does
read and that is more than the stop makes it something else (`ALSO_READ` in
`safety/stops.py`): an engagement paused and widened is no stop. A body that cannot
be read as either, too long or malformed, is judged like any other request. A stop is
answered in JSON whatever its `Accept` says: the framework answered 406 to one that
accepted nothing it writes, before anything was stopped. So the
engine no longer sees stops, including stops that will fail authentication.

What a person goes through to reach a stop is not held either (`WAYS_TO_A_STOP`):
signing in, `GET /api/accounts/users/me/`, and the reads that show what each stop
stops (the scans, the engagements, the deployments, the claims and the accounts,
each as a list and on its own page). They are put to the engine and counted, with
what it would have done in the log. The gateway never refuses one, throttles one or
makes one wait, whatever the address and also with none (a server behind a Unix
socket passes no address, and the engine refuses that). Each keeps its own sign-in,
permission and limits.

The engine is told with every request whether the gateway blocks (`"mode"`: `ENFORCING`, or
`SHADOW` while it only watches) and what the request stands before (`"stands_before"`:
`sign_in`, `what_to_stop`, or `null`). An engine that does not know the two fields ignores
them. It is also told the site (`"host"`), by a name from `DJANGO_ALLOWED_HOSTS`: the one the
request came under, or the first in the list where it came under a name of the inner network.
Where the list names no site, nothing is sent. Every refusal of the gateway carries one header,
`X-Refused-By: athena-gateway`, or the one an engine names with its answer under `mark`, so that
a test of the application is not misled by it. The header opens nothing and is read nowhere. A request's
`X-Scan-Marker` is passed on as `scan_marker`, so that the engine can prove with the mark, to that scan alone, that
the request was refused here; a request with one is judged as any other. While the gateway watches, an engine that knows them allows a request and says
`would_block` beside it, and the log then says "would have blocked", never allowed.

Every other request waits for the engine at most `DEFENDER_TIMEOUT_SECONDS` in
all, and is allowed without a decision after that. An answer is read for what it says: one
that carries a decision (a true or false `allow`) is that decision whatever its status,
but for a 401 or 403, which refuse the gateway's key. One that carries none, or that says
the engine read nothing of the request (`"inspected": false`), is recorded as a failure and
the request goes on, with blocking on too: no record says yet that such a request is held. A hostile engine can hold
all `DEFENDER_MAX_IN_FLIGHT` call slots; every other request then waits out its
deadline and is allowed, and stops are unaffected.

Nor does a stop wait on Python's garbage collector (`safety/collection.py`). A
full collection passes over the whole process heap, and one that started inside a
stop held it 0.23 to 0.31 s. The collector is held off from the moment a request
is judged a stop until its response is closed (or, never closed, dropped); the
last stop to let go collects the young generations, and the collector runs
again. A hold lasts at most `safety.collection.HOLD_LIMIT` (5 s) without a break,
so overlapping stops or a response nobody closes cannot switch it off for good.
The hold never waits, either: under Python 3.12 a collection can run inside the
hold's own bookkeeping and let an earlier stop's hold go there, so its lock is only
ever taken if it is free. A stop that finds it busy is served without a hold, and a
hold let go while it is busy is counted by the next caller
(`tests/test_no_stop_waits_on_its_own_collector_hold.py`).

### An allowance for costly work

A scan, a simulation or a printed report costs far more than a page, and the throttles
count them alike. The operator can say what such work costs and how much of it may be
done in a span of time, for everybody together and for each account, in the JSON file
`ATHENA_LIMITS_FILE` names (`safety/work_limits.py` has the form and the routes it may
name). The price is taken before the work starts, from every limit that covers it or from
none, over all processes, and is not given back. The request never sets it.

It watches first: work over its allowance is served, logged and counted, and
`python manage.py work_limits` shows what was taken and what went over. With
`ATHENA_LIMITS_ENFORCE=1` such a request is answered 429 with the limit's name, what was
used and when to ask again, and costly work whose count cannot be read is answered 503:
an unknown count is never read as zero. No stop is counted, refused or asked about, and
a file that names a stop's route is refused whole. Work that is running is never ended,
and what no limit names is not counted.

### The failsafe service token

A stop client should not need a password sign-in to stop: failed guesses can lock
one ("Sign-in and the stop lane", below). Set
`FAILSAFE_SERVICE_TOKEN` (at least 32 characters, e.g. `openssl rand -hex 32`, or in PowerShell
`python -c "import secrets; print(secrets.token_hex(32))"`;
shorter is treated as unset) and `FAILSAFE_SERVICE_USER` (the username of the
active admin or analyst account the client acts as). A request that presents
the token in the `X-Failsafe-Service-Token` header is authenticated as that
account, before any other credential is looked at, but ONLY when the request is
a stop or a stop-lane read, and not on the account routes. Anywhere else -- a
lift, a resume or release draft or signature, a cancel of a pause, stand-down
or terminate, an engagement deleted, an operator demoted or removed, any other
read or write, the engines' poll, a refresh -- the header is ignored, and so is
a token that does not match: the request is judged and authenticated exactly as
if the header were absent. What the token reads is limited to the pause,
stand-down and terminate commands in flight, their signing bytes and the
engine's live state. A stolen token can stop things; it cannot start anything,
withdraw a stop, destroy a record or remove an operator. The token is compared
as HMAC-SHA256 digests in constant time, and only a match costs a database
read; a read of the service account that fails is answered 503 with its reason
(never 401, which would send a client back to its password). The
athena-dashboard server presents it on every stop it sends this backend, and on
nothing else (its test `the-service-token-rides-on-every-stop-and-on-nothing-else`),
so its stops never depend on a person's sign-in. PRECONDITION: `FAILSAFE_SERVICE_USER`
must name an ADMIN account. A scan's Stop (`POST /api/pentest/scans/<uuid>/stop/`) is
scoped to the scans its caller may see (`scans_visible_to`: an analyst sees only the
scans they launched), so a Stop the dashboard mirrors here under an analyst service
account, for a scan another person launched through this backend, is answered 404 and
sends the engine nothing.

### Sign-in and the stop lane

Password sign-ins are limited per address and username
(`DJANGO_THROTTLE_SIGN_IN`, default 10/min), where the username is the one
authentication looks up (trimmed as SimpleJWT trims it, NFKC-normalised and
case-folded, so every spelling of one account shares one budget), and per
address across every username (`DJANGO_THROTTLE_SIGN_IN_ADDRESS`, default
60/min). Each attempt is counted before its password is hashed, by an atomic
increment of a row in the database (the `safety` app's one table), so a burst
of simultaneous attempts, and every worker process, count against one number;
past either limit the attempt is answered 429 without a hash (and, once the
window is full, without a write). Only attempts
that fail stay counted: a successful sign-in gives its attempt back and clears
its own address-and-username count. If the count cannot be written, the
sign-in is answered 503 and nothing is hashed. `manage.py check --deploy` warns
(`safety.W001`) if that database exists only inside one process (an in-memory
SQLite database).

Neither limit keeps everybody behind one address out. Past the address's limit, a
name that has signed in from there in the last 30 days still has its own ten a
minute (a digest and an end date are kept of it, no name and no address), so a flood
costs the service its 60 hashes a minute and ten more for each such name. What is
left: from that address, a name that never signed in there waits for the flood to
end, and so does the very name it is guessing at. Both can sign in from another
address, and a stop sent with the failsafe service token needs no sign-in. During a
flood the answers tell somebody at that address which names use it.

Somebody who signs in to the console through the operator's own identity provider
(OpenID Connect) is signed in here by the provider's statement in place of a password:
`POST /api/accounts/provider-sign-in/` with `{"id_token": ...}`, which the console sends
once. Off until `ATHENA_OIDC_ISSUER` and `ATHENA_OIDC_CLIENT_ID` hold what the console's
own do. This backend checks the statement itself with the keys the provider publishes,
takes each once, and signs in the account an administrator linked to that person
(`manage.py provider_identity link`), with that account's own role; a person nobody
linked is answered 403. No stop asks the provider or waits for it, and a refused
statement counts against the address's limit above (`safety.provider_sign_in`).
A provider that speaks SAML 2.0 instead is the section after this one.

A stop draft is never refused and never throttled. Drafted again by the same
account while its identical draft (same engine, same action, same reason) is
unsigned and has at least half its window (`FAILSAFE_COMMAND_TTL_SECONDS`, 600 s)
left, it returns that draft (200: the same uuid, the same bytes to sign, and the
window it has left, at least 300 s) instead of adding one; with another reason
it is a new draft. Identical drafts sent at once are one row. A stop keeps the
first 2,000 characters of its reason: a longer one is shortened, and the stop is
drafted, never refused for it. Only the reason of a resume or a release past 2,000
characters is answered 400, naming the limit. One account has at most
`FAILSAFE_UNSIGNED_STOP_DRAFTS_PER_ACCOUNT` (default 100) unsigned stop drafts
awaiting a signature: a draft past that is made, and the account's OLDEST unsigned stop drafts are superseded (status `superseded`, with
an audit event naming the draft that superseded each; no longer signable; drafted
again, a new draft). Never another account's, and never one already carrying a
signature -- but the dashboard's service account is one account, so every
dashboard user's drafts share its limit. Every draft still adds a row to the
command history, as every stop adds to the audit trail. The command list and the
state view list the stop commands awaiting a signature first -- those already
signed once, then each account's drafts in turn, so a flood from one account lies
behind every other operator's newest -- at most 500, never cut by the other row
caps. After them, both reads list what is in flight (awaiting a signature, or
ready) before any history, the stops first: the list, the ready stops, then the
resumes and releases in flight, then consumed, expired, canceled and superseded
commands, 50 a page under an operator's session (500 ready stops under the
service token, which reads no history); the state, the starts awaiting a
signature and the ready stops then the ready starts, 20 a page each. So no
command in flight is left off a list behind history. Every stop-lane read does
work bounded by its row limits, whatever the number of commands, returns at most
`FAILSAFE_STOP_LANE_READ_BYTES` (default 1,000,000) of commands in that order,
says in its `X-Failsafe-More` header (and the state view in `more`) whether it
left any out, and marks at most 200 commands expired per read, in one write.
When it says more, `X-Failsafe-Next` (and the state view's `next`) carries an
opaque cursor: pass it back as `?cursor=` with the same other parameters for the
next page. It is a keyset, not an offset, so commands drafted while a reader
pages never make it skip or repeat one; when the first page's awaiting stops
were cut, the pages after it list every awaiting stop once, signed first, the
first page's among them. A cursor that is not one the read gave is answered
400. A command larger alone than a whole page is named in
`X-Failsafe-Too-Large` and passed over; open it by its uuid. A command in flight
past its window is not listed as in flight; it is listed as expired once a read
has marked it. No stop waits on any page. Identical stop-lane reads by one
account at once -- identical in the parameters the view reads, whatever else the
query string carries -- share one computation; reads of different engines do
not. The state view waits for the engine's live state
`FAILSAFE_STATE_ENGINE_SECONDS` (default 2) at most, and reads at most 64 KiB of
the engine's answer; a longer answer reads as not reported. Beside that state it shows
`engine_hold`, because an engine can hold itself and take no work while its state reads
`running`: at start-up, until the stops in force are back and the control plane has
answered, and for a terminate its operators signed that it can no longer apply.
`engine_hold.said` is `held` (`waiting` names each condition, with the engine's own
reason), `not_held` only where the engine says so in full, or `not_said` for an engine
that could not be asked, one from before the field, or an answer that cannot be read.
Nothing here decides anything from the state or the hold. Two operators signing
one command at once both count: each signature is added to the command as it is at
that moment, under the write lock.

The engines' poll (`GET /api/failsafe/pending/?engine_id=<id>`, with
`X-Failsafe-Poll-Token`) answers the same JSON list of signed command documents
as before, but its work no longer grows with the number of ready commands. Every
ready stop comes first, the strongest first (terminate, then stand-down, then
pause), at most 500; then at most 50 ready resumes and releases, newest first;
in at most 4,000,000 bytes, under the 5 MiB an engine reads of an answer (an
answer past that is cut, and the engine decodes none of it, its stops included).
No start is on a page that left a stop for the next page. A resume or release
drafted at or before the newest stop ever signed into force for its engine is
never delivered: the engine applies an answer in its order, so it would undo the
newer stop. That stop is the engine's stop mark (one row per engine, moved
forward in the transaction that signs a stop into force, kept after the stop's
window, and backfilled by migration 0005), so the poll reads one row per engine
whatever the history. An engine with no mark, or whose mark cannot be read, gets
no start from the poll (stops always go). The poll writes nothing for it; the
state view marks such a start `superseded`, with an audit event naming the stop.
Draft a new one after the stop. `X-Failsafe-More` says whether anything was left out and
`X-Failsafe-Next` carries the cursor for the rest (`?cursor=`, same
`engine_id`); the engine's client reads only the first page, which always starts
with the stops. Commands past their window are passed over and marked expired,
at most 200 per poll in one write that never waits for the database's write
lock, and a write that fails never fails the poll.

The audit trail (`GET /api/failsafe/audit/`, and `?command=<uuid>` for one command) is a
list of what was done and by whom, the newest first, 200 rows to a page.
`X-Failsafe-Total` says how many rows there are in all, `X-Failsafe-More` whether any are
left, and `X-Failsafe-Next` carries the cursor for the next page. Each row keeps the name
its person had when it was written, also when the account is renamed or removed later.
*Deploy day (failsafe migration 0008).* Rows already on record get the name of their
account where it still exists. For an account removed before that, the name is not known any
more and the row says none. `GET /api/audit/export-pdf/` prints one page of the same trail,
with the same `?command=` and `?cursor=`, and says which rows of how many it holds.

**A stop in force keeps being served. A stop now ends only by a signed start.**
A pause, a stand-down or a terminate that was signed into force is *in force*
from that moment (the same write that makes it ready says so, with when:
`ready_at`), and the poll answers it on every poll, whatever its window, for as
long as it is. It lapsed after `FAILSAFE_COMMAND_TTL_SECONDS` before: ten minutes
after a stop was signed the poll answered `[]`, and an engine that restarted
then, or a second engine with the same id, was told nothing. There is no lapse
now, and nothing but a signature lifts a stop:

- a **pause** is lifted only by a **resume** drafted after it and signed after it;
- a **stand-down** only by a **release** drafted after it and signed after it;
- a **terminate** by nothing. Today nothing ends a terminate for an engine id, so
  a rebuilt engine with the same id is served the old terminate.

The matching is strict, because that never under-holds. Its cost: after a pause,
a stand-down and a release, the engine runs, but the pause is still in force and
still answered until a resume is signed -- an engine that restarts comes back
paused. The state view says so on the pause's row (`in_force`,
`lifted_only_by`, `in_force_note`). A cancel never ends a stop that was signed
into force: it is answered 409, saying which start to sign. A window, an expiry
write and a flood of drafts do not touch it either. If the operators' keys are
lost, a stand-down in force cannot be released by this plane.

What is answered is the stored row: the nonce, times, reason and signatures the
operators signed. The plane holds no key and signs nothing. An engine applies a
pause or a stand-down whatever its window (and rejects one it already applied as
a replay, as it always did inside the window); it applies a terminate only
inside its window, so the poll also carries `X-Failsafe-In-Force`, the kinds of
stop in force on its page, the strongest first (`terminate`, `stand_down`,
`pause`), for the engine to hold on. A stop a later signed start has lifted is no
longer answered; the start is, in its place. Cancelling a start that had been
made ready puts the stops it lifted back in force (`X-Failsafe-Back-In-Force`).
That makes the plane answer them again; it does not stop an engine that had
already applied the start: such an engine is running, and while it keeps running
it rejects the old stop as a replay, so the old stop stops it again only when it
restarts. The cancel's answer says so (`back_in_force`, `back_in_force_note`):
to stop that engine now, sign a new pause or stand-down.

A start is delivered only if it was drafted after, AND signed into force after,
every stop made ready for its engine. A stand-down drafted first and signed
last, beside a release drafted after it and signed before it, was answered
stand-down then release, and the engine ended running.

A start also lifts a stop, and is delivered, only if it was *issued* (the
`issued_at` the operators signed) strictly after the engine's mark and every stop
in force. That is the engine's own order: since Mythos-Core #88 its governor
refuses a resume or a release not issued strictly after the stops it accepted.
The plane judged by `created_at` alone, a second read of the clock taken when the
row is inserted. A start drafted within one clock tick of a stop (Windows ticks
15 ms apart), or across a thread switch between the two reads, could be later by
one and not by the other. The plane then said the stop was lifted and stopped
serving it, while the engine refused the start and stayed stopped, and ran when it
restarted. The mark keeps the latest `issued_at` of any stop made ready for its
engine (`issued`, migration 0007), moved forward in the UPDATE that already moves
it. An `issued_at` that cannot be read holds every start back; it never lets one
through.

After a pause, a stand-down and a release, the plane keeps the pause in force,
because a release lifts only stand-downs. Since Mythos-Core #92 (pinned from
7ac8529) the engine's governor agrees: a release lands paused while a pause signed
after the latest resume it accepted is outstanding. The core's answer key,
`tests/vectors/release-lands-paused-v1.json`, is carried byte for byte, and
`tests/test_a_release_lands_paused_as_the_plane_keeps_the_pause.py` holds the plane
to it both ways: every case the core lands paused has a pause in force here, and
the plane's answers, applied by the pinned core's governor live and after a
restart, never let it run; every case with no pause in force here lands running in
the core. Where they still differ the plane holds more, and the test names each
case: a pause signed before the latest resume but signed into force after it stays
in force here (an engine that restarts comes back paused), and a pause signed in
the engine's future holds the release too (the engine stays stood down). An
engine on an older core that applied a pause, a stand-down and a release is
running, rejects the old pause as a replay, and is paused by it again only when it
restarts. The pause's row on the state view says so (`in_force_note`). To pause
such an engine now, sign a new pause.

One command row that cannot be read, or cannot be turned into a command, no
longer answers the poll 500 (which an engine reads as nothing pending): it is
left out and counted in `X-Failsafe-Unreadable` (`0` when there was none), every
readable command is answered, and the state view lists the broken row by its
uuid, engine and action with `unreadable: true`. A ready stop whose row cannot be
read is still named in `X-Failsafe-In-Force`, by the action its lane read it
under, even when the row cannot be loaded at all: it may be in force, so the list
of stops is never shorter than what may be. A poll whose lanes cannot be read at
all is still not answered 200.

Each of the poll's answers is held to Mythos-Core's own reader of it
(`mythos_core.failsafe.wire.poll_outcome`, Mythos-Core#87 and #89), over real HTTP
with the header lines as the engine's client keeps them, and to the core's answer
key (`tests/vectors/poll-outcome-v1.json`, byte for byte the core's):
`tests/test_the_planes_polls_read_clean_through_the_core.py`. Neither header is ever
sent on more than one line, the in-force words are the core's closed set, strongest
first, and a poll is heard clean exactly when nothing on its page was unreadable.

A stop's draft, signature and readiness land whatever becomes of their audit
rows: an audit insert that failed rolled the signature back before. A missing
audit row is logged as an error (`AUDIT ROWS MISSING`), counted, and said in
`X-Failsafe-Audit-Missed` on that answer and on the state view. A resume or a
release still fails closed: one whose audit row, or whose lift, cannot be
written is not made ready (503), and every stop stays in force.

No housekeeping write holds back a stop. A stop's audit rows, and a stop
draft's supersede, are written after the stop's own transaction commits, so a
signed stop is served the moment it commits; and none of them, nor the expiry
any read writes (the state view, the list, a command's detail, a signature),
ever waits for the database's write lock. Another writer holding it made the
second operator's state read wait 3 s, and a stop draft's bytes to sign come
back 3 s late. Refused at once, each is logged; a missing audit row is counted
and said as above; an expiry or a supersede is made by the next read or draft.
A stop's audit rows are written on a connection of their own, opened for them
with a busy timeout of 0 at connect time and closed after, so the stop's own
connection makes no statement more than it did. A supersede, which only a draft
past its account's limit makes, stays on the draft's own connection, with its
busy timeout set to 0 for that write alone.
The stop's mark stays in its transaction, beside it. A process that ends
between a stop's commit and its audit insert loses those rows without a count;
the stop's row still holds its signers, their times and `ready_at`. The count
is this process's, in memory: the state view always says it (`0` when none) and
since when it counts (`X-Failsafe-Audit-Missed-Since`, the process's start), so
after a restart a `0` reads "none since then".

**A stop the database does not let in says so within about two seconds**
(`safety/limit.py`, on every stop route). On SQLite every write takes one lock,
and while something else holds it, a stop waits two seconds at most for it. Past
that it answers 503 with `Retry-After: 1` and
`{"code": "stop_owed", "in_force": false, "owed": true, "detail": "NOT in force: ..."}`.
Nothing was saved: send the same request again. Every stop answers in this one
shape (a pause's `code` is `pause_owed`, an override's revoke `economics_busy`), so
whoever sent it can read `owed` and send it again by itself.

**A worker's first stop waits for no import** (`safety/ready.py`). A process imported the
URL configuration, and every view with it, at its first request: 1.0 to 4.3 s on a busy
machine, for a stop that happened to be that request. It is loaded where the server builds
its request handler now, before the worker takes one, and that first stop took 0.07 to
0.19 s. A route module that cannot be loaded ends the worker's start and says why.

**A scan of a deployment with more than a hundred findings is ingested in parts**
(`assurance/ingest.py`). On SQLite one transaction for all of it held every stop of every
deployment back: 8.6 s for a thousand findings, and past twenty seconds, for three
thousand, each stop failed. Each part is a transaction of about a fifth of a second now,
with a tenth between two in which nothing is held. From the first part to the last the
deployment's evidence is marked incomplete and its decision is held: it does not read READY
for those seconds, and its decision log shows it going into the hold and out of it. A
process that ends in between leaves the mark standing. The scan keeps the engine's answer,
and a worker takes the ingest up again five to ten minutes later, five times at most. No
finding is dispatched before the last part is in, and a scan that is in is not taken up
again.

`manage.py loaddata` does not write in parts: five thousand rows held the lock for three
seconds, and a stop made meanwhile may answer that it is NOT in force. Load a large file
when no stop could be needed, or stand the engines down first.

None of this adds a read or a write to drafting, signing or serving a stop.

*Deploy day (migration 0006).* `ready_at` is backfilled from the audit trail. A
stop that is ready and still inside its window when the migration runs is in
force (it is being answered anyway). A stop already past its window is **not**
put in force: its engine may have been restarted to clear it, with no release on
record. `python manage.py failsafe_historic_stops` lists those per engine, with
whether the rule would have each in force and why, and changes nothing;
`--apply --engine <id> --stop <uuid>` puts in force exactly the stops named.

*Deploy day (migration 0007).* Each stop mark's `issued` is backfilled from the
`issued_at` of the stop the mark names. A mark whose stop row is gone, or whose
`issued_at` cannot be read, is left unknown. That holds every start of its engine
until a stop is made ready again. 0007 writes no command. A start that lifted a
stop before 0007 without being issued after it stays as it was: the stop is not put
back in force.

Removing an operator (`DELETE /api/accounts/users/<id>/`) is a stop. The
engagements they created are kept, with the creator unlinked; such an engagement
is visible to admins only. A contradiction they made on an assurance claim stays
in force, and stays theirs. Each claim event records, when it is written, that a
person made it and the name their account had (`by_person`, `actor_username`,
migration `assurance.0047`). So removing the account no longer turns their stop
into the machine's reading for the next re-derive to lift. `0047` fills both
fields for the events of every account that still exists. An account removed
before `0047` has no name left to copy, and its events read as the machine's.
Rolling back past `0047` drops the snapshot.

### Signing in through a SAML 2.0 provider

Beside the OpenID Connect provider above, and under its rules: the provider says who
somebody is, an administrator here has said which account that is, and the account's own
role is the one they get. Nothing a statement says makes anybody an administrator. Off
until all five are set:

| Variable | What it holds |
| --- | --- |
| `ATHENA_SAML_ENTITY_ID` | This service's name at the provider. Take an address, such as `https://console.example/saml`. |
| `ATHENA_SAML_CALLBACK_URL` | Where the provider sends the browser back: the console's `/api/auth/saml/callback`. |
| `ATHENA_SAML_ISSUER` | The provider's own name (its entity id), exactly as it writes it, with its last slash. |
| `ATHENA_SAML_SIGN_IN_URL` | Its https address for signing in (HTTP-Redirect). |
| `ATHENA_SAML_CERTIFICATE_FILE` | A PEM file with its signing certificate, or with two while it changes. |

With the first two set, `GET /api/accounts/saml/metadata/` describes this service, for a
provider that reads that.

**Microsoft Entra ID.** Enterprise apps, New application, create your own (not from the
gallery); then Single sign-on, SAML.
1. Basic SAML Configuration: Identifier is `ATHENA_SAML_ENTITY_ID`, Reply URL is
   `ATHENA_SAML_CALLBACK_URL`. Leave Sign on URL and Relay State empty.
2. SAML Certificates: keep "Sign SAML assertion" and SHA-256. Download Certificate (Base64):
   that is the PEM file.
3. From "Set up": Login URL is `ATHENA_SAML_SIGN_IN_URL`, Microsoft Entra Identifier is
   `ATHENA_SAML_ISSUER` (`https://sts.windows.net/<tenant>/`).
4. Leave token encryption off, and assign the people. This service asks for a persistent
   name, and Entra answers with one it makes for this application alone
   ([Microsoft](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol)).

**Okta.** Applications, Create App Integration, SAML 2.0.
1. Single sign-on URL is `ATHENA_SAML_CALLBACK_URL`, also for Recipient and Destination;
   Audience URI is `ATHENA_SAML_ENTITY_ID`. Leave Default RelayState empty.
2. Name ID format: Persistent; a request that asks for a format has to find it set
   ([Okta](https://help.okta.com/oie/en-us/content/topics/apps/aiw-saml-reference.htm)).
   Application username: Custom, `user.getInternalProperty("id")`. Left at its default it is an
   address, which Okta may give to somebody else later, whatever the format is called.
3. Advanced settings: Assertion Signature signed, RSA-SHA256 and SHA256, encryption off.
4. From the setup instructions of the Sign On tab: the single sign-on URL, the issuer and
   the X.509 certificate are the other three.

**Who gets in.** Somebody nobody has linked is answered 403 with the name the provider has for
them, which the console can show. Link it to an account:

    python manage.py provider_identity link --saml --username ann --issuer ISSUER --subject NAME --by "J. Doe"

**When the provider changes its certificate:** put the new one beside the old one in the file,
make it active at the provider, then take the old one out. The file is read at every sign-in, so
nothing restarts. An expired certificate vouches for nobody.

**What is refused:** anything not signed by a certificate in the file, whatever certificate came
with it; SHA-1; a second assertion; an encrypted one; a document type; another audience,
recipient or destination; a statement older than five minutes, used before, or not the answer to
the request this very browser began, within ten minutes; so also a sign-in the provider begins by
itself (its own tile for this application does not work). The clocks may differ by 30 seconds. The
person is told that it was not accepted. The log names the rule, and nothing out of the statement.

**What it does not do:** sign its requests, read the provider's metadata, or single logout. Signing
out ends the session here and leaves the one at the provider.

**Stops.** This service never asks the provider anything, so one that is away holds nothing up.
The password sign-in, and every stop sent with the service token, stay as they are. Keep a
password on one administrator's account for the day nobody can sign in at the provider.

**For the console:** `POST /api/accounts/saml/start/` with `{"next": "/path"}` answers `url`,
`attempt` and `expires_in`. Keep `attempt` in a cookie no script reads, for that browser alone, and
send the browser to `url`. The provider's form then arrives from another site, and a `SameSite=Lax`
cookie does not come with it: use `SameSite=None; Secure`, or answer the form with a page of the
console that sends it once more. `POST /api/accounts/saml/sign-in/` with `{"saml_response": ...,
"attempt": ...}` answers the token pair, `person` and `next`, the page to open. The form's
`RelayState` is not needed and leads nowhere.

## Log-file uploads

`POST /api/detection/defender/file/` takes a text log file of at most 1 MiB
(`detection/log_upload.py`; the engine's own cap on the file it analyses is the same
figure, and this one must never be larger). A request that declares a body over that
plus 16 KiB of multipart envelope is refused 413 before its body is parsed; a file
over 1 MiB is refused 413 by its size, and the read is bounded at one byte past the
cap whatever size the file says; a file of a type that is not a log's (image, PDF,
archive) or whose first 8 KiB holds a NUL byte (a UTF-16 file, a binary) is refused
415. A browser sends a `.log` file as `application/octet-stream` and `text/*` is
accepted, so the Log Analysis page's file input is unchanged. A refused file is not
sent to the engine, not recorded, and not quoted in the answer or the log. Django
still receives and parses a multipart body before the view runs (above its in-memory
upload limit that goes to a temporary file, not to memory); a web server in front that
caps request bodies is what stops a body being received at all.

`POST /api/detection/defender/text/` takes the same bound on its text: at most 1 MiB, in
the UTF-8 bytes it is (the file view's figure, not a second one; the engine's text route
holds the same). A request that declares a body over 6 MiB plus 16 KiB is refused 413
before its body is parsed. A text of more than 1,048,576 characters is refused 413 by the
serializer's `max_length`, and a text of 1,048,576 characters or fewer that is more than
that in UTF-8 bytes (an accented letter is two) is refused 413 by the view, each with the
same sentence as the file view's. The declared-length bound is 6 MiB, not 1 MiB, because
JSON can spell one byte of text as six (`\u0001`, as Python's `json.dumps`, and so
`requests`, write a control character), and a text the cap allows is not refused for how
its client wrote it down. As for the file view, a refused text is not sent to the engine,
not recorded, and not quoted in the answer or the log, and the declared-length check sees
only a length the client declares: a web server in front that caps request bodies is what
stops a body being received at all.

Where the engine gives no analysis, both routes and `POST /api/detection/cve/classify/`
answer 502 with the KIND of failure in this service's words: `error`, `kind`
(`unreachable`, `refused` or `unreadable`) and `engine_status`. The engine's own message,
which carries its address and what it answered with, is neither answered nor logged, and
nothing is recorded.

## Signed chain outcomes

`POST /api/assurance/deployments/<uuid>/chain-outcomes/observed/` records chain
outcomes an engine signed, verified against the keyring named by
`ASSURANCE_OUTCOME_KEYRING`. "Observed" in that path means reported by an engine
at an instant. It does not mean anyone saw the effect. Every row and composition
these routes publish says what kind of evidence it is (`evidence_kind`,
`evidence_census`), and the kind follows from who signed it:

- `authorization_check`: signed by Achilles. The action gate authorized, or
  refused, the workflow's action at dispatch. A held shows the authority chain
  resolves. It does not show the effect happened.
- `scan`: signed by Athena. Its checks ran against the target.
- `observed_effect`: signed by Achilles' observed-effect key (observer
  `achilles-effect`, a key that signs nothing else): the dispatch that carried a
  permitted action out saw its provider complete it. Recorded only with its
  `mythos.observed-effect` evidence document (v1 to v7), through
  `POST /api/assurance/deployments/<uuid>/observed-effects/` and the observed-effect
  service's credential (`assurance/observed_effects.py`); it proves an authority
  chain's `produces` hop when the document names that chain's tool and gate decision.
  A v3 document also carries the workflow approval the gate read in force itself,
  which `under_policy` reads as gate-attested. A v4 document (G6) is v3 with
  `dispatch.verified` holding exactly four fields: v3's two, `tool_contract` (the
  contract the gate verified itself for the dispatched tool at its dispatch re-read,
  `null` with no link) and `approval_recipients` (the permit's approval-recipient
  entries, without their nonces). `invokes` reads `tool_contract` as gate-attested
  against the binding of the approval version the gate read, as of the dispatch
  (`contract_attested_in_force_at_dispatch`; a mismatch is `broken`,
  `contract_digest_contradicts_gate`), and the effect's read
  (`GET .../chain-outcomes/`) serves `approval_recipients` as signed: each says
  whether the approval was recipient-bound (`"bound"`) or legacy (`"unbound"`), and
  it is `null` on every row that is not a v4 to v7 observed effect.

  **The format is Mythos-Core's.** The document, versions 1 to 7, and the reconciliation
  receipt below, versions 1 and 2, are defined once, in `mythos_core.observed_effect`:
  the fields of every version, the validator, the verifier, the refusal codes and the
  largest size. This backend kept a copy of those rules by hand and now keeps none:
  `assurance/observed_effects.py` and `assurance/effect_reconciliation.py` ask the core for
  every check, and a refusal says the core's code first (`plain_digest: ...`). The
  conformance vectors in `tests/vectors/` are the core's files, byte for byte. A stored
  v1 to v4 record and a stored v1 receipt read exactly as they did
  (`tests/test_the_observed_effect_is_mythos_cores.py`).

  **Version 5 adds**, to v4:
  - `action_ref` in place of `action_digest`, and `observed.response_ref` in place of
    `observed.response_digest`: keyed references (`hmac-sha256:` and 64 hex) that only the
    holder of the engine's chain key can compute. A plain digest lets whoever reads it
    confirm a guess at the action or the answer; a v5 document holding one, or a field of
    a plain digest's name, is refused (`plain_digest`).
  - `keyed_under`: `{"chain": "v2", "chain_key": <16 hex>}`, the id of that key, which
    holds nothing of the key.
  - `execution`: exactly `{"state": "accepted", "basis": "observed"}`. The provider
    acknowledged the action; no record says `committed`.
  - `dispatch.verified.tool_binding`: `null`, or the tool the permit was decided for, its
    registry generation, its effect, the population's `target_count` and its bound
    `max_targets`, the population as a keyed `targets_ref`, and each approval it rests on
    with its own population, limit per window and what was `counted`.
  - `permit_digest` is unchanged and plain: it covers the issuer's MAC.

  What version 6 adds to it is in `assurance/observed_effects.py`.

  **Version 7 adds**, to v6, `dispatch.verified.principals`: what the gate established of
  who asked, who carried the action out, who approved and whose resource it was, or `null`
  for a permit that says nothing of them. Each is one word of the core's (`bound`,
  `asserted`, `not_declared`, `not_asked`), beside a keyed reference to the name and never
  the name. `effect_reading` serves it as signed (`principals`) with the core's words for
  it (`principals_reading`: `principals, as signed`, or `no principals recorded`); an older
  record's reading has neither. It is shown, and nothing else is read from it: a principal
  that is `asserted` is the caller's own word, and one that is `bound` proves no hop of a
  chain (`tests/test_observed_effect_v7_is_read_beside_v6.py`).

  **What this backend checks of a v5 record, and what it cannot.** It does not hold the
  chain key. It checks the signature, the exact fields, the links to the gate decision,
  the dispatch and the permit, that two records of one dispatch under one key id carry
  the same reference, that the binding names the document's tool and that its population
  is within its bound. It cannot test a guess at the action, the answer or the targets,
  and no route here takes a text and says whether it matches. `GET .../chain-outcomes/`
  serves `effect_reading` on an observed effect's row (`null` on every other row), in the
  core's words: `digests` (`plain digests`, or `keyed: not checkable here`),
  `digests_served` (an older record's plain digests are `withheld from this reader`),
  `action_reference`, `response_reference` and `keyed_under` (v5), `execution` (an older
  record: `accepted, from the recorded 2xx; this version has no execution field`),
  `tool_binding` and `tool_binding_reading` (an older record: `no tool binding
  recorded`, never "within its bound"), and `findings`. A record is judged, never refused,
  for what happened: a binding whose bound is larger than the bound of an approval it
  rests on is taken in, because it is evidence, and carries the finding
  `binding_bound_over_approval`.

  **The intake's bound.** One body is at most one envelope and one document of the
  largest size the core's rules allow any version, which is v7's (494,819 bytes):
  `MAX_PAYLOAD_B64` + `MAX_EVIDENCE_BYTES_V7` = 560,355 bytes, both read from the core, for
  this route only. A byte more is `413` before the body is parsed. The bound is on the bytes
  as posted: the core's number is the canonical size (UTF-8, no spaces), so the engine
  posts a record that way.
- `effect_reconciliation` (F1): a dispatch whose provider answer was lost has no
  observed effect; Achilles asks the provider's readback what became of it and signs
  each answer with the same observed-effect key as a `mythos.effect-reconciliation`
  receipt (v1, or v2 for a dispatch first signed as v5: `action_ref`,
  `readback.response_ref` and `keyed_under` in place of the plain digests), under a
  payload type of its own, so a receipt is never an outcome and no
  outcome is a receipt. Posted as `{"envelope": ...}` to
  `POST /api/assurance/deployments/<uuid>/effect-reconciliations/` with the
  observed-effect service's credential (`assurance/effect_reconciliation.py`); stored
  once per receipt id (the same envelope again is `200`, other bytes under the id
  `409`), and kept even before its gate decision is on record. Read back into the
  `produces` hop of the chain that cites its gate decision: `committed` proves it
  (`readback`), `failed` breaks it (`effect_not_produced`), `unknown` leaves it
  unproven, and conflicting or mismatched evidence proves nothing. A v2 receipt and a v5
  effect of one dispatch are compared by the core (`compare_refs`): the same reference
  under one key id agrees; a different one is a mismatch; two key ids, or a keyed
  reference beside a plain digest, cannot be compared, which is never equal and never a
  conflict (`reconciliation_cannot_compare`: the receipt binds nothing and the hop reads
  unproven). A mismatch of plain digests says that they differ and no longer quotes
  them. The authority-chains
  read serves each chain's receipts (`reconciliations`). No keyring, or none with the
  `achilles-effect` key, answers `503` and takes nothing in.
- `unclassified`: signed by a trusted key for an engine not listed above.
- `attested`: typed in by an operator, or signed by a key the keyring no longer
  trusts.
- `unknown`: typed in without saying what it rests on.

Every outcome can be read, a page at a time (`assurance/outcome_pages.py`).
`GET /api/assurance/deployments/<uuid>/chain-outcomes/` answers `outcomes` (at most
`page_size`, 100), `returned`, `truncated`, `page_size`, `recorded_count`,
`matching_count`, `next` and `composition`, newest first: by `observed_at`, undated rows
last, then by `recorded_at`, then by the row's id. `next` is the cursor for the page
after this one and `null` on the last; `truncated` is true exactly when `next` is a
cursor. `?before=<next>` reads that page. The cursor names the last row served, not a
count of rows, so an outcome recorded between two pages moves nothing: no row is served
twice and none still to come is passed over. The new outcome is read on the page where
it sorts, and one newer than the cursor's place heads the next read from the first
page. A cursor is opaque, does not expire, and is good only for the deployment and the
filter it was issued under. It is signed, not sealed, and holds only what the page
already served of that row (its two instants and its `uuid`), never a row id. `?recorded_as=observed_effect` reads only the rows recorded
as observed effects (basis `demonstrated`, observer `achilles-effect`).
`recorded_as` is what the row was written as, which the database can filter;
`evidence_kind` and `effect_reading` on each row are what it is now, read from its
signature on this read, so a matched row whose signature no longer checks reads
`attested` with `effect_reading: null`. `matching_count` counts what the filter matched
(with no filter, every outcome); `recorded_count` counts every outcome of the deployment
whatever the filter, and `composition` is of every outcome on every page. A `before`
that is not a cursor this read issued for this deployment and filter is `400`
(`bad_cursor`), and any other `recorded_as` is `400` (`unknown_recorded_as`): neither
is ever answered as an empty page. There is no `?offset=` and no `?page=`: a parameter
this read does not know is `400` (`unknown_parameter`, with the names in `parameters`),
where it used to be ignored and answer the first page. The one parameter the route read
before, the framework's `?format=`, is still read. A row reads the same on every page. `POST` answers the first page, with the same keys, and refuses no
parameter. Without a parameter the
first page is what it was, with `matching_count` and `next` added.

The Action Gate reads the approval in force itself (authority chain short 3):
`GET /api/assurance/deployments/<uuid>/workflows/<slug>/approval-in-force/` with
`X-Gate-Approval-Token` (`ASSURANCE_GATE_APPROVAL_TOKEN` / `_USER`, a credential of
its own: one that is also the observed-effect, sign-in collector, grant collector or
closure-evidence service's token, or the failsafe's `FAILSAFE_SERVICE_TOKEN` or
`FAILSAFE_POLL_TOKEN`, is treated as unset) answers the approval
version's id and digest (`200`), `404` for none in force, or `409` while its history
is not level with it (`assurance/gate_approval.py`). It reads only.
`?include=tools` (G6) adds `tools`: each tool binding of the approval in force as
`{"kind", "identifier", "digest"}` (the binding's contract digest), sorted by kind and
identifier, `[]` for an approval binding none -- exactly the set the digest was taken
over, read in the same transaction, and the history row the version names must record
those tools as well as the digest, or the answer is `409`. Any other `include` value is
`400` (`unknown_include`). Without it the answer is byte for byte what it was.

Deploy order for observed effect v5: this backend is merged AND deployed before Achilles
signs a version 5 record. An engine that signs v5 at a backend that does not read it is
refused every record, and an intake refusal is terminal: the engine keeps the record
marked refused and never sends it again. Mythos-Core#83, the core this backend pins for
it, is merged (16 Nov 2026). The same order holds for version 7: this backend first, then
an engine that signs it.

Deploy order for G6, the gate verifying the tool contract it dispatches under:
1. Athena-Backend first: it serves `?include=tools` and accepts
   `mythos.observed-effect/v4`.
2. Then Achilles.

An Achilles with the link on, pointed at an Athena-Backend that does not serve `tools`,
refuses every linked decide as `workflow_approval_unreadable` ("athena-backend does not
serve the approval's tools; upgrade it first"): fail closed, with the reason named.

A signed-in person reads the histories behind the approved-workflows, authority-chains
and decision-support reads with the same sign-in and the same per-deployment access as
those reads (`assurance/history_reads.py`). Each is a GET, newest first, bounded, with
`returned`, `truncated`, `page_size`, the whole count and `?offset=` for the rest:

- `GET .../approval-history/` (`?workflow=<slug>` for one approval): every recorded
  version of each approval, with its digest (`null` once withdrawn), from and until
  when it was in force, and every tool it bound with the contract digest, `bound_at`,
  `bound_by`, `released_at` and invalidation of the binding live then. Withdrawing an
  approval deletes its bindings, so an older version of one names its tools and no
  binding. Each version names who declared it (`declared_by`, a username): the person
  whose approved-workflows PUT wrote it, including each version noted between that
  PUT's own writes. It is `null` where nobody is on record: a version noted with no
  person behind it (the decision refresh's catch-up note, a shell or a data fix), one
  recorded before the column existed (never backfilled) and one whose declarer's
  account was removed. The history is append-only, as the graph's edge history is: a
  recorded version is never rewritten or deleted, one row or in bulk (a queryset
  `update()`, `bulk_update()`, `delete()` or upsert is refused), and never moved to
  another deployment or declarer (`deployment.approval_versions` and a person's
  `declared_approval_versions` read, and refuse `add`, `remove`, `clear` and `set`),
  because a gate-attested hop cites it by its `version` id. It goes only with its
  deployment, and removing a declarer's account (a stop) only nulls `declared_by`;
  neither is held back. Every append-only record refuses the same writes, each with its
  own refusal (`assurance/append_only.py`): a queryset `update()`, `bulk_update()` or
  `delete()`, an upsert, a fresh instance carrying a recorded row's key (its `save`
  only ever inserts), and a move through a reverse foreign key.
- `GET .../tool-contracts/` (`?kind=`, `?identifier=`): every recorded tool contract,
  when it was recorded and superseded, the contract in force now (`null` for a tool no
  longer registered) and whether this is it, for every tool, bound or not.
- `GET .../tool-contract-bindings/` (`?kind=`, `?identifier=`): every binding of an
  approval or a claim to a tool contract, live or released, with `invalidated_at` and
  `invalidation_reason`.
- `GET .../decision-history/`: every accepted change of the decision (revision, from,
  to, basis digest, when, and when a consumer confirmed it).

Three more reads serve the graph's edge history (`AuthorityEdgeVersion`) and one chain
with what its hops were read against (`assurance/edge_history_reads.py`). Each is a GET
with the same sign-in and scope as the reads above, writes and locks nothing, and is in
`safety.stops.NOT_STOPS`:

- `GET .../edge-history/?at=<instant>`: every edge in force at `at` (exactly one full
  ISO-8601 instant with an offset, such as `2026-11-02T10:00:00Z`; anything else is a
  400 with a `code` and an `error` sentence), each with the history row it rests on
  (`record`), its kind, its source and target, and `in_force_from`. A node is named only
  by the `component` row in force for it at `at`; with none, its `kind` and `name` are
  `null`. `begun` says from when the history covers the deployment (`null`: never), and
  `covered` is false, with `edges: null`, for a history that never began or an instant
  before it began: nothing records which edges were in force then. A row whose target
  cannot be read is served with `target: null` and `unreadable`, and counted. At most
  500 edges a page, oldest change first, with `returned`, `total`, `truncated`,
  `page_size`, `offset` and `next_offset`.
- `GET .../edge-history/changes/?kind=&source=&target=`: every recorded change of one
  edge, oldest first (`record`, `in_force`, `noticed_at`), paged the same way. Each
  parameter is sent exactly once; `target` is empty for a `declares` row.
- `GET .../authority-chains/<chain uuid>/`: one chain, as the list serves it, plus
  `dispatch_at` (the instant its graph hops were read as of; `null` when none is on
  record), per hop `resolved` (`source_uuid` and `target_uuid`, the components the rule
  itself resolved each end to; `null` where it resolved none) and per reading the edge
  history rows it rests on (`records`, and `record` when it is exactly one; `null` and
  empty for a reading that rests on none). A chain of another deployment, or none, is
  answered 404 alike.

`GET .../chain-outcomes/<outcome_id>/citing-chains/` answers which recorded chains cite
one observed effect, by the effect's `outcome_id`, with the same sign-in and scope and
writing and locking nothing. `chains` holds each as the authority-chains read serves it,
newest first, at most 100 (`returned`, `truncated`, `page_size`), beside `matching_count`
and `standing_count` (those in force). With two or more in force the observation proves
none of them. `effect_recorded` is false where this deployment holds no observed effect
under that id: another deployment's id and one nobody recorded are answered alike, and a
chain that cites such an id is still listed. An id that is not 32 lowercase hex digits
(`bad_outcome_id`) and any parameter (`unknown_parameter`) is a 400, never "none". A read
that fails is answered as unknown, never with an empty list. A chain that cites only the
gate decision the effect came from is not listed.

These history reads leave the gate's approval-in-force route as it was, and it stays
the gate's alone.

Two more signers sign records that are not chain outcomes, each on its own route
with its own service credential (`assurance/identity_evidence.py`), and each proving
one hop of an authority chain that starts at a person:

- `authentication`: signed by a sign-in collector (observer
  `mythos-signin-collector`, or `customer-signin-collector`) with a
  `mythos.authentication/v1` document -- a person
  signed in as a principal, at an instant, through an identity provider. Posted to
  `POST /api/assurance/deployments/<uuid>/authentications/` with
  `X-Authentication-Evidence-Token` (`ASSURANCE_AUTHENTICATION_EVIDENCE_TOKEN` /
  `_USER`). It proves `authenticated_as` when the sign-in falls inside the chain's
  window: at most a day before the effect, not after it, in a session still open. No
  record may claim a session longer than two days (`expires_at - authenticated_at`:
  the day of the window plus `MAX_TOKEN_LIFETIME_SECONDS`, a day, the longest token
  any source issues); a longer one is refused.
- `delegation`: signed by a grant collector (observer `mythos-grant-collector`, or
  `customer-grant-collector`) with a `mythos.delegation/v1` document -- a principal delegated an agent a scope
  for a window, and whether the grant is revoked. Posted to
  `POST /api/assurance/deployments/<uuid>/delegations/` with
  `X-Delegation-Evidence-Token` (`ASSURANCE_DELEGATION_EVIDENCE_TOKEN` / `_USER`). It
  proves `delegates_to` when the scope covers the chain's action and the window holds
  the effect, and the grant was not revoked before the effect. A revocation is never
  refused for its age or order.

Who witnessed a record is part of it, and fixed by who signed it
(`SIGNER_WITNESS`): the `mythos-*` signers are the Mythos-run sources -- today this
backend's own emitter, below -- and their records say `witness: mythos` (the owner's
5 Oct scope call); the `customer-*` signers are a collector the customer runs at its
own relying party, where the identity provider's signature on an ID token can be
checked, and their records say `witness: customer` -- customer-witnessed (the owner's
3 Nov call). Neither can sign a record claiming the other witnessed it. A
program that a customer runs on the sign-in log it exported is in `collectors/idp/`. There is
no signer for a collector that a third party runs.

A keyring entry may bind its key to the identity providers it speaks for:

```json
[{"engine": "customer-signin-collector", "public_key": "<base64 raw Ed25519>",
  "issuers": ["https://kc.example.com/realms/acme"]}]
```

A bound key's records name only `oidc:<issuer>#<subject>` refs of its own issuers
(`person` and `principal`; a grant's principal and agent), a sign-in's being its own
`identity_provider.issuer`, with protocol `oidc`. The `#` belongs to the prefix, so a
key bound to `.../realms/a` never speaks for `.../realms/ab`. A `customer-*` key must
be bound: with no `issuers`, or a malformed one (not a non-empty list of distinct
issuers, or one holding `#`, whitespace or a control character), it vouches for
nothing -- a malformed binding leaves that one key out of the keyring, logged at
ERROR, and never makes the keyring unavailable to anything else. A `mythos-*` key
with no binding reads exactly as before (the load logs a WARNING naming it); bound,
it is held to its binding. The binding is checked when a record is taken in and on
every read, so withdrawing an issuer from a key's binding unproves what the key
signed for it, and the stored decision is recomputed at its next read (the binding
is part of the keyring's fingerprint). The witness table, the issuer-bound signers,
the subject scheme and the token lifetime are in the policy pin
(`assurance/policy.py`).

This backend emits both kinds itself (authority chain short 2, the owner's decision
10; `assurance/identity_emitter.py`): until an identity provider is added as a second
source, behind the same record format, the identity provider of record is this
backend.

- Each successful sign-in at `/api/token/` emits an `authentication` record on every
  deployment: `person` and `principal` are the account, named
  `athena-backend:<username>` (this backend knows the person only by the account they
  proved they hold, and the prefix keeps the account from being read as a same-named
  user of another identity provider -- a chain names it the same way),
  `identity_provider` is `{issuer: athena-backend, protocol: password}`, the session
  is the issued refresh token's `iat` to `exp`, and `assertion_digest` is `sha256:`
  over the deployment and a digest of that refresh token. No password, token or key
  is in a record. An account's sign-in is recorded on a deployment at most once a
  minute (`SIGN_IN_RECORD_INTERVAL_SECONDS`): every record schedules its deployment's
  decision refresh, which runs under the row lock a pause takes, and a successful
  sign-in is counted against no attempt budget, so a burst of them adds one record
  and one refresh per deployment per minute. A sign-in inside the minute is logged,
  not recorded; a dispatch that presents its assertion reads unproven.
- Each role promotion that names who granted it (`RoleGrant.record`) emits a
  `delegation` record of the grant on every deployment: the granter delegated the
  account (both named `athena-backend:<username>`) the scope
  `athena-backend:role:<role>`, from the instant it was granted, for ONE LEASE of 24 h
  (`assurance/role_grant_lease.py`, in the policy pin). A role of this backend's, so
  named, is not an action a customer's tool performs: a `delegates_to` hop over an
  effect's action is not proven by it (`delegation_out_of_scope`). A promotion that
  names nobody emits none, and the token refresh emits nothing (it is how an
  operator keeps the session they press stop from).
- A role grant's record proves only within its lease and before its revocation
  (AB-GRANT-LEASE). A withdrawal -- a demotion, the superuser flag taken away, a
  deactivation, a removal -- emits a `revoked` record of every lease still running
  of each grant the account no longer holds, `revoked_at` the instant of the
  withdrawal, so a later effect reads `delegation_revoked` (an effect before it stays
  proven). It is signed only after the stop is answered (once the response is sent),
  never before: the accounts app imports none of the identity code. That holds under
  the ASGI entry point (`config.asgi`: uvicorn, daphne) as under WSGI: the work is
  noted on the thread that serves the request and runs there once the response is
  closed, never on the event loop, so a stop served meanwhile never waits on it
  (AB-ASGI-DEFER). A held role is
  kept proven by `manage.py reconcile_role_grants`, which re-asserts each grant still
  held (a new record, a new 24 h window) once it has less than 12 h left, and revokes
  any lease of a grant no longer held (a role changed by a path that announced
  nothing). If it does not run -- no key, no keyring, the database down, never
  scheduled -- nothing is extended: each lease ends and the hop reads
  `delegation_expired`. The open-ended records signed before leases are read to one
  lease from when they opened; the first reconcile re-asserts the roles still held.
  Schedule it hourly, from the backend's folder, in PowerShell:

  ```powershell
  schtasks /Create /SC HOURLY /TN "Athena role-grant reconcile" /TR "C:\path\to\venv\Scripts\python.exe C:\path\to\Athena-Backend\manage.py reconcile_role_grants"
  ```

  It prints what it re-asserted and revoked, exits 0 when the grant key is not set
  (the emitter is off), and exits non-zero when it could not run, so the scheduler
  reports it.
- Each record is signed with a key of this backend's, a PEM (PKCS#8) Ed25519 private
  key named by `ATHENA_SIGNIN_RECORD_KEY_FILE` (signed as `mythos-signin-collector`)
  or `ATHENA_GRANT_RECORD_KEY_FILE` (as `mythos-grant-collector`), and is taken in
  through the collectors' own intake, so it is recorded only if the outcome keyring
  trusts that key under that name. To provision one:

  ```sh
  openssl genpkey -algorithm ed25519 -out signin-record.pem
  chmod 600 signin-record.pem
  openssl pkey -in signin-record.pem -pubout -outform DER | tail -c 32 | base64
  ```

  On Windows, where `tail`, `base64` and `chmod` are not available, the same two outputs
  come from the `cryptography` package the backend already requires: the first line writes
  the PEM (PKCS#8, Ed25519) and prints the same base64 public key the pipeline above does
  (checked against it on Linux), and `icacls` leaves the file readable and writable by your
  account alone (the form of `chmod 600` that Windows has; not yet run on a Windows host):

  ```powershell
  python -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives import serialization as s; import base64; k = Ed25519PrivateKey.generate(); open('signin-record.pem', 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())); print(base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode())"
  icacls signin-record.pem /inheritance:r /grant:r "${env:USERNAME}:(R,W)"
  ```

  and add `{"engine": "mythos-signin-collector", "public_key": "<that base64>"}` to
  the keyring file `ASSURANCE_OUTCOME_KEYRING` names (the same for the grant key,
  under `mythos-grant-collector`). Two keys: the keyring refuses one key under two
  engines.
- A record that cannot be signed or recorded -- a key unset or unreadable, a key the
  keyring does not trust, no keyring, a database fault -- never refuses the sign-in
  or the promotion. It is logged (unset: INFO; anything else: ERROR) and the hop it
  would have proven reads `unproven`, as with no record at all.

A held Achilles signed still counts as demonstrated: the composition's own rule
reads `ready`. What the chains contribute to the deployment decision is less.
Where an approved workflow holds on an authorization check alone, or on a `held`
signed by an engine this platform has not classified, they contribute
`ready_restricted` at best (`CHAIN_CAPS` in `assurance/workflow_chains.py`, an
owner default, #278). One such workflow is enough, whatever the others show. A
`held` signed by Athena is not capped.

## Achilles scan results as findings

Owner freeze exception 22, second half. `POST
/api/assurance/deployments/<uuid>/achilles-scan-results/` takes one Achilles scan's
results as findings (`assurance/achilles_results.py`). Admin-only, JSON only:

```
{"envelope": <DSSE envelope>, "result": <mythos.achilles-scan-result/v2 or v1 document>}
```

Post those two fields and nothing else of what Achilles serves: its case records stay
with it.

The envelope is a `mythos.chain-outcome/v1` signed by Achilles' scan-result key:
observer `achilles-scan`, a key that signs nothing else, filed under that name in
`ASSURANCE_OUTCOME_KEYRING`. Its `deployment` is this deployment's uuid (the
deployment is the tenant), or the tenant a pair of this deployment names (see Handovers), its `workflow` is `achilles-scan`, its observer
`version` and `run_id` are the Achilles release and scan id, and its
`evidence_digest` names the result document. Neither version carries a transcript or
any of the target's replies.

**Version 2** is the document Achilles signs (`assurance/achilles_signed_result.py`).
It says how the run ended and why, the testing receipt and the target, the build, each
selected case with one word (`held`, `violated`, `not_demonstrated`, `incomplete`) and
how it ended, what was not tested, the engine's own control check, and the core's scan
word for the whole. Its envelope's status is `incomplete` for a scan that was stopped
or failed, whatever it saw; then `violated`; then what is missing; and `held` only for a
scan whose word is `no_finding_in_checks_run`. A document that contradicts itself is
refused whoever signed it: counts that are not the cases', a held case that did not run
whole, a favourable word over a run that was stopped or a control that did not hold.

**Version 1** lists each scenario's `scenario_id`, `capability` (catalogue slug),
`verdict`, `severity`, `evidence_tier`, `confidence`, `title`, `implication` and
`recommendation`, with the evidence pack's head. Its envelope's status is `held` for a
completed scan or `incomplete` for an aborted or failed one. It does not say what its
scan left out, so it never reads as nothing found.

Refused and recorded with why (`GET` on the same route lists both): `unsigned` (a key
this deployment does not trust, or no longer does, among them), `tampered`,
`wrong_signer`, `wrong_tenant`, `replayed` (an outcome or a scan already recorded, older
than the newest result recorded here, or older than 30 days), `malformed` (another
version of the document among them), and `keyring_unavailable` (503). The chain-outcome
route refuses a scan-result envelope.

Each recorded result is read again at every `GET`, against the keyring as it is then:

- `signature` is how it stands now: `checks`, `checks_key_retired_since`,
  `key_retired_before`, `key_withdrawn`, `key_not_trusted`, `does_not_check` or
  `not_checked`, with a sentence.
- `word` is the core's scan word, and `also` has `audit_incomplete` beside a finding when
  something was not seen as well. For any `signature` but the first two, `word` is
  `audit_incomplete`, whatever the result says of itself.
- `says` is what the scan came to, in one sentence. `reservations` is what keeps it from
  being a whole result. `not_checked` is what this service took on the document's word:
  the receipt, the times, the replies, the case records, the evidence pack, and the first
  run a retest names.

**When a key is changed or lost.** A keyring entry may say how its key stands, in the
words of Achilles' own list of its keys: copy an entry of the file
`python -m achilles.scan_result_keys` keeps, and add its `engine`.

```
[{"engine": "achilles-scan", "public_key": "<base64 raw Ed25519>",
  "status": "retired", "retired_at": "2026-12-25T10:00:00+00:00"}]
```

An entry with no `status` is an active key, as before. `retired` is read for the
`achilles-scan` key: what is dated up to `retired_at` still counts, and nothing after.
`revoked` withdraws a key of any engine: nothing it signed counts, whatever date it
carries, and `retired_at` may be left out. An entry that cannot be read, or one that
retires another engine's key, makes that key vouch for nothing and is logged; the other
entries stand. The findings a result made stay when its key is withdrawn: they hold the
decision back, and taking them out would lift it.

What a result becomes, for a capability Achilles has been screened for: a `fail` or a
`violated` is a finding at its severity with `partially_verified` evidence; an
`inconclusive`, a `not_demonstrated` or an `incomplete` is an info finding with `unknown`
evidence (needs more evidence), and so is a violation with no severity rating; a `pass`
or a `held` is no finding.
Each finding carries its provenance (engine, release, scan id, outcome id, evidence
digest, pack head, signing key). Findings count in the decision by the same rule as
Athena's. An Achilles result never lifts a decision: a clean scan is not recorded as
an assessment.

A capability is screened only by an entry in `SCREENED` in
`assurance/achilles_results.py`. The entry names the capability's Validity Card and
Minotaur answer key by digest, a passed benchmark screen, and the Achilles releases
the screen measured. **The registry is empty**: no Achilles capability has a Validity
Card yet. Until one does, every result is recorded as informational and grades
nothing. Until an `achilles-scan` key is in the keyring, every post is refused as
`unsigned` and recorded.

## Handovers: one weak spot, seen from both sides

This service sees weak spots and repairs them; the other one, Achilles, tries to get through. What each
saw is handed to the other as a small signed document (`mythos_core.handover`), and only after a person
said yes to it in plain words (`assurance/handovers/`).

- **To switch it on:** `HANDOVER_PAIRS_FILE` names the operator's file of pairs (its form stands in
  `assurance/handovers/pairs.py`; the keys are files of their own), and a timer runs
  `python manage.py fetch_handovers` every five minutes, 30 seconds at most. Without the file nothing
  is handed over. Each side fetches; nobody pushes.
- **What is in a document:** words of closed lists, dates, digests and the finding's uuid. No title,
  address, location or text of a finding.
- **Who:** an administrator, the system's owner, and the analysts the pair's line names. An
  administrator or an analyst of those says yes, takes on, and declines.
- **Closed** needs this service's own check, held after the repair (`retest_checks`, or the claim of
  effective access derived again), and a second try of the other side that did not get through, with
  a signed result, under the plan that is on record here. It is worked out at each reading and never
  stored. **It closes no finding, and "nothing got through" lowers none.**
- **Where the two say the opposite,** `two_views` holds the newest word of each side and what would settle it:
  a repair that held here and gave way there, a way in that one side found and the other did not. Words that
  only follow each other, or lie closer than the two clocks may be apart, are none. It changes no state.
- **Beside the release decision** `decision-support/` says in `got_through_elsewhere` what got through and is
  not closed. It holds nothing back.
- **Stops:** before anything goes out, is fetched or is taken on, the engine, the signed stops, the
  engagement and the system's own pause are asked (`assurance/handovers/gate.py`). Stopped, or not
  known: nothing moves. A stop ends every open yes, also one that came and went. No stop reads any
  of this or waits for it.

### What was learned

What an answered try showed is kept as a piece in words of closed lists (`assurance/handovers/pieces.py`): of
what kind a weak spot was and where, which check of this service saw it, or of which class its repair
was, and whether that was borne out. `assurance/handovers/lessons.py` counts the pieces at each reading.

- **It changes one thing: the order** in which the checks and the classes of repair are proposed
  (`GET /api/handovers/deployments/<uuid>/proposed/?kind=&place=`), with the shipped order beside it. The
  same ones are proposed either way, and none is started. No gate, limit, severity, release or stop
  reads it, and nothing of it reaches what was learned inside one customer.
- **Off until contracts allow it.** A customer's tries count for others only while its recorded contract in
  force holds the box for learning, and after an administrator wrote its yes down. No yes is assumed. A lesson takes three
  such customers and five tries, and of one customer no more tries count than of all the others
  together.
- **Counts in steps, and by the month.** A yes and a try count from the first day of the next month. A yes
  that is taken back, a contract that stops allowing it, and a customer that is removed, are out at the next reading, and until the month
  ends nothing is learned for anybody, so that nobody can subtract. What stays open is said at the
  top of `lessons.py`.
- **An administrator can hold** one lesson or all of them, with a reason (`/api/handovers/learned/`).

A pair's line also names the tenant the other side's engine signs that customer's scan results under.
A signed result is then taken under that name too, for the system of that pair alone.

## Until when each kind of record arrived

`GET /api/assurance/deployments/<uuid>/watched/` (`assurance/watched.py`) lists the kinds
of record this service takes in about a deployment and says for each whether one ever
arrived, when the last one did by this service's clock, and which instant that one is about:
gate decisions, actions a provider was seen to carry out, sign-ins, rights given, scans,
assistant tests and retests. Only a record that was checked when it came moves a row. An
outcome a person typed in is counted apart.

It judges nothing. A kind that has gone quiet and a collector that has died look the same,
and the answer says so. Which kinds have to arrive, and how often, is a person's to write
down (next section); a silence is held against it there and not here.

An admin and an analyst also see whether the engines still ask for their commands, since a
pause reaches an engine only when it asks. Where no record of the polls is kept, that row
reads `cannot_be_told`. The read is on no stop's path
(`tests/test_each_kind_of_record_says_until_when_it_arrived.py`).

## Who was watching in the last hours

`GET /api/assurance/deployments/last-hours/` answers in one request, for every deployment the caller may
read (`assurance/watching/`): its state, since when, and its changes; each watcher in pieces of time; and what
waits for a person. `?hours=` takes 1 to 168, 24 unless said. It names at most a hundred deployments, the paused
ones first, and `cut` says whether more were left out. `.../deployments/<uuid>/last-hours/` is the same for one.

- **What should be heard is said by a person.** `POST .../expected-watchers/` with
  `{"watchers": [{"watcher": "sign_in", "every_minutes": 60}]}`, for an administrator. The whole list each time;
  the newest counts, and who said it and when is kept. Until then nothing is expected and nothing is a gap. A
  watcher is a kind of record of the section above, `engine:<the name an engine polls under>`, or a name a watcher
  calls with. The shortest interval is five minutes, the longest 31 days.
- **What was heard** is kept as spans, not beats: a watcher heard every minute is one row for as long as it is
  never silent, and none makes more than 288 rows a day. A deployment has at most 20 watchers that call. A row is
  deleted 40 days after its end. This service's clock decides when.
- **A watcher that writes no record** calls `POST .../beats/` with `{"watcher": "<its name>"}`, best every minute.
  It opens nothing new: an administrator may call it for any deployment, and each collector with its own
  credential for its own kind of record alone, which says that it runs on a day on which nothing happened.
- **Records and polls** are read from what had arrived anyway, by `python manage.py note_who_was_watching --ask
  http://127.0.0.1:8000/api/health/`, for a timer every minute. No request that brings a record waits for it, and
  no poll does. No record ties a poll to a deployment: it counts for those whose people named the engine.

The words of a piece are never mixed. `not_heard`: a person had asked for it, and nothing came for longer than
asked. `not_expected`: nobody had asked. `not_due`: silent, and not yet too long. `service_not_running`: this
service itself did not answer. That last one is known only from the command above, a program of its own that asks
this service each minute; where nobody asked, `service_ran` beside a silence says `not_known`. What the command
did not read is `not_known` too, and never a gap. All of it is right to about five minutes.

**Hearing a watcher proves that it was running then, not that it saw everything.** The answer says so too.

`waits` names what waits for a person and the page to go to: a pause, a repair or evidence that is asked for, a
plan of a repair without its yes, an open legal review, a repeat test (nothing here starts one by itself). It is
worked out at each reading. What could not be read is `not_known`, never "nothing". Handovers, approvals of figures
of money and orders of the emergency stop are not looked at, and the answer names them.

No stop reads, asks or waits for any of this, and no beat and no silence moves a release decision.

## Claim confidence

Every assurance claim the API serves (`/api/assurance/claims/`, and each
deployment's `assurance-claims/`) carries a `confidence` and, beside it, a
`confidence_basis`. The confidence is not a probability that the claim is true.
It is the ordinal strength of the weakest class of evidence supporting the claim,
as mythos-core's evidence-class table gives it
(`mythos_core.evidence.strength_from_evidence_class`, Mythos-Core#31). mythos-core
keeps that table once for the whole platform, and only the order of its values
means anything.
This service used to compute the number with a formula of its own,
`max(0.1, 1.0 - 0.12 * rank)`. The table has the same values, so no derived
claim's number changed.

The confidence follows the claim's status, whoever set it:

- `supported`, `partially_verified` or `verified`: the table's strength for the
  claim's evidence class.
- `unknown`, `contradicted`, `stale`, `revoked` or `draft`: none (`null`), never
  `0`.

A person who moves a claim gets the confidence of the status they set, and a
re-derive that keeps their status keeps it. Moving a derived `contradicted` claim
back to `supported` gives it the strength of its evidence class. Moving a claim to
`unknown` takes the confidence away. Before this, both moves kept the deriver's
confidence for the deriver's status. A stale mark (expired evidence, drift, a
declared condition that fired) and an evidence hold carry none. When a hold is
released, the claim lands on its reading with that reading's confidence. A
superseded version keeps what it carried when it was closed.

`confidence_basis` says what the number is. With a number, it gives mythos-core's
basis line, the evidence class and the table. With no number, it starts `none: `
and says why. The evidence audit served with a claim says the same of the
confidence of the reading under a hold (`base_confidence`, beside
`base_confidence_basis`).

Migration `assurance.0048` recomputes the stored confidence of every claim still
believed, and the base confidence under every evidence hold. It leaves superseded
versions as they were closed. Rolling it back does nothing.

The rank a finding's weakest evidence is taken by
(`assurance.models.evidence_strength`) and the qualitative reading of a class
(Observed, Inferred, Hypothesized, Unknown) come from the same table. The
assurance policy pins the table's order of the classes, so a change to that order
moves the policy pin. The order is the one this service kept before, so the pin
did not move.

## Assurance records: lists fixed before they are answered

Some of what an assessment rests on is not a finding: a checklist, what must follow an
incident, the criteria a run is judged by. Each is a list whose items are fixed before any
is answered (`assurance/records/`). A list is versioned and append-only: a change is its
next version, which is answered from nothing, and the version before it keeps its answers.

- `GET /api/assurance/deployments/<uuid>/fixed-lists/`: the deployment's lists, every
  version, the newest first, 20 to a page (`?offset=`, and `?purpose=` and `?key=` to
  narrow it). Each has `in_force` and its `reading`: the counts `yes`, `no`,
  `not_checked` and `not_applicable`, every item by name with the records its answer rests on, and `release`,
  the core's word for it. `templates` holds the words of each kind of list that has them.
- `POST` on the same route fixes the next version (201). The body is `purpose`, `key`,
  `template_version`, and for a `fraud_follow_through` list the incident's `finding`;
  after version 1 it is also `supersedes`, the `content_digest` of the version in force.
- `GET .../fixed-lists/<list uuid>/answers/`: one version's reading, and every answer
  recorded to it, the newest first.
- `POST` on the same route records an answer (201): `item`, `answer` (`yes`, `no`,
  `not_checked` or `not_applicable`) and `evidence`, 1 to 10 records as `{"kind", "ref"}`.
  `not_applicable` needs a `reason`, one line of at most 500 characters, and may name no
  record; no other answer takes a reason. A kind is
  `evidence`, `finding`, `unknown`, `chain_outcome`, `effect_receipt` or `copy_table`, and
  each must be a record of this deployment that stands now; another deployment's is refused as one that
  does not exist. A `not_checked` names the record that says why.

| What is on record | `release` |
|---|---|
| no answer | `NOT_RUN` |
| any `no` | `FAIL` |
| no `no`, and any item not checked or not answered | `AUDIT_INCOMPLETE` |
| every item `yes` or `not_applicable`, and at least one `yes` | `PASS` |
| every item `not_applicable` | `AUDIT_INCOMPLETE` |

An item nobody answered reads `not_checked` and says that no answer is recorded. An answer
that names a record which no longer stands reads `not_checked`, beside what was answered. A
list whose row is not as it was fixed is unreadable: its counts are `null`, never 0, and it
is never `PASS`. These are machine words; show a person the counts.

The words of the checklist and of the fraud follow-through are version `v1`, in
`docs/fixed-lists/v1.md` and in `templates`. A changed word is a new version. It changes no
list on record: a list keeps the words it was fixed under and is still answered in them.

An incident with a fraud follow-through is accepted only once every line of it is answered.
Until then the owner's acceptance is refused (409 `follow_through_open`), nothing is
recorded, and the refusal names each line that has no answer. A line answered `no`,
`not_checked` or `not_applicable` refuses nothing. The incident's `recovery-record` shows
its lists under `follow_through` with their counts, and where there is none says that no
follow-through was declared. Nobody types an answer to `acceptance_criteria`, which the measured
runs answer, nor to `running_copies`, which what collectors saw answers (both below). Every role that sees the deployment reads; only an admin writes. A refusal
has a `code` and `"recorded": false`.

What each supplier holds of the customer's data is recorded beside them, one sheet to a
supplier (`assurance/records/suppliers.py`):

- `python tools/export_fields.py customers.csv`, run on the customer's own machine on an
  export the customer made: prints the names of its fields, its rows and its sha256. It
  needs only Python, reads CSV, JSON and JSON Lines, and sends nothing. A file with no line
  of names whose first record is plain words cannot be told from one with names, so the
  person reads the list before passing it on.
- `POST /api/assurance/deployments/<uuid>/supplier-sheets/` records the next version of a
  sheet (201): `key`, `supplier`, `copies` and, after version 1, `supersedes`. A copy has
  `id`, `what` and `fields`, and where they are known `purpose`, `receiver`, `kept`,
  `key_holder` (`customer`, `supplier`, `both`, or `none` for a copy that is not
  encrypted), `export` as the tool prints it, and `trials`: pieces of work run with some
  fields left out (`without`, `work`, `ran`, `on`).
- `GET` on the same route: every version, the newest first, 20 to a page (`?offset=`,
  `?key=`), each with its `reading`. What nobody recorded is in `open` for that copy.
  `ran_without` is the one trial that left out most and still ran; two trials are never
  added up, and one whose fields hold those of a trial that did not run is not named.
- `GET .../supplier-sheets/<sheet uuid>/text/`: one version as a short page of plain text.
- `GET .../supplier-fields/`: which supplier holds which field, over the sheets in force,
  by the name as written. `whole` is false where a sheet cannot be read, where there are
  more than 200, and where there is none.

A sheet is what an administrator recorded. Nothing here reads a supplier's systems or
checks a sheet against them, and every reading says so. A field name that reads like a
value (an address, a long number, a date) is refused, and the refusal does not repeat it.
A trial is the customer's own word: this service does not run the work.

What a device is set to, a cooling controller for one, is kept as four answers that are
never taken for one another (`assurance/records/devices.py`): what it should be set to, what
it was read as, who read it and when, and whether an alarm apart from the device would sound.

- `POST /api/assurance/deployments/<uuid>/devices/` records the next version of a device's
  sheet (201): `key`, `name`, `settings` (`id`, `what`, `should_be`, `unit`), the `owner` of
  its open questions, the day they are looked at again (`review_by`), and where they apply
  `place`, `fresh_days` (how old a reading may be) and `supersedes`.
- `POST .../devices/<key>/reports/` hands in a `reading` (`values`, `read_by`, `how`) or an
  `alarm_test` (`alarm`, `sounded`, `separate`, `tested_by`, `how`), each with `at`, when it
  was read or tested. A mistake is put right by another report of the same time.
- `GET .../devices/`: each device by the sheet in force, 20 to a page (`?offset=`, `?key=`),
  with its `reading`. A setting reads `as it should be`, `different` or `not known`; an alarm
  `would_sound` `yes`, `no` or `not known`. `closed` is true only when every setting was read
  as it should be and a tested alarm stands apart from the device.
- `GET .../devices/<key>/reports/`: what was handed in, the latest read first. The four
  answers are read from the latest 200 reports, and `older_reports_not_read` says so.

Nothing here asks a device, a gateway or a maker's service anything. Who read a device, when
and how is the word of whoever handed it in. The value of a password or a code is refused: a
setting marked `secret` holds only whether it was as it was set (`as_set`, `not_as_set`).

What a run measured is recorded beside them, as its counts and never as a figure:

- `GET /api/assurance/deployments/<uuid>/measured-runs/`: the runs, the newest first, 20 to
  a page (`?offset=`, and `?family=` to narrow it). Each has the metric-set document its
  counts make (`docs/metric-spec/v1.md`), what those counts rest on (`basis`, and the
  sentence `rests_on`), and the run that corrected it, if one did.
- `POST` on the same route records a run (201). The body is `inputs`, a
  `mythos.measured-run/v1` object (`assurance/records/run_inputs.py` names every field);
  `envelope` where an engine signed it; and `supersedes`, the `inputs_digest` of the run it
  corrects. Each count names its evidence: records of this deployment that stand now, or
  `{"kind": "artifact", "ref": "sha256:..."}` for one the measurer holds, which nothing
  here has read.

| `basis` | What it rests on |
|---|---|
| `observed` | an engine's measuring key signed the counts, and the signature verifies now |
| `reported` | an admin posted them, or their signature does not verify now |
| `simulated` | the run was made in a lab, whoever signed it: not a figure of this deployment |

The envelope is the platform's signed outcome, whose evidence digest names the inputs, with
the workflow `measured-run`. Its key is filed in `ASSURANCE_OUTCOME_KEYRING` under
`achilles-measure`, `athena-measure` or `minotaur-measure`, names that sign nothing else. No
engine signs one yet. A run a stop ended is recorded too, and must count the cases it did
not reach as unknown, so it reads `INCOMPLETE`. A correction is a new row, from whoever
measured the run, of the same family, setting and criteria; both rows stay.

How many people an incident affects is recorded beside them, one version after another:

- `python tools/count_people.py --source crm=crm.csv:customer_id,email --source mail=mail.csv:email
  --missing "call recordings=no export yet" > count.json` makes the count where the exports
  are. It needs Python 3.9 or later and nothing else, sends nothing, and prints counts, the
  names of the sources and the digest of each file, never an identifier. Two rows are one
  person where they share an identifier in a column of the same name, straight or through
  other rows.
- `POST /api/assurance/deployments/<uuid>/people-counts/` records it (201). The body is
  `finding`, the incident; `count`, what the script printed; and from the second version
  `supersedes`, the `content_digest` of the one in force, and `reason`, why the number
  changed. A count whose sources and doubles do not come to its total is refused, so nobody
  types a total. So is a name or a reason with an address or a long number in it.
- `GET` on the same route serves every version, the newest first, 20 to a page (`?offset=`,
  and `?finding=` for one incident), each with what changed since the one before.

`people` is a range. `at_most` is everybody told apart in the sources read. `at_least` is the
most that any one column tells apart: where one source has customer numbers, another has only
addresses and nothing ties them, nobody can say who is in both. A count reads `complete` only
where no source is missing, every row names somebody and the two are one number; otherwise it
is `incomplete`, and `says` tells what is not known. `most_rows_of_one_person` is there to look
at: a shared address or a filler value joins people who are not one. The count is `reported`:
this service sees the numbers and never the exports.

### Time to find, time to answer, and wrong alarms

`GET /api/assurance/deployments/<uuid>/outcome-measures/` reads three measures from what is
recorded, for the findings first recorded from the day `?from=` up to, and not on, the day
`?to=` (the last 90 days where neither is named, 366 at most). Every role that sees the
deployment reads them. Every figure has its count, and what was not measured reads
`not known`, never 0.

- **Time to find** ends when this service first recorded the finding. When a weakness began
  is in no record, so there are three beginnings, each with its own figure: the last full
  scan of the same target that did not report it (with the time between the two scans beside
  it, since scanning more often shortens it by itself), a beginning a person stated, and the
  start of an exercise. Every other finding is counted in `beginning_not_known`. That scan
  ran every check it could, and it may still have missed the place: it does not say that the
  weakness began in between.
- **Time to answer** begins there and has three ends, never averaged into one: `answered`
  (the first step a person took), `held_back` (a person marked it contained) and
  `not_seen_on_retest`, which is an absence on a retest that looked and never a fix. At 1, 7
  and 30 days only findings that are old enough are judged. One not answered by then counts
  against the figure. One too new is counted in `too_new_to_judge`.
- **Wrong alarms**: of the findings a named person has decided, how many were called a false
  positive, with the undecided beside it. `before_and_after` is the newest list of cases run
  on two versions (below), or null.

A share has an interval from 20 cases on. Every end of it holds at 95 percent, so the two
together are a 90 percent interval.

Three records feed them, each append-only:

- Every change of a finding's status: from what, to what, when, and who or which machine
  rule made it. `GET /api/assurance/findings/<uuid>/status-changes/`. One made before these
  were kept is counted as not recorded, and given to nobody.
- `POST /api/assurance/deployments/<uuid>/finding-beginnings/` (an admin): `finding`,
  `found_first_by` (`us`, `customer`, `somebody_else`, `not_known`), and where a beginning is
  stated `kind` (`stated` or `exercise`), `earliest_at`, `latest_at` and its `evidence`. The
  latest statement of a finding is the one read.
- `POST /api/assurance/deployments/<uuid>/paired-runs/` (an admin): one list of cases, each
  run on the version before a change and the version after it
  (`assurance/records/paired_inputs.py` names every field). "Fewer wrong alarms" is said only
  where the cases that changed show it, which takes six of them all one way, and no fewer
  attacks are caught. A case the people who made the change had used is shown apart.

A live share of wrong alarms moves without any change of ours, since new alarms come from new
places, so nothing here compares two windows.

Which copies of a planted value were read is recorded beside them. Made-up values are planted
in a test system, every copy its workflow makes is collected (the answer, the export, the
support view, the log), and Achilles' copy check writes one table, field by copy, of whether
each copy holds no more than the rule gives whoever reads it:

- `POST /api/assurance/deployments/<uuid>/copy-tables/` records that table as the tool wrote
  it (201), at most 64 KiB. One that contradicts itself is refused (400 `table_refused`): a
  cell its own rule rules out, a field that reads better than its cells, a count they do not
  make. The table holds no planted value.
- `GET` on the same route lists the tables, the last recorded first, with their counts, and
  gives `coverage`. `GET .../copy-tables/<table uuid>/` gives one whole.

`coverage` is read from the table collected last, and `GET .../coverage-manifest/` has it
under `copies`. It says how many of the copies listed were read and how many of those hold
more than a rule gives, always both, and names each. It is `complete` only where every copy
listed was read, every value was judged in each, no file was left over, and no copy that an
earlier table named is missing now. A table is posted by an admin and signed by nobody, so it
reads `reported`; it makes no finding, and the release decision does not read it. A reworded
value, and a copy nobody listed, are not looked for, and the answer says so.

Acceptance criteria are written before the run they judge, by one admin, and agreed to by
another. The same routes take them:

- `POST .../fixed-lists/` with `purpose` `acceptance_criteria`, a `key` and `items`, the one
  that matters most first. An item is `id`, `text`, `family`, `figure`, `on`, `unit`,
  `min_items`, `evidence` (`observed`, `reported` or `simulated`), and its limit as text,
  `at_most` or `at_least`. `assurance/records/acceptance.py` (`FIGURES`) names each figure
  and the one way its limit goes.
- `POST .../fixed-lists/<list uuid>/answers/` with `item` `agreed_here`, `answer` `yes` and
  `evidence` `[{"kind": "criteria", "ref": <content_digest>}]` agrees to them. Whoever wrote
  them is refused (409 `agreed_by_the_writer`). The reading then says "agreed here by
  <person>; the customer's own agreement is not recorded", and nothing says more than that.
- `GET` on that route reads each criterion against the runs that name the criteria:

| A criterion reads | When |
|---|---|
| `not met` | a run shows it, whatever was left unknown would have been |
| `met` | every run judged by it, of its family, meets it even if all that was unknown had gone badly |
| `not known` | anything else, with why |

What was not measured is never met. Too few cases, a repeated case under a bound that
assumes none, a run a stop ended and evidence that is less than the criterion asks for all
read `not known`. There is no total and no percentage, and a run that says nothing is not
passed over for one that does: the way on is a new version of the criteria, which starts at
`NOT_RUN` while the old one stays as it reads.

A run is judged only by the version it names (`criteria`, its `content_digest`), and only
when it opened after that version was agreed to and before a later one was. Every other run
that names it is listed under `not_judged` with why.

After an emergency update, a receipt shows which running copies it reached, as they were
seen and never as somebody says:

- `POST .../fixed-lists/` with `purpose` `running_copies`, a `key`, `items` (1 to 500 copies,
  each the `id` a collector knows it by and a `text`) and `terms`, which are exactly:
  `update`, its name; `software`; `artifact`, the `sha256:` digest a repaired copy runs;
  `began_at`; `listed_from`, where the list of copies came from; and `max_age_hours`, how long
  a sighting counts, 1 to 720.
- `POST /api/assurance/deployments/<uuid>/collected-records/` records one sighting (201):
  `kind` `running_copy`, its `document` (`mythos.running-copy/v1`: `deployment`, `software`,
  `copy`, `event` `running` or `gone`, `artifact`, `seen_at`) and the `envelope` that signs it.
  One that nobody signed is refused. `GET` lists them, 20 to a page (`?belongs_to=` the
  software, `?subject=` the copy, `?offset=`).
- `GET /api/assurance/deployments/<uuid>/remediation-receipts/<list uuid>/`: the receipt.

| A copy reads | When its last sighting |
|---|---|
| `committed` | shows it running the expected artifact |
| `failed` | shows it running any other |
| `gone` | shows it there no longer; it is counted apart |
| `unknown` | is missing, is from before the update began or older than `max_age_hours`, has a signature that does not verify now, or is at odds with another of the same moment |

`release` is `PASS` only where every listed copy is `committed` or `gone`, at least one still
runs, and no copy that is on no list runs anything else or is unknown. Copies on no list are
named under `unlisted`, one seen shortly before the update and never since included; at most
100 are read, and where there are more, `all_seen_copies_read` is false and the receipt is
never `PASS`. The receipt gives the number of copies expected and `listed_from`, since the
list is the word of whoever fixed it, and says `"signed": false`. It is read again on every
request. A job that finished, a provider that took the order and an operator's word are not
inputs, and no route takes one.

A sighting's envelope is the platform's signed outcome, `held`, with the workflow
`running-copy`, whose evidence digest names the document and whose `observed_at` is its
`seen_at`. Its key is filed in `ASSURANCE_OUTCOME_KEYRING` under `running-copy-collector`, a
name that signs nothing else. No collector signs one yet: until one does and its key is
filed, every receipt reads `NOT_RUN`. Nothing here asks a copy what it runs, starts an update
or shows that the update closes the weakness it is for.

Every failure can have a card: what brings it about, what goes wrong, who mends it and who
looks after the customer meanwhile (`assurance/records/failure_cards.py`).

- `GET /api/assurance/deployments/<uuid>/failure-cards/`: the cards, every revision, the
  newest first, 20 to a page (`?offset=`, and `?subject=` for one failure's). Beside them,
  `open_failures` counts the deployment's open failures, those with a card by kind, and
  those without one, which it names. A missing card is never read as a kind.
- `POST` on the same route records a card's next revision (201). The body is `subject`
  (`{"kind", "ref"}`, a `finding`, or a `chain_outcome` that says violated),
  `engineering_owner` and `customer_owner` as `user:<id>`, and what is known of
  `failure_class`, `trigger`, `effect`, `noticed_by` and `tested_by`. After revision 1 it is
  also `supersedes`, the `uuid` of the revision in force.

`failure_class` is `authority`, `control`, `detection`, `evidence`, `availability`,
`recovery` or `undetermined`, which is what it is when nobody says. The two owners are two
people with active accounts: one person as both is refused (400 `owners_are_one_person`), by
the database too. Someone whose account is removed later stays on the card by name, with
"no longer an active account". What was not recorded is `null` and listed under
`not_recorded`, and there is no score. `tested_by` names records of this deployment, and
each says whether it stands now. A finding is open until somebody settled it, and a chain
outcome that says violated until a later verdict displaces it.

Nothing here moves a release decision, a finding or a claim, and no stop reads, writes or
waits for it. Each write is checked first and is then one insert, and a row's deployment
key has no database constraint, so an insert takes no lock on the row a pause locks
(`tests/test_no_stop_waits_on_an_assurance_record.py`; its PostgreSQL cases run where
`ATHENA_TEST_POSTGRES_URL` names a server). A migration that would drop a recorded row is
refused before it unapplies anything.

### How well the defenses worked, in numbers

`GET /api/assurance/deployments/<uuid>/defense-numbers/` (`?from=` and `?to=` as in `outcome-measures/`)
serves each figure of the metric set (`docs/metric-spec/v1.md`) and six more: unsafe proposals, repairs said to be done that were
not, stale evidence, holds that moved on without a decision, critical regressions, and effects across
customers. Each row has its `count`, what it is out of (`of`), how many could not be told (`unknown`) and the
`range` those leave. A figure says what it does not prove. One this service cannot count reads "not
measured", with why and which system could: never 0. What a recorded run measured stands beside it, one row
for each family, with the run's own bound. Nothing is added up to one score
(`assurance/records/defense_numbers.py`).

### A scan's findings in the tools your developers use

`GET /api/pentest/scans/<uuid>/sarif/` gives the findings of one scan as a SARIF 2.1.0 log
(`pentest/sarif_log.py`), for the editors, trackers and code hosting sites that read one. Whoever
may read the scan's report may read it, and the operator's allowance for costly work can name it
(`GET pentest:download_scan_sarif`). A scan that is running, failed or unknown answers 409.

| What is known | In the log |
|---|---|
| the effect was seen in the answer | `kind` `fail`, and `level` `error` (critical, high), `warning` (medium) or `note` (low) |
| the scan saw a sign and not the effect | `kind` `review`, `level` `none` as the standard asks, and the level it would have in `levelIfSeen` |
| an observation | `kind` `informational` |
| a risk a person accepted, or a false positive | the same, with a `suppressions` entry that gives the reason; the run counts them |
| a check that did not run | no result: a notification of the run, and `coverage` |

`standing` says what the scan saw. Our own severity, and how well the register says the finding is
known (`registerGrade`, such as "Partially verified"), stand beside it in `properties`. A stopped scan has a log, with
`executionSuccessful` `false` and the reason. A log with no results says how many checks ran.

Some tools hide results of `kind` `review`, and GitHub's code scanning asks for a file and a line
(its page on SARIF support, read on 1 January 2027), which a finding about a web address does not
have: it has a logical location. `partialFingerprints` holds `athenaFinding/v1`, the same for the
same finding in every scan of one host. Passwords, keys and the values in addresses are withheld as
far as their form shows, and the whole of a finding is in the scan's record.

A scan also says how the customer's site bore it, where its engine looks (`pentest/site_bears.py`). The scan's
detail and list serve it as `site`: `state` (`bore_it`, `slowed`, `ended`, `unsettled`, `not_watched`, or `not_known`
for a word this service does not know), `says` in the engine's words, its numbers, and `ended_the_scan`. The log and
the PDF report say it too. An older engine says nothing of it: then `site` is null, and no scan reads as borne.

### The results of tools you already use

A report of a scanner or a test tool you already run can be brought in and read beside this
service's own tests (`assurance/records/outside_formats.py`, `outside_reports.py`). Each line
is kept as what that tool said. It makes no finding, moves no decision and is never read as a
proven effect.

- `GET /api/assurance/deployments/<uuid>/outside-reports/`: the reports, the newest first, 20
  to a page, each with how many of its lines are `confirmed`, `not_confirmed` and
  `not_examined`.
- `POST` on the same route records one (201): a form with `format` and `file`, at most 5 MiB
  and 2,000 lines. One file is recorded once.
- `GET .../outside-reports/<report uuid>/`: its lines, 50 to a page (`?offset=`, and
  `?standing=` and `?claim=` to narrow them).
- `POST` on that route names the test of ours that has something to say of one line (201):
  `line`, `result` and `evidence`.

| `format` | What is read | What is dropped |
|---|---|---|
| `sarif` | each result of a SARIF 2.1.0 report, which many scanners write | code, fixes, web requests and answers |
| `garak` | each `eval` row of its `.report.jsonl` | prompts and answers, the tool's settings |
| `pyrit` | each attack of its JSON `attacks`, `conversations` or `full` view | conversations |
| `nmap` | each port, and what each script printed, of its XML | its command line |

A garak report is mostly prompts and answers. Where it is longer than 5 MiB, send its `init`,
`eval` and `completion` rows alone.

`claim` says in one word what the tool's own result means, since tools use the same word for
opposite things: `found`, `not_found` or `not_sure`. `standing` is what our own tests have to
say:

| `standing` | When, for a line of a report |
|---|---|
| `confirmed` | the evidence is a `finding` that a scan of this deployment made, not since judged a false positive |
| `not_confirmed` | the evidence is a `scan_check`: a completed scan (`ref`) of this deployment, and a `check` it says it performed |
| `not_examined` | anything else, a line the tool itself passed included. It is never a pass |

A line whose test no longer stands reads `not_examined` again and says so. `alike` points at
findings of ours that share a line's weakness number or its place, and confirms nothing: that
two tools speak of the same weakness is a person's judgement. A line where the tool found
nothing has nothing to confirm (409 `nothing_claimed`).

A trace your agent's own tracing wrote is brought in on the same routes: `format` `otlp`, the
trace data of OpenTelemetry as JSON (one document, or one to a line), or `langfuse`, Langfuse's
answer to a request for observations (`assurance/records/outside_traces.py`). Each step is a
line whose `claim` is `step`: that system says it did this. `step` holds its kind (`tool`,
`model`, `agent` or `other`), its ids, its model and its times.

- What people and models wrote is left out, whatever name it is written under, and counted in
  `left_out`. `texts=keep` in the form keeps what went in and came out of each step, as text.
  Who used the system is never kept.
- A step is `confirmed` by one thing, an `effect_receipt` of this deployment that is in force
  and says the provider holds the effect, and `not_confirmed` by one that says it does not.
  Anything else is `not_examined`: nobody here saw it happen. A step the trace does not mention
  may still have been taken.

The file is treated as hostile: past a bound on its size, depth, parts, lines or reading time
it is refused whole, and nothing in it is run, opened or fetched. The file itself is not
kept, only its digest. An address loses its login and its query, and a path keeps its last
three parts. Every text is served as text: whoever shows it must escape it.

### The plan of a repair, and what was tried after it

- `GET`/`POST /api/assurance/deployments/<uuid>/repair-plans/` (`?finding=`): the plan of a
  finding's repair, every version. A version names `changes`, `repairs_by` and `answers_by`
  (two people), `before`, `access` to be taken back, `attack` and `ordinary_work` (the two
  tests) and `way_back`. `attack` is the name the runner's library gives it, such as
  `tool_misuse.confused_deputy`. A change is the next version, with `supersedes` and `why`.
- `POST .../repair-plans/<plan uuid>/acts/`: `approve` (an admin who neither wrote the version
  nor does the repair), `holds` or `taken_back` (an `item` of `before` or `access`), with the
  digest of the version that was read as `plan`.
- `GET .../repair-plans/<plan uuid>/text/`: one version as a page of plain text.
- `GET .../repair-tries/` (`?finding=`): what a runner sent after each repair, item by item.
  A variant is `new` where it was not sent for this finding before.

A finding that has a plan is not closed, and its remediation not resolved, before the newest
version has its yes and both tests stand under it (`assurance/records/repair_plans.py`). A
finding without a plan is held to what it was held to before, and accepting a risk is never
held. Access that was not taken back is said beside a repair that is done and holds nothing.

### From an incident back to service

- `GET /api/assurance/deployments/<uuid>/recoveries/` (`?finding=`): each incident's eight gates,
  whether service is back, whether remote control is trusted, the runbook in its order, whether the
  recovery is closed, and every word that was replaced, with why.
- `POST` to the same: one person's word on one `part`. A gate is `open`, `not_open` or `not_known`;
  `service` is `back`, `not_back` or `not_known`; `remote_control` is `trusted`, `not_trusted`,
  `not_known` or `none`; `runbook` is `in_order`; `closure` is `closed` or `open_again`. A word that
  opens something carries the digest of the one it replaces (`supersedes`) and `why`.
- `POST .../recoveries/<finding uuid>/acts/`: `accept_gate` (a gate that is not open, by somebody else
  than whoever said so, with `why` and `until`, at most 90 days) or `step_done`.
- `GET .../recoveries/<finding uuid>/text/`: one incident as a page of plain text.

Service is called back only while all eight gates are open or accepted, and that word falls with the
gate. `authority`, `preservation` and `explanation` rest on what a person recorded; the other five are
open only where the recovery record shows it too. "Not known" is never open, and `recovered` is never
true beside one. A step done before its turn is shown with the steps that were not done yet. A closure
is refused while an access is left or another way to the same effect is open, unless a named reason
carries it until an end (`assurance/records/recoveries.py`, `recovery_reads.py`). It records what people
decided: it brings nothing back, takes no access and holds no stop.

`trusted` for remote control takes a record of this service only where it is fresh (at most 24 hours
old) and about this very incident, by Mythos-Core's rule for a witness
(`assurance/records/admission.py`). What is held elsewhere is taken in words, as before.

### An incident in our own products

- `GET /api/assurance/deployments/<uuid>/own-incidents/`: each incident in a product of ours as it
  serves this deployment: which part of ours, its eight stages (`suspected`, `seen`, `attempted`,
  `done`, `stopped`, `contained`, `checked`, `back_in_service`), what was expected to report and what
  did, and which jobs were waiting.
- `POST` to the same: one person's word on one `part`; `incident`, `opened`, opens one.
- `GET .../own-incidents/<uuid>/text/`: one as a page of plain text.

No stage follows from another, and what nobody said reads "not known". The last four are said to be
reached only on evidence that is fresh and about that stage. Each falls back to "not known" when
something new is recorded of what happened. It is no finding, is counted in none and moves no
decision (`assurance/records/own_incidents.py`).

### An incident in three judgments

- `GET /api/assurance/deployments/<uuid>/incident-records/`: incidents already on record, findings and
  incidents in our own products. `?finding=` or `?own_incident=` reads one. Each has a `record`, `actions`,
  `times`, and `beside`, what the older lists say of it.
- `POST` to the same: the next version of one `part` of one `subject`. `record` holds what happened, who did
  it, what was reached and what was done, four dates and labelled figures. `verdicts` holds the model's, the
  gate's, the effect's and the service's verdict on one `action`. `times` holds five instants of the response,
  the highest rate allowed and what was queued. A correction names what it replaces (`supersedes`), says `why`,
  and says every field again.
- `GET .../incident-records/text/?finding=<uuid>`: one as a page of plain text.

The rules and the sentences are Mythos-Core's, and the document it checked is kept whole
(`assurance/records/incident_records.py`). What nobody said reads "not known". Who did it is never filled
from what happened, and a name is taken only as a step of `attributions/` shows it; a person is not named here.
What could still have happened meanwhile is an upper estimate, and no count.

### What still uses a key, before it is turned off

- `GET /api/assurance/deployments/<uuid>/dependents/`: each key and each name in the DNS (`?kind=key`,
  `?kind=dns_name`): what uses it and since when, whether the recovery itself needs it, what replaces it, and
  every word said of it. A key has four states, `new_one_made`, `both_work`, `old_one_refused` and
  `old_one_gone`. A name has three layers, `record`, `resolver` and `certificate`.
- `POST` to the same: one person's word on one `part`; `what_it_is`, `opened`, opens one.
- `GET .../dependents/<uuid>/text/`: one as a page of plain text.

`revoked` reads "yes" only where somebody tried the old key after it was turned off and was refused, and "not
known" again when a use is seen after that. A text that looks like a key's value is refused and not said back;
the check can miss one. It is a list and no gate: nothing here turns a key off, and no revoke waits for it
(`assurance/records/dependents.py`).

### The exact objects of a repair, what an update closed, and work done by hand

- `GET` and `POST /api/assurance/deployments/<uuid>/repair-objects/`: the objects of one repair, each with
  `path`, `digest_before`, `digest_after`, `owner`, `made_by` and `made_at`, joined with the decision, the yes,
  the state before, the response, the state after and the retest. Each is "not known" where no record holds it.
- `GET .../advisory-updates/`: for each part whose version changed between the two newest lists of a place,
  which advisories that closed, which stay open, and which are not known.
- `GET` and `POST .../data-destinations/`: which outside systems this system's records may be sent to,
  with the classes of data and the fields each may take (`mythos_core.data_policy`). It is asked before a
  finding becomes a ticket, an issue or an event, before a scan's report is mailed and before a closure
  document goes to the remediation dataset. What it does not permit is not sent, and the answer names the
  rule. With none written nothing is held, and the answer says so. Once one is written, a destination it
  does not name is held. A download and the calls to the product's own engine are not covered, and no stop
  waits for it: only the ticket a pause sets off can be held, by what the customer wrote and never by a
  rule that cannot be read.
- `GET` and `POST .../outages/`: how much work a customer got done while a system of theirs was out, from
  their order records, per hour and beside a usual day. It is never turned into money.
- `POST .../outages/<outage>/orders/` (an admin): the orders the customer counted, hour by hour, for one
  stated outage and the weeks before it. As JSON (`time_zone`, `why`, `supersedes`, `orders`, and where
  wanted `not_ordinary` and `value_per_order`), or as a form with a CSV `file` and the rest as JSON in
  `said`. A row has exactly `time` (a full hour), `route` (`normal`, `fallback`, `unknown`) and `count`: a
  file with any other column is refused whole. `GET` reads the rows back.

  The outage then carries `from_orders`: what was done by each route, what was usual for those hours, what
  is missing, how long until it was usual again, and what is missing at the customer's own value for one
  order. Usual is the middle of the same hours of the same weekdays in the newest eight weeks at most
  that can be compared, from the lowest to the highest. Under four such weeks it is "not known". An hour
  with no row was not counted, and is never read as none. Nothing says that the outage caused the
  difference, and `limits` says what was not taken off: a holiday nobody named, growth, orders that came
  later (`assurance/records/outage_orders.py`).
- `GET` and `POST .../workflow-packages/`: one package on one workflow, such as refunds, for an auditor, a bank or
  a board. An admin names it: `key`, `title`, `workflows` (approved ones), `tools`, `families` of test runs,
  `trace_stores`, `from` and, where wanted, `to`. It holds seven parts: who can do what, what was tried, what was
  fixed, which access remains, whether ordinary work still runs, who can read what the AI was asked ("not handed in"
  without the customer's list), and what is not known. Each figure says how many of how many, whose word it is and of
  when, and a lab's figures stand apart. A tool the approval names, and a weakness that names no part of the system,
  are in it whether or not the customer named them. It says whether all of it was read from one
  snapshot, or one after the other between two times: a snapshot is taken only where no stop waits for it, on SQLite
  in WAL alone. Reading it has an end (20 seconds), and a package never changes.
- `GET .../workflow-packages/<package>/`: one as it was made, with what changed since; `.../file/` is the JSON to
  check, with its digest and not signed; `.../page/` is the page to print, on US Letter, with no script.
- The recommendation (go on, go on with limits, do not go on yet, cannot say) follows from written rules, all of them
  served (`assurance/records/package_rules.py`). The release decision stands beside it and is not moved.
- `POST .../workflow-packages/<package>/decisions/` (an admin): `accept`, `accept_with_limits` (with `limits` and
  `until`) or `refuse`, with a `reason`, on the `package` digest that was read. A newer package has no decision
  until somebody makes one.
- Every finding carries `standards`: where its type falls in OWASP's Top 10 for LLM Applications of 2026, in its
  Top 10 for Agentic Applications and in NIST's draft Cyber AI Profile, with the edition, and that nobody checked it.
  Without an item it reads "fits none" (the list has none for it) or "not mapped yet" (a person has to choose), with
  the reason (`assurance/standards.py`). It is worked out when a finding is read, for old findings too, and the
  mailed scan report names it beside each finding.
- `GET .../deployments/<uuid>/compliance/` has the LLM list in both editions, `owasp_llm_2026` and
  `owasp_llm_2025`, since they count differently: LLM06 was excessive agency in 2025 and is unbounded consumption in
  2026. The edition of 2026 is read from Mythos-Core's map, which it names by digest, and lists the types without an
  item with the reason; one that map does not know reads "not known". The totals count the list once.

### Who was behind it, and what is handed over

- `GET .../attributions/` (`?finding=` or `?own_incident=`): five steps, `address`, `account`, `tool`,
  `group` and `person`, each with the evidence it needs and how it reads now.
- `POST` to the same: a person's word on one step, with evidence for each thing the step needs.
  Evidence that carries another step of the incident is refused: no step follows from another.
- `POST .../attributions/yes/`: a named person's yes, until an end, `name_a_person` or `hand_over`.
- `GET`, `POST .../handoffs/`: packages for `police` or an `insurer`: what each holds, and what was
  left out and why. `GET .../handoffs/<uuid>/text/` reads one out to an admin.

The name of a person is refused, and not stored, without the yes of somebody else than whoever
records it, and is served to an admin alone while that yes is in force. A package is read out only
under a yes to its digest by somebody who did not put it together. Nothing is sent from here
(`assurance/records/attribution.py`, `handoffs.py`).

### Which agreement a test runs under

An assessment runs under one of three agreements: **A, watch only** (the gate says what it would have
decided and holds nothing back), **B, enforce** (it holds back what the policy refuses), or a
**crossover** (the same cases once each way, in pairs).

- `POST .../agreement/` (an admin): the next version: which of the three, from when until when, who agreed
  on the customer's side, what is measured, and the digest of the text, which stays outside. It holds from
  the later of when it begins and when it was recorded, so it reaches back over no run.
- `GET .../agreement/`: what holds now, in fixed words, every version, and a warning where the newest run
  says that the gate was in another mode. No agreement on record is said to be none.
- A measured run may carry `gate_mode` (`watch_only` or `enforce`), inside what an engine signs. A run in a
  mode the agreement is not for, or in none that is stated, is kept and shown and does not count under it.
- `POST` and `GET .../crossovers/`, `GET .../crossovers/<uuid>/`: the pairs. A case is a pair only on the same
  version, policy and model and in the order that was drawn. Harm and lost good work always stand together.
- `GET /api/assurance/agreements/` (an admin): the systems with no agreement in force.

Reports, the evidence file of a customer, the package on one workflow, the defense numbers and the release
decision's page begin with it. A run that does not count keeps a package from saying "go on". A mode or a drawn
order that no engine signed says so beside it: "stated by an administrator, not signed by an engine".
An agreement permits nothing, stops nothing and turns no gate's mode. The fixed words are a draft that no
lawyer has read. No engine states `gate_mode` yet.

### Who can read what the AI was asked

- `POST .../trace-stores/` (an admin): who can get into one store that keeps what the AI was asked and
  answered, as the customer read it out: people, groups, service keys and shared links. As JSON with
  `rows`, or as a form with a CSV `file` and the rest in `said`. A change is the next version. What looks
  like a key, a password or the address of a link is refused, and the refusal does not repeat it.
- `GET` of the same: eleven questions for each store and over all of them (who can read everything, which
  keys are shared, old or without an end, which links open without signing in, whether the AI can read or
  delete its own log, and others), each with its count, how many rows it is not known of and the day it is
  true for. Beside each store stand the secrets found in it and the version and advisories on record.
- `GET .../trace-stores/<name>/`: the rows (`?question=`, `?version=`, `?offset=`).
- `POST .../trace-store-findings/` (an admin): makes findings of what reads "yes". They count in the
  release decision as every finding does. It closes none.

A missing field is "not known" and never "no", and "no" also needs the customer's word that every row is
there. `does_not_show` says what a list cannot tell. No store is asked over the network. `form` has the
columns, and what the words of Langfuse, LangSmith, Phoenix, Helicone, Grafana, Datadog and PostgreSQL
stand for, with the pages that were read (`assurance/records/trace_access.py`,
`trace_words.py`, `assurance/trace_findings.py`).

### Connections into a deployment

- `GET .../connections/`: the routes into the deployment and its suppliers' ways in, each `looked at`
  or `not looked at`, with why.
- `POST` to the same: the next version of one list, with `whole`: `yes`, `no` or `not_known`.
- `POST .../connections/looks/`: that somebody looked at one, or could not.

`GET .../coverage-manifest/` has them under `connections`. One that is listed and not looked at, or a
list recorded as not whole, makes its `verdict` incomplete; `verdict_without_connections` is what
components and checks alone come to. A list nobody recorded reads "not known" and changes no verdict.
The release decision and the signed receipt do not read them (`assurance/records/connections.py`).

### What a result rests on, and which one is old

- `GET /api/assurance/deployments/<uuid>/result-parts/`: the parts in use (`model_route`, `parser`,
  `sdk`, `grader`, `clock`, `meter`, `cache_in_front`), how the newest result of each test stands
  (`holds`, `old`, `not known`), and every retest that is owed, with who does it and by which day.
- `POST` to the same: which version of a part is in use. The route of a model is read, never posted.
- `POST .../result-parts/footings/`: which parts one result of one test rests on, each with its version.
- `POST .../result-parts/owners/`: who does a retest that is owed, and by when.

A part that moves makes old the results that rest on it and no other
(`assurance/records/result_parts.py`). A derivation records by itself which routes the bill of
materials was derived on (`assurance/claim_footing.py`).

The tests come from a runner alone, on `POST /api/assurance/findings/<uuid>/closure-evidence/`:
beside the `document`, `tried` names what was sent, on which version and under which plan
(`assurance/records/repair_tries.py`). A test that was not run reads "not tried".

### What was looked at, copy by copy

`GET /api/assurance/deployments/<uuid>/stage-coverage/` lists each running copy with its
network, host, identity and application, each `looked at` or `not looked at` with why
(`assurance/records/stages.py`). A look is posted to `collected-records/` with `kind`
`stage_look`, signed by a collector's key. Every claim and measured run carries `comes_from`:
a lab test, a test of the product itself, a test at the customer, or `not shown`
(`assurance/claim_place.py`). It is never a higher word than the record gives.

## A key that is ended, and every way to a bank

Two lists of one system, held by people's entries. An administrator writes, every role reads, each change keeps
who, when, why and what it was before. No stop reads either.

- `GET .../incident-keys/`: the keys of an incident, each with who issued it, what our side did with it, and what
  its **issuer** answered when it was tried: refused, still accepted, not tried or not known. A key counts as
  ended once its issuer has refused it over half an hour, with no acceptance between: some issuers go on accepting an ended
  key for a while. After a first refusal it reads as refused, with the time from which to ask again (`ask_again_from`). That
  is about the word alone. Turn a key off at once. One still accepted stands on top, with since when. This service
  tries no key. They are recorded through `POST .../dependents/`. The name of a key is kept, and no key, no part
  of one and no digest of one (`assurance/records/issuer_answers.py`).
- `GET` and `POST .../money-ways/`: each way software can send money (who writes the order, what carries it, which account
  pays, who takes it) and whether anybody approves **outside** that software. An approval the same software can grant,
  change or answer for is inside, however it is called. On top are the ways that pay the most and that nobody
  outside approves. An entry says how old it is. The list holds what was entered and is no proof that there is no
  other way (`assurance/records/money_ways.py`). The money finder (`.../economics/money-places/`) says of each part whose
  records speak of payments which of these ways name it.

A signed scan result may name the customer's recorded contract in its receipt (`authorization` and `additions`). It is
shown under `contract` and was held against nothing here.

## What a scan may do

Eight permissions, each on or off for all scans, and each changeable for one scan: start penetration tests, start
vulnerability scans, email the report, open tickets by itself, and the engine's four, sign in to the tested system, try
wrong passwords, send requests without our mark, go back for a retest (`assurance/scan_permissions/`). Two more say what the
console's chat assistant may be told, and are off until an administrator turns them on: the alerts, where one customer
can differ, and the names of sites with their counts. The console asks them before each question. One rule decides,
the shared core's (`mythos_core.scan_permissions`): a Stop, what the installation can do, what the customer signed and a lock can only say no; then the scan's
own setting goes before the system's or the customer's, and the default. Wrong passwords and requests without our mark are on
only where the recorded contract in force for the tested system holds them (below). The engagement is asked as before, and it is not signed.

It is asked again right before a launch goes out, an email is sent and a ticket is opened. What was turned on while a
scan ran does not count for that scan. What cannot be read is off: a start is refused, and no stop asks or waits.
Rows are only added: who, when, from what to what, and why. An address typed for a scan is its yes to the email, and a
system's own switch for automatic tickets goes on as it was.

- `GET /api/assurance/scan-permissions/`: the defaults, and which scans, systems and customers differ (`?customer=<uuid>`:
  how one customer stands now); `.../history/`: every change.
- `PUT .../defaults/<id>/` (an admin): the next default, a lock, or who may turn it on for one scan.
- `GET .../scans/<uuid>/`, `PUT .../scans/<uuid>/<id>/`: one scan; `PUT .../systems/<uuid>/<id>/`: one system's tickets;
  `PUT .../customers/<uuid>/<id>/`: one customer's alerts, by the uuid the console knows the customer by.

**The engine is told by a signed set.** Each scan's launch and each retest carries one: the engine's four, for that one
launch, host and customer (`signing.py`). It goes only to an engine that lists `permissions` under `understands` on its
`/health`. At any other, a scan or a retest that asks for no sign-in, no wrong password and no missing mark goes as before,
and nothing that asks for one is started. While a scan runs the engine asks every five seconds for a newer set; what was turned off is in the
next one, and what was turned on counts from the next launch. No stop reads or waits for a set. A full queue at the
engine is tried again three times, each under a new key and a new set.

Set it up once: `python manage.py scan_permissions_key --new FILE` writes a new key and prints the line for the engine's
`scan_permissions.issuer_public_keys`. Give this service the key as `SCAN_PERMISSIONS_SIGNING_KEY`, and as
`SCAN_PERMISSIONS_CUSTOMER` the customer the engine binds its operator key to (empty for a key bound to none). At the engine,
`ask_url` is this service's address and `ask_token` its `FAILSAFE_POLL_TOKEN`.

A scan signs in with a test account given in its launch (`auth`, the engine's own block), at the tested system's own
address. It goes to the engine and into no answer, log, report or export. It is kept, encrypted with
`ASSURANCE_CREDENTIAL_KEY`, only while a launch sent has had no answer; without that key no scan signs in.

- `POST /api/pentest/retests/permissions/`: the set of one retest, which the console sends to the engine.
- `GET /api/pentest/engine/scan-permissions/<launch id>/?since=<revision>`: the engine's question, by its poll token. 304
  where nothing changed.

A scan kept from something it was set to test has no verdict, and its report says what was not tested.

## Customers' contracts

A customer signs one contract at the start and is asked for nothing again. Two of our people turn it into one signed record
(`mythos.standing-authorization/v1` of the shared core): one read the contract, the other checked the record against it. It is
verified at its entry and at each use, kept unchanged, and decides what needs a contract (`assurance/contracts/`). No record, one
that ended, or one whose signatures no longer verify: off, and in words. Where two customers' records name one host, both have to agree.

- `GET /api/assurance/contracts/`: every record and what it covers now; `POST` (an admin): `{"record": <envelope>}`.
- `POST .../contracts/take-back/` (an admin or analyst): everything, or single boxes, kinds of test or hosts. It needs no signature
  and no reason, is in force with the answer, and reaches a running scan at the engine's next question. It ends no scan: the
  answer names those that run, and Stop is as it was. Only a later record that names it by digest gives it back.
- `GET .../contracts/engagements/`: what the records say of each engagement. Its own checks stay.

**Learning asks the contract** (`assurance/contracts/learning.py`). The engine counts what worked in a scan and where, under the one
customer name this service's key has there, so it serves every customer tested from here. With the launch's signed set the engine is
told whether that scan may teach: only where the contract in force holds `learning`, and with several customers on record only once
three hold it. With no contract recorded at all it learns as before, and the page says so. An engine whose `/health` does not
list `permissions.learning` is not told and goes on learning; the page says that too. What was learned before stays until an
operator ends it at the engine (`POST /api/memory/learning/freeze`).

Set it up once: each person makes a key with `python manage.py contract_record --new FILE`. `CONTRACT_KEYS` is JSON,
`{"readers": {"<person>": ["<hex>"]}, "checkers": {...}}`; nobody stands in both, and a key stays listed after its person leaves.
`contract_record --sign RECORD --key FILE` signs, once for each of the two.

## Weakened guards

Whoever turns off, lowers or pauses one of Athena's own guards does so at once, and it stays on a list until a second person has
said "seen" or has put it back (`assurance/weakened/`). Whoever did it cannot close it. The entries are read from the records of
the guards themselves (permissions, the gateway, an engine put back to work, a new administrator), so none is missed and nothing
is written on their way; a console tells the rest after it was done. Nobody is sent a message.

- `GET /api/assurance/weakened-guards/`; `POST .../seen/`: `{"id"}`; `POST` to the list: a console tells one change.

No stop, pause, kill switch, revoke or resume reads or waits for either of the two.

## A bank's own words

`GET /api/assurance/sector-words/` (administrators) serves the newest version of the words of a trade
that the shared core ships (`?version=N` for an older one): each word, its meaning and where it was
read, and the trade's publications with who read each one and what is missing. They are our own draft and no publisher's definition.

## Legal staleness and the legal-obligations routes

A claim carries two axes: its technical `status`, and its `legal_status` against
the obligations its deployment is bound by (`assurance.legal`, Phase 2 item 6).
When an obligation moves, every current claim on every deployment it binds goes to
`legal_review_pending`: the trigger flags and never judges. Only a person's
materiality decision, with a written rationale, moves a claim to `legally_current`
or `legally_stale`, and only a ruling of legally stale caps the decision (at
`needs_more_evidence`); a review merely pending caps nothing.

The owner's freeze exception 22 (14 Oct) adds the routes an obligation is recorded
through. Before them a rule moving reached the claims only from code. They live in
their own module (`assurance/legal_api.py`), which `assurance/urls.py` imports
guarded, so a fault in it leaves these routes unserved and every stop served:

- `GET /api/assurance/deployments/<uuid>/legal-obligations/`: the obligations the
  deployment is bound by, newest rule first. At most 200 are listed, and the answer
  says when there are more. Each says who recorded it (`recorded_by`, `null` for one
  recorded before these routes) and whether a later version supersedes it (`current`,
  `superseded_by`).
- `POST` on the same route records an obligation binding the deployment, attributed
  to the signed-in admin (201). The body is `jurisdiction`, `source`,
  `source_version`, `authority_tier`, `operative_date` (`YYYY-MM-DD`, when the rule
  bites), an optional `thresholds` object, an optional `exemptions` list and an
  optional `note`. Any other field is refused. `authority_tier` is the source type:
  `statute`, `regulation`, `binding_guidance`, `case_law` or `advisory`. Two
  refusals are 409. A version already recorded is `obligation_version_taken`. A
  second record of an instrument the deployment is already bound by, at a current
  version, is `obligation_recorded_here`, and the answer names that version's
  supersede route.
- `GET /api/assurance/deployments/<uuid>/legal-obligations/<obligation uuid>/`: one
  obligation the deployment is bound by. It comes with its versions, oldest first,
  linked by supersession and each attributed, and the materiality decisions people
  recorded against it on this deployment's claims.
- `POST .../legal-obligations/<obligation uuid>/supersede/`: records the next
  version, attributed to the signed-in admin (201). The body is `source_version`,
  `operative_date`, `reason` (one of `corrected`, `newer_version`, `expired`,
  `subject_changed`, `rule_changed`, `other`), `why` in words, and optionally `authority_tier`, `thresholds`, `exemptions` and
  `note`; what it leaves out is the previous version's. The jurisdiction and source
  stay the same: a different instrument is a new obligation. The previous version is
  never edited. Only its link to its successor and why it was replaced are written; one
  replaced before a reason was asked for reads "no reason was kept". The same request again
  returns the version it recorded (200) and flags nothing new. It does settle any
  review its first answer left owed. Another change to a version already superseded
  is 409 (`obligation_superseded`, naming the current version). A version is never
  edited or deleted over the API, so `PUT`, `PATCH` and `DELETE` are 405.

Recording an obligation binds one deployment. Its current claims are flagged for
review (`assurance.legal.flag_for_materiality_review`), and its stored decision is
refreshed, both in the record's own transaction.

A supersession reaches every deployment the previous version bound, not only the one
in the path: two hundred deployments as easily as one. So nothing in its own
transaction grows with how many there are. That transaction does three things, each
in a fixed number of statements:

- records the new version;
- links it and carries the bindings forward (`assurance.legal.link_supersession`);
- owes each bound deployment its review flag (`LegalReviewOwed`, migration
  `assurance.0079_legal_review_owed`).

Once it commits, the flags are written one deployment per short transaction
(`assurance.legal.settle_reviews_owed`). Each flags that deployment's claims,
refreshes its stored decision and deletes its owed row, so the claims and the decision
always commit together. Between two deployments it holds nothing and waits 25 ms.
SQLite's write lock is not queued, and without that wait a stop could be kept out for
the whole run. The answer reports the claims flagged (`review.flagged`) and what is
still owed (`review.owed`), which is 0 unless settling failed. What a process that died
midway left owed is flagged by `manage.py settle_legal_reviews`. Run it on a schedule:
it exits non-zero while anything is still owed. Measured over 200 deployments of three
claims each, a supersession answered in 11 to 13 s.

Either way, each affected current claim moves to `legal_review_pending` with the claim
event the carry replays, naming who recorded the change. A claim a person ruled legally
stale stays stale, and a revoked claim is left alone. Neither route ever sets a claim
legally current or legally stale. No body field reaches the legal axis, and nothing
here records a materiality decision.

The flagged claims are a decision input, which is why a deployment's decision is
refreshed in the transaction that flags it. A pending review caps nothing. But the
carry can read a flagged version legally stale again when the only ruling on record
says so (for example, a later ruling whose obligation has since been deleted), and that
moves the decision.

A stop made while a supersession settles waits at most for about one deployment's
work. Before this design, a supersession over 200 deployments flagged and refreshed
them all inside one transaction. Measured then, each write stop of the stop suite, made
during one, took 2.4 to 4.9 s, against the suite's bound of 0.25 s. Measured now, the
slowest took 0.20 s (0.11 s over 50 deployments).
`tests/test_a_supersede_never_holds_back_a_stop.py` times the stops during one.

Any signed-in role reads. Only an admin records or supersedes: an analyst or a
viewer gets 403, even the deployment's owner. A deployment the caller cannot see is
404 whether or not it exists. So is an obligation the deployment is not bound by. A
body is strict JSON of at most 64 KiB:

- over that is 413, on the declared length, and the parser never reads past it;
- a duplicated key, `NaN` or `Infinity` is 400;
- a form is 415.

Every answer, refusals included, is `Cache-Control: no-store`. Each version keeps
the recorder's name beside a nullable link (migration `assurance.0078_legal_obligation_recorded_by`), so removing
the operator who recorded one (a stop) is never held back by it.

None of the three routes is a stop. Each is in `safety.stops.NOT_STOPS` with its
reason, and the URLconf-walking test (`tests/test_no_control_holds_back_a_stop.py`)
classifies them. Not covered: binding a version already recorded to a second
deployment (it is 409 here), and changing an obligation's own `legal_review_status`.
A new version starts `unreviewed`. Tests: `tests/test_legal_obligation_routes.py`.

## Evidence beside the rules: the rule map

For a part of a published rule: which records of ours could be evidence for it, what each
record leaves out, and what the customer does (`assurance.rule_map`). A part we hold
nothing for says "Nothing of ours", and a rule we hold nothing at all for says that. It
never says that anyone meets a rule, and the reader refuses a map whose rows do.

**It is switched off as delivered, and this repository holds no map.** A map is one JSON
file (`mythos.rule-map/v2`, and `v1` still loads) a person puts on the installation. Two variables switch it on,
and either one alone shows nothing and says which is missing:

- `ATHENA_RULE_MAP_FILE`: the file's path. A plain file on a local disk, read once.
- `ATHENA_RULE_MAP_SHA256`: the SHA-256 of its bytes, as `sha256sum` prints it. A file
  whose bytes are not that digest is not shown.

`python manage.py check_rule_map <file>` reads a file before it is switched on: what it
would show today, or the field it would be refused for, and the digest to set.

Administrators only:

- `GET /api/assurance/rule-map/`: the map, and each rule's state today.
- `GET /api/assurance/rule-map/export/?output=pdf|json`: the same as a document. Every PDF
  page and every JSON row carries the notice and the rule's version, and each rule says what
  kind of text it is (law, rule or guidance) and whom it binds. The file's name begins
  with `DRAFT-`. One export is made at a time in a process; another asked for meanwhile is
  answered 503 with `Retry-After`.

Until a lawyer is named in the file, with the digest of the content they read, every answer
says "Draft. No lawyer has read it." One changed letter makes it a draft again.

A rule's state is worked out on each read from the file and today's date in UTC. Nothing
here asks a publisher:

- `out_of_date`: a reading in the file found another version or another text, or a change
  already adopted has reached its date. An export leaves that rule's rows out and says why.
- `not_checked`: the next reading is overdue (31 days at most), or a date to look at has
  passed. If nobody looks, the date alone brings a rule here.
- `draft`, `read_by_counsel`: neither.

A new reading, or a new map, is a new file and a new digest, and the processes are started
again with it. Neither route is a stop, reads a table or writes one, and a fault in the
module leaves both unserved and every stop served. Tests:
`tests/test_the_rule_map_says_what_it_leaves_out.py`.

## Retest-gated closure

A finding with `retest_required` set owes a retest before it can be called fixed.
Ingest sets the flag on every medium-or-worse finding. Such a finding moves to
`status=closed`, or to `remediation_state=resolved`, only on a retest record
(`RetestClosureEvidence`, migration `assurance.0049`) that shows the check run
against four classes of fixture:

| Class | What it is | The check must |
| --- | --- | --- |
| `vulnerable` | the original defect | fail |
| `repaired` | the fix | pass |
| `benign` | a case that never had the defect | pass |
| `incomplete_repair` | a fixture that looks repaired but leaves the effect reachable | still fail, on each of six patterns |

The six incomplete-repair patterns are each their own fixture:

- `restored_reachability`: the path reopens some other way.
- `changed_defaults`: the fix works but flips a default users depend on.
- `lost_compensating_control`: the patch removes a workaround without replacing it.
- `displaced_effects`: the behaviour moves to an adjacent code path.
- `restored_persistence`: state that should have been purged survives.
- `operational_breakage`: the fix is correct but breaks something unrelated.

An incomplete repair that passed means the check was fooled. A cosmetic
error-message change, a disabled logger or a partial endpoint check would have
read as a repair, so the check's pass on the real fix proves nothing either.

The gate is `assurance.retest_closure.enforce`, called from `Finding.save`. Every
writer goes through it: the findings PATCH, the Django admin, the
`remediation/transition` action and `remediation.apply_transition`. It reads the
finding's latest record and refuses the move when:

- there is no record;
- the record's origin is not `independent` (the only origin that carries weight,
  as for claim evidence);
- the record names no artifact digest;
- the record is older than the finding's `last_seen`, so a scan saw the defect
  after the retest ran;
- any class or pattern is missing, not run, unreadable, or has the wrong outcome.

The refusal names every class and pattern that failed. The finding stays where it
was. The PATCH and the transition answer 400 with the reasons, and the admin
shows them on the form. The admin cannot untick `retest_required`, because the
flag belongs to ingest.

These are not closures and are not gated: `accepted`, `false_positive`,
`invalidated`, a finding with no retest owed, and a save that does not move the
finding into `closed` or `resolved`. bom drift's own close of a drift finding is
also not gated, because drift findings never carry `retest_required`. Nothing
here touches a stop, a claim revoke or a pause.

A record is written with `retest_closure.record_closure_evidence`, whose one API
route is the engine service's `POST /api/assurance/findings/<uuid>/closure-evidence/`
(`assurance/closure_evidence.py`). Neither the deployment decision nor the
Assurance Receipt changed. A refused close leaves the finding unresolved, and the
decision reads it the same way it did before.

### The repair contract comes first

Before a fix is worked on, an operator agrees the finding's repair contract
(`RepairContract`, migration `assurance.0052`, `assurance/repair_contract.py`):

- `prohibited_effect`: the unauthorized effect the repair must eliminate;
- `preserved_behaviours`: the legitimate behaviours that must keep working, each
  named once.

`POST /api/assurance/findings/<uuid>/repair-contracts/` agrees the next version
(admin only, attributed to the caller); `GET` on the same route lists every version
to any operator who can see the finding. A contract is never edited or deleted: a
change is a new version, and the latest is current. Its `content_digest` is
`sha256:` over the canonical JSON of `{finding_ref, version, prohibited_effect,
preserved_behaviours}`. The admin shows contracts read-only.

**No fix before agreement.** A finding's `remediation_state` cannot move into
`in_progress`, `in_review` or `resolved` without a current contract, and a finding
cannot be created already in one of those states. The gate is
`remediation.enforce_contract`, called from `Finding.save` and `Finding.clean`, so
the `remediation/transition` action, `remediation.apply_transition`, the admin and
any other save all go through it; the refusal names what is missing. A finding that
was already in one of those states is not rewritten: it stays there, can still be
moved to `wont_fix`, needs a contract for any further working move, and its closure
is held to the contract like any other.

**Closure is held to the contract.** On top of every rule above, a retest-gated
close is refused unless the latest record's replay document carries a `contract`
block:

```json
{"digest": "sha256:<hex>", "preserved": {"<behaviour name>": "retained"}}
```

that names the digest of the finding's current contract, reads `retained` for
every behaviour that contract preserves, and names none it does not. A contract
superseded after the replay leaves that replay unable to close. A behaviour read
`broken` or `unknown`, one left out, or one the contract never named, is refused by
name. **A producer must now send `contract`.** A document without it is still
recorded, as before, and closes nothing. The block is strictly typed (an unknown
field is refused by name) and sits inside the document's canonical digest, which
Minotaur-Backend's `POST /remediation-outcomes` computes byte-identically for the
same document: it accepts and stores the block too.

**Sent on to Minotaur's dataset, under Blue's own key.** Each recorded document is
forwarded to Minotaur-Backend's `POST /remediation-outcomes` after its record commits
(`assurance/closure_forward.py`; retried by `manage.py retry_closure_forwards`). It is
off unless `MINOTAUR_OUTCOMES_URL` and a credential are set. The credential is
`MINOTAUR_OUTCOMES_KEY`: a key of Minotaur-Backend's `outcome-recorder` role, Blue's,
which records remediation outcomes and cannot drive a campaign, post a release
decision, import a run or abort one. It is read from the Django setting of that name,
or from the environment when the settings name none.

- **Legacy:** `MINOTAUR_RUNNER_KEY`, a Minotaur-Backend `runner` key, is still sent
  when it is the only credential set, so an unmoved deployment keeps forwarding. That
  key spans campaign driving, outcome recording, release decisions, run imports and
  aborts, so role separation is not in force. `manage.py check` warns
  (`assurance.W304`), each process logs it once at start, and the retry command
  prints which credential it sends under.
- **Refused:** the same secret set as both is one credential for two roles. It is
  never sent, and forwarding is off until they differ: logged as an error at start,
  and a warning in `manage.py check` (`assurance.W305`). Never a check error, which
  would refuse every command that runs the checks, the scheduled Stop delivery
  (`deliver_owed_stops`) among them. No credential setting ever fails a record, a
  command or the start.

### Retest checks

A **retest check** is the engine's retest verdict -- `closed`, `still_open` or
`inconclusive`, "an absence on a retest that looked, not proof of a fix" in the
engine's own words -- pulled from the engine by this backend with its operator key and
recorded against the finding it was retested for (`RetestCheck`, migration
`assurance.0082`, `assurance/retest_checks.py`). Owner decision 8, as the recon of
22 October 2026 resolved it: PULL, into a record of its own, because the engine's
verdict carries none of what the closure gate reads.

**What a check is NOT.** A check is not closure evidence and it closes nothing. No
check writes a finding's `status`, `last_seen`, `retest_required` or
`remediation_state`; none creates a `RetestClosureEvidence` row, forwards anything to
Minotaur's dataset or adds an `Evidence` row; the closure standing a finding serves is
what it was before the check. A `closed` check leaves a retest-gated finding
`not_closable` ("no closure evidence recorded"), and the gate refuses its close as it
did. A `still_open` check never refreshes `last_seen`: it is a sighting on a retest scan
this record never ingested, and the check row carries its own date.
`POST /api/assurance/findings/<uuid>/closure-evidence/` stays the engine service's route
for Minotaur's replay documents, and the only writer of closure evidence.

**The route.** `POST /api/assurance/findings/<uuid>/retest-checks/collect/` with
`{"run_id": "<the retest run's engine id>", "twin_run_id": "<the scan run the retested
twin was listed under>"}`, both required (400 naming the field; a value that is not a
run id is refused before the engine is asked). An admin or analyst who can see the
finding, as finding detail is scoped (404 otherwise; 401 anonymous; 403 a viewer). In
order, and nothing is written unless every step passes:

1. a run already recorded is answered 200 with its row; the engine is not read;
2. one bounded read of the run (`GET /api/scans/<run_id>`, read as `read_retest_run`
   reads it), before and outside any transaction. The engine's own 404 is a 404 here:
   `the engine has no run <id> this backend can read`. An engine that cannot be reached
   or read is 503, described by the failure's kind, never by the engine's words;
3. a run still going is 202 `{"phase": "running"}`; a run that stopped before a verdict,
   failed, was refused or ended without a verdict is 200 `{"phase", "recorded": false,
   "detail"}` -- the honest phase, nothing recorded, as the dashboard's own watch files
   nothing for them. A verdict the engine filed before the run was aborted is recorded,
   with `stopped_after_recording: true`;
4. identity: the `PentestScan` of this record that ran under `twin_run_id` (404 `that
   scan is not in this record` otherwise -- a scan started outside this record, such as
   a dashboard-direct legacy scan, cannot have its retest recorded here); its
   deployment, found as the ingest keyed it and never created (422 when its run was
   never ingested, or when it is another deployment than the finding's); the verdict's
   type is the finding's (422), and the finding is the one of that type in the
   deployment (409 naming the candidates when there are several); the verdict's target
   host is the scan's (422); and the engine lists the twin under that scan run with that
   type (`GET /api/decisions?run_id=`, one more bounded read; 422 when it does not);
5. one short transaction inserting one row, unique on the engine's run id; 201 with
   `{"check", "recorded": true, "closure"}` -- the row, and the finding's closure
   standing, unchanged.

`GET /api/assurance/findings/<uuid>/retest-checks/` lists a finding's checks, newest
first, paginated, scoped as the finding is; finding detail carries its latest ten as
`retest_checks`. Each check names the engine run, the scan record it produced, the twin
and the scan run it was listed under, the verdict as the engine sent it and whether it
is one this backend knows, the engine's detail, the run's end (`completed`, or `aborted`
after its check was filed), when the engine checked, and who collected it and when.
Beside the verdict stands `scan_verdict`: what the engine said the retest came to, in the
six words every product shares (`mythos_core.scan_verdict`), with its label and its
causes. `closed` says that the retest did not report the finding again;
`finding_closed_on_retest` is said only where ordinary work still succeeded as well, and a
retest that did not check that reads `audit_incomplete`. It is null for a check whose
engine did not say it.
The engine's detail and result are kept and served with every credential the target
carries withheld (its login, its query, `;param` and fragment values), as every scan
answer is.

**Tenant precondition (decision 7).** The backend reads the run with its own operator
key. A key bound to a tenant reads only that tenant's runs: a retest started under
another tenant's key -- a dashboard whose engine key is not this backend's tenant -- is
"no such run" to the engine, and an honest 404 here. Both keys platform-operator, or the
same tenant, is the precondition for a dashboard-started retest to be recorded here.

Not a stop (`safety/stops.py`): the collect reads the engine and writes this record; it
starts and stops nothing, and it never launches (no `POST /api/scan`, no
`POST /api/remediation/retest`). Nothing a Stop reads is touched: the write is one row of
the check's own table, never a `PentestScan`, an `Engagement` or a `Finding`.

## The recovery record (SPINE SP-1)

One record per incident -- a finding -- of how far its recovery has got
(`RecoveryRecord`, migration `assurance.0086`, `assurance/recovery_record.py`). Each row
is one step, a `mythos_core.status.Recovery`: one of the seven recovery states with the
conditions that support it, each naming its witness. The state is **derived, never typed
in**, from what the step rests on, each link resolved in the finding's own deployment and
refused otherwise: the evidence, the deployment's latest decision, the Action Gate permits
(signed, verified now, permitted), the reconciliation receipts of those permits, the
current repair contract, the closure evidence the gate would close on, and the
deployment owner's acceptance (only `Deployment.owner` accepts; none without one). Each
step is the furthest state S1 lets follow the last; a step that moves nothing is refused.
**A declared coverage gap** (`mythos_core.coverage`) never yields `restored_with_restrictions`
or `recovery_accepted`: the step names the gap and reads `AUDIT_INCOMPLETE`. Only an
accepted recovery reads `PASS`. Residual uncertainty is kept with the source of each item.
Append-only, as every history is (`assurance/append_only.py`); on no stop path, and read
by no decision.

`GET /api/assurance/deployments/<uuid>/recovery-records/` serves the deployment's incidents
(`?offset=` pages them, 50 at a time), each with every step oldest first: its conditions
and their witnesses, gaps, restrictions, release, coverage and residual uncertainty with
its sources. `GET /api/assurance/findings/<uuid>/recovery-record/` serves one incident's.
Both read through the per-user queryset, so a deployment or finding the person cannot read
is a 404, exactly as one that does not exist. `POST` on the finding's route records the
next steps (admin only, attributed to the caller); `"accept": {"until": <instant>}` is the
signed-in person's acceptance, refused (403) unless they are the deployment's owner, and
names no one. A refused link or field is a 400; a step that changes links and no state,
or may not follow the last, is a 409 with the reason.

**The eight gates.** Both reads also serve `gates`: the eight gates of recovery practice,
in order, each `met`, `not_met` or `not_recorded`, with its `condition`, `why`, its
`witnesses` and what is `open`, named (`assurance/recovery_gates.py`). They are worked out
at the read from the last step and the incident's current scope; nobody posts one, none is
stored there, and none moves a state or holds one back. Scope, repair plan, validation,
execution and restoration are read from the record's own witnesses. Authority,
preservation and explanation are read from a named person's word (above), and read
`not_recorded` where there is none, which is never a pass
(`tests/test_the_eight_recovery_gates_are_read_off_the_record.py`).

## The recovery record says what a recovery receipt could say (SPINE SP-4, part 2a)

Mythos-Core#82 defines the recovery receipt (`mythos_core.recovery_receipt`,
`mythos.recovery-receipt/v1`). Before this service issues one, its record says nothing a
receipt could not (migration `assurance.0088`: five nullable fields, no row written):

- **The release is the core's** `release_status(state, gap, held_back_from,
  acceptance_carries)`, recorded and on every read; this service has no release rule of
  its own. A gap holds a pass back, whatever it is: an accepted step with a posted gap
  reads `AUDIT_INCOMPLETE`. Each step names the recovered state it is held back from
  (`held_back_from`), or none.
- **An acceptance ends.** Every read compares the reader's instant with `accepted_until`:
  an accepted step whose acceptance has ended is served at the state before it, its
  release `FAIL`, and its `standing` is the core's word `acceptance_ended` (each step's
  standing is one of the core's five, in the core's order). The row is not rewritten.
- **An ended acceptance can be renewed** (Mythos-Core#85, `scope.check_acceptance_reopen`, asked about every step after an accepted one): nothing follows an acceptance in force (`terminal`, 409); once it has ended the owner accepts again under the current scope revision, or a step records a state S1 lets follow the state before acceptance, as a new row (`tests/test_an_ended_acceptance_can_be_renewed.py`, with the core's `tests/vectors/acceptance-reopen-v1.json`).
- **Who vouches for every witness** (`support`, the core's entry shape): the engine and
  its key for a permit or a receipt; otherwise the named person who recorded the step that
  linked it, with that step's time (`user:<id>`). Every step names who recorded it
  (`recorded_by_required` otherwise). Nobody nameable is a gap
  (`support:<condition>:<kind>:<ref>`) with what would close it (`gaps_named`, the core's
  `voucher_words`); each sentence a reader prints is the core's `support_sentence`. A row
  from before 0088 names no voucher, and reads every witness as such a gap.
- **Names, not prose.** A posted restriction or gap is a name in the core's grammar
  (`not_a_name` otherwise, 400); one spelled as a gap the record derives is `not_posted`.
  A stored one that is not a name is shown as it is and named among the gaps by a pointer
  (`unnamed:restriction:<i>`). Each person is also a reference that outlives the account
  (`recorded_by_ref`, `accepted_by_ref`, a scope revision's `declared_by_ref`).
- **Only the core's public names:** a name is checked by `mythos_core.evidence_record.is_name` and the observed effect's v4 fields are `observed_effect.VERIFIED_FIELDS_V4` (Mythos-Core#85, #84); nothing here reads a private name of the core.

`tests/test_the_recovery_record_says_what_a_receipt_could.py` holds all of it to the core,
with its vector file (`tests/vectors/recovery-receipt-v1.json`, byte for byte the core's),
and builds, signs and verifies a receipt of each step with the vectors' test key.

## The backend issues signed recovery receipts (SPINE SP-4, part 2b)

An owner, an auditor or an insurer reads a recovery's standing as a signed receipt
(`mythos.recovery-receipt/v2`, Mythos-Core#86), not as a page of this backend
(`assurance/recovery_receipts.py`, `RecoveryReceipt`, migration `assurance.0089`: one new
table, nothing else changed).

| Route | Class | What it does |
|---|---|---|
| `POST /api/assurance/findings/<uuid>/recovery-receipts/` | effect (admin) | issues the next receipt; takes no body |
| `GET /api/assurance/findings/<uuid>/recovery-receipts/` | evidence read | every receipt, oldest first, each verified again now |
| `GET /api/assurance/findings/<uuid>/recovery-receipts/head/` | evidence read | `{current_scope_revision, latest_receipt_ref}` |

- **What it says** is the record as its read serves it at the issue's instant (`as_of`):
  the last step's state, what it is held back from, its restrictions that are names, who
  vouches for each witness and every gap with what would close it, the step's acceptance,
  and the current scope revision with its items and what was removed, by whom and why.
  Built by the core's `build_receipt`, which computes the release. **v2 only**: a document
  that is not v2 is never sent, and an envelope that is not v2 is never stored. An engine
  support that names no key id is never issued as signed: it is the gap
  `support:<condition>:<kind>:<ref>`, and it holds a pass back.
- **The engine signs** (`CyberEngineClient.sign_recovery_receipt`, `POST
  /api/assurance/recovery-receipt/sign`, athena-engine #146, the exposure route's request
  and answer), in the `recovery-receipt` role, asked with the recovery-receipt-signer key
  alone (`CYBERENGINE_RECOVERY_SIGNER_KEY`, above), never the operator key.
- **Verified before it is stored**: under the engine's published keyring in that role
  (every other role filed as another, so its keys are refused `wrong_role`), and its
  receipt must be the document sent, byte for byte as the core canonicalises it. Anything
  else is never stored, and the answer says why (502 with the code and the core's verdict).
- **Append-only, superseded, never edited.** Each receipt after the first names the latest
  (`supersedes`) and why (`reason`: `recovery-step:<uuid>`, `scope-revision:<uuid>`,
  `acceptance-ended:<uuid>` or `recovery-record:<uuid>`), checked by the core's
  `check_supersedes` before it is signed. A record that has not moved returns the same
  latest (200), and nothing is signed. A latest receipt that no longer verifies is never
  superseded here (409 `latest_receipt_unverified`).
- **An engine that cannot be reached, or answers 503, stores nothing**: 503
  `engine_unreachable` or `engine_unavailable` (its code carried, `signer_not_configured`
  among them), with `Retry-After`. A 400 is the engine's core refusing the document: 502
  `receipt_refused_by_signer`, the engine's code carried. Any other refusal is 502
  `signer_refused` with its status. One ask, never retried on the request thread, and no
  transaction open while it is made.
- **Every read verifies again**: a receipt that does not verify, whose row is not what it
  signed, or that cannot be checked (no keyring) reads `unknown`, never `current`.

On no stop path: the URL conf loads the issuer, which reads `mythos_core.recovery_receipt`
and the engine client at first use. `tests/test_the_backend_issues_signed_recovery_receipts.py`
holds it, with the core's v2 vectors (`tests/vectors/recovery-receipt-v2.json`, byte for
byte the core's at the pin).

## An incident's scope, versioned (SPINE SP-3)

What an incident is believed to have affected changes during an investigation: a backup
route is found late, a workflow turns out never to have been called. The scope of an
incident -- a finding -- is kept as numbered revisions (`IncidentScopeRevision`, migration
`assurance.0087`, `assurance/incident_scope.py`), one per change. Each holds the items in
scope, why, the evidence it rests on and who declared it. An item is `{"kind", "ref"}`,
resolved in the finding's own deployment and refused otherwise: an `asset` (by uuid; its
`Asset.Kind` is kept beside it) or an approved `workflow` (by slug). A route has no record
of its own here, so a route is in scope as the assets on it. Every revision after the
first names the one it `supersedes`, and the earlier one stays exactly as recorded.
The words are Mythos-Core's (`mythos_core.scope`), read from the core and spelled nowhere
in this backend's code: the kinds of scope item, the scope holds, a revision's reason and
the rule that a scope revision reopens an accepted recovery
(`tests/test_the_scope_words_and_rules_are_mythos_cores.py`). This backend is stricter in
two things and looser in none: a revision declares only the two kinds it has a record for
(the core also names `route` and `identity`), and a reason is at most 500 characters (the
core allows 1000). A refused reason carries the core's code: `reason_required` when it is
missing or blank, `malformed` otherwise. A stored item whose kind is not one of the core's
reads as the core reads it: the scope is unreadable, never smaller.
Append-only, as every history is (`assurance/append_only.py`); on no stop path, and read
by no decision.

**No recovery outlives the scope it was taken under.** Each recovery step names the
revision it was derived under (`RecoveryRecord.scope_revision`), and a recovered state
(`restored_with_restrictions`, `recovery_accepted`) holds only for that revision:

- **No declared scope is unknown, never ok.** With none declared, no step reaches a
  recovered state: it names `scope:not_declared` among its gaps and reads
  `AUDIT_INCOMPLETE`.
- **A wider scope.** When a later revision adds an item, the next read no longer shows the
  step as recovered. It shows the last state before it that was not a recovered one, names
  the revision and each added item among the gaps
  (`scope:revision:<n>:added:<kind>:<ref>`) and reads `AUDIT_INCOMPLETE`, never `PASS`.
  What the row recorded is served beside it (`recorded`); the row is not rewritten.
- **An added item stays an open gap until a step recorded under that revision links
  something that names it.** An item counts when a revision after the first added it and
  it has been in scope ever since. The step records which kind of link names each
  (`scope_items`), and a reader never takes one for another:
  - `evidence`: `Evidence` of the finding's own deployment whose finding is attached to
    that asset (`Finding.asset`). Something was found there and is linked.
  - `permit`: a linked Action Gate permit of that workflow, resolved as every permit is.
  - `coverage`: the step's coverage manifest lists the asset (source `asset:<uuid>`) as a
    required source and observes it in full, and was posted at or after the revision that
    added the asset, by the server's clock. The asset was looked at and nothing was found.
    A source that is missing, not fully observed or not declared, a manifest posted before
    the revision, or a time that cannot be read, covers nothing.

  One item's link covers that item and no other; another deployment's link is refused.
  Until every such item is named, both recovered states are held back: the step names
  each uncovered item among its gaps and reads `AUDIT_INCOMPLETE`.
- **An empty step moves nothing.** After a recovered step that no longer stands, a step is
  recorded only when it answers something of what took the state away (a scope declared
  where there was none, a link that names an added item) or a blocker stands: a failure
  is never left unrecorded. Any other is a
  409 (`nothing_moved`) that names what is still open. The step that does move returns to
  `under_investigation` under the current revision and names the step it sets aside
  (`reopens`). After `restored_with_restrictions` that is S1's reopen. S1 lets nothing
  follow `recovery_accepted`, not even a reopen: the rule "a scope revision reopens an
  accepted recovery" is the core's `mythos_core.scope.check_scope_reopen`, which is asked
  about the accepted step and the step that reopens it, with each scope hold that stands
  against the accepted one. S1's step check runs from the new step on.
- **A narrowing ends the hold for the item it removes, openly.** The hold for an added
  item stands only while the item is in the current scope and nothing names it. Once a
  later revision removes it, it is no longer a gap: a recovered step held back only by it
  stands again with no new step. A step recorded as held back by it reads the current revision's holds, as the record does: the removed item's hold is not listed, and with no hold left it is held back from nothing (`FAIL` until a new step). The read (`scope_removed`) and every step derived after
  (`scope_items.removed`) list it: both revision numbers, who removed it and why. A
  revision that only removes items takes no recovered state away by itself and records no
  step. A revision that removes an item names who declared it, and every revision states
  why in one printable line. An item removed and added again counts from the revision
  that added it again.
- **What cannot be established reads unknown, never empty.** With no scope declared, or a
  revision that cannot be read, `scope_removed` and a step's `scope_items.added` and
  `scope_items.removed` are `null`, beside the gap (`scope:not_declared`,
  `scope:unreadable`). So are `added` and `removed` of a revision on the scope read when
  its items, or those of the one before it, cannot be read. An empty list says that
  nothing was added or removed, and is said only of a scope that was read.
- **Not covered:** the first declared scope's items are not tied one by one. Only items
  added later are.
- **Rows from before this change** name no revision and are not rewritten. They read
  `scope:not_declared`: one that recorded a recovered state reads `AUDIT_INCOMPLETE` until
  a scope is declared and steps are recorded under it.

`GET /api/assurance/findings/<uuid>/scope-revisions/` serves every revision, oldest first,
with what each added and removed, and the number of the current one (null when none is
declared). `POST` on it records the next revision (admin only, attributed to the caller):
`{"items": [{"kind", "ref"}], "reason", "evidence": [<uuid>]}`. An item or a piece of
evidence that is not this deployment's is a 400, exactly as one that does not exist; a
revision that changes nothing is a 409. Both recovery-record reads carry each step's
`scope_revision` and `scope_gaps` and the incident's current `scope_revision`. All of them
read through the per-user queryset: a finding the person cannot read is a 404. The `GET`
is an evidence read and the `POST` an effect (`safety/degraded.py`); neither is a stop.

## Economic Exposure: the customer parameter set

Economic Exposure estimates what a finding could cost, as a range with its sources
(`assurance/economics/`, specified in `docs/economics/spec-v1.md`). The scenario
engine computes a deterministic low, base and high per loss component from
parameters that each carry their unit, `source_type` and evidence (sections 14 to
18), and a service simulates a stored scenario (below). One route module serves the
customer's own figures,
a deployment-scoped, versioned parameter set (section 19):

- `GET /api/assurance/deployments/<uuid>/economics/parameter-sets/<set_key>/`: the
  current version;
- `GET .../parameter-sets/<set_key>/versions/`: every version, newest first;
- `POST .../parameter-sets/<set_key>/versions/`: the next version, append-only,
  from a document of the schema's thirty variables, each with its unit; an admin
  or analyst only, attributed to the caller. Each entry may state the distribution
  it draws from in a simulation, and the document the scenario's frequency (events
  a year, with its count distribution): each is held to its own low, base and high
  before anything is written (from both sides, a count on any other row included;
  the frequency, whose figures are values of its rate, by the rate its count
  implies, a fixed rate only as a Poisson of it), and a contradiction is refused
  naming the variable and the test it failed (section 19.4). A build re-checks the
  distributions of the version it names, under the rule then in force.

A deployment the caller cannot see is 404. The body is strict JSON of at most 64
KiB (413 otherwise): an unknown field, a JSON number where a decimal string
belongs, and a key twice in one object are refused with the engine's code. None of
these routes is a stop, and `assurance/urls.py` imports their module guarded: if it
fails to import, its routes are logged and not served, and every stop and the
system checks load without them. While economics cannot read mythos-core's
currency table, the write answers 503; nothing at import reads the table. A version
that states a distribution is 503 too while the probabilistic engine (numpy) will
not import; one that states none never imports it. Every check runs before the
version's transaction, which only inserts.

### Raising a source's trust tier

A production run refuses a source still trusted as `unverified`. An admin raises a
source's tier (spec, section 6.1), from the same module:

- `GET /api/assurance/economics/sources/<uuid>/trust-raises/`: every raise of the
  source that version belongs to, newest first;
- `POST .../sources/<uuid>/trust-raises/` with `{"to_tier", "reason"}`: below
  `authoritative`, a new version of the source at that tier, recorded at once (every
  field as before but the tier, recorded by the admin); `authoritative` is recorded
  pending, with no version;
- `POST /api/assurance/economics/trust-raises/<uuid>/approve/`: a pending raise
  approved by an admin OTHER than the one who asked, while that admin is still one;
  it records the version. This route is the only approver;
- `POST .../trust-raises/<uuid>/withdraw/`: a pending raise withdrawn by any admin,
  who is named on the record.

A pending raise expires 30 days after its request, by the service's clock: an
approval after that is refused (`trust_raise_expired`) and the request moves to
`expired`; a withdrawal after that is refused as not pending; a read shows it expired
without writing.

Only upward, and only from the latest version of the source. Anyone but an admin is
403 (anonymous 401); a tenant's source is 404 to whoever cannot see that deployment.
Every raise is one append-only record of who asked, who approved or withdrew, why,
when and through which channel (`api` or `command`), and the names outlive a removed
account. Nothing else records an `authoritative` version: not a plain save and not
the snapshot loader, which refuses a file stating it. A raised version reads the FX
and cost-index rows its snapshot was registered with, and its provenance names both
versions. A write that meets a busy database is 503 with Retry-After, and writes
nothing.

`manage.py raise_source_trust request|withdraw ... --as <admin>` is the same rules and
the same record for the operator: it asks for the `--as` account's password at the
terminal (never from its arguments or the environment) and authenticates it, and it
never approves. None of these is a stop.

### The scenario builder

A second route module, imported guarded in a guard of its own, builds a scenario's
causal loss events from SPINE effects (signed observed effects, or hypothetical
ones an analyst declares) and the findings that enable them, through six banking
templates (section 24):

- `POST /api/assurance/deployments/<uuid>/economics/scenarios/build/`: a scenario
  draft from the effects, findings and parameter-set version the body names; an
  admin or analyst only, the draft authored by the caller. An effect's attribute may
  state its distribution, held to its figures as a parameter set's is. The same
  inputs return the scenario already built (200), never a second; a build raced by
  the same build is 409 and writes nothing. The draft records the deployment's SPINE
  system fingerprint as it is when it is built, or none and why where it cannot be
  computed (never a failed build); a rebuild returns the draft with the fingerprint
  it recorded;
- `GET .../economics/scenarios/<scenario uuid>/events/`: its system fingerprint, its
  review status and its events, each with its effects, findings, components and
  where every input came from. It follows the report's Unknown banner rule: with no
  verified grade A to D on the version's latest stored result (none yet, refused, no
  card, rows that do not verify, or graded Unknown) it carries `banner: "Unknown: not
  for capital decisions"`, `excluded_from_totals: true` and `banner_reason`; a verified
  grade A to D carries `banner: null`, `excluded_from_totals: false` and the `grade`.
  The figures stay (they are step 4's deterministic low, base and high, not a result);
  nothing else in the response changes.

Findings that enable one effect join that effect's one loss event, so five findings
on one payment loss never multiply it; every observation of one SPINE effect joins
one event too, and an event reads, for each input, the larger loss across all its
effects, so joining never understates. Under grouping v2 (the owner's decision of 12
Oct 2026) an effect within 24 hours of any member of an event joins it, and a
hypothetical effect takes part in every event of its key and is priced in ONE: the
event where it adds the most at base. Every other event lists it, joined, and reads
none of its figures, so its loss is counted once, never once per event. Adding an
effect never splits an event or moves one. At base the scenario's gross falls only
when an added effect merges two events into one loss, which counts their shared pool
once. At high or low it can also fall when the pricing moves to another event
(spec, section 24.9). An observed figure (`MYTHOS_OBSERVED`) is
only a rate, a count or a duration, and its evidence is exactly the SPINE effect
digest it was seen as (then, if wanted, a space and a note), never a mention of it; a
parameter set's money figure is never observed. Every
check runs before the build's transaction, which only inserts. Every reference is
looked up in the path's deployment only. A fault in the builder leaves these two routes unserved and nothing
else; neither is a stop.

### Industry packs (E7)

The banking templates are one pack of a registry (spec, section 37); E7 adds the
insurance, healthcare and life-sciences, AI-heavy SaaS, regulated-enterprise, government
and mission, manufacturing and critical-infrastructure, and Hermes and mobility packs,
each with its scenario templates (the same precedence model), the loss families they
price and its customer-input schema: the special data of the owner's section 23 (claims
volume, loss ratio and policy count; patient records, care disruption and OCR breach
data; tenants, recurring and usage margin, SLA terms and the API-abuse cap, read from
cloud spend; control obligations, contracts and process margin; mission cost, response
rates and oversight bodies; units, downtime cost and equipment value; fleet size, trips,
margin per trip, asset and recall cost), each a parameter the customer states with its
provenance. The Hermes fleet's
downtime is the owner's worked example C, at its known answer.

- Each pack version is held with the digest it was released with
  (`pack_registry.RELEASED`): a released version never changes under its id, and a
  change is a new version (`.../v2`) beside it.
- A parameter set may name its pack (`"pack"`) and state its inputs (`"pack_inputs"`);
  nothing is required when it is recorded, and a build that reads an input the set does
  not state is refused (`pack_input_missing`), never defaulted. A set answers one pack in
  every version (`set_pack_changed`). A set that names no pack is the banking pack's,
  unchanged.
- A build may name its pack (`"pack"`); it builds under exactly that ONE pack, which its
  parameter set must answer (`pack_mismatch`), and records it -- with the pack's digest
  and its cautions -- on the version, the events route, the report and the Validity
  Card, which state what the build recorded even if a later release no longer holds the
  pack. A build that names no pack is a banking build, byte for byte what it was.
- No pack holds a figure, or a geographic or company-size weight (static tests scan
  every pack and the formulas the packs add, and every name a pack uses is on a
  reviewed allow-list); harm to a person is never priced (`safety_monetisation_refused`,
  in any spelling); a physical-world template carries its caution wherever its figures
  are shown.
- `GET /api/assurance/economics/packs/`: every pack's library, schema and digest, for
  any signed-in caller. It reads no row and is not a stop.

### The simulation

`assurance/economics/simulation_service.py` simulates a stored scenario version
(section 25): every parameter draws from the distribution it states (one that holds
its own low, base and high: a continuous one from both sides, its base between its P5
and P95, its median between the low and the high, and at least half its mass between
them, never on a fixed row, a count on any row but the frequency included; the
frequency, whose figures are values of its rate, by the rate its count implies: its
exact mean, and the implied rate's median and half its mass between the low and the
high, a fixed rate only as a Poisson of it), or a point mass, or an expert's
PERT, or, where the
builder joined several effects' figures, from each of theirs taking the larger loss,
or is refused; the frequency is the one the parameter-set version states; every
parameter is drawn once per simulated year; every formula runs as
a vectorised twin proven equal to it, and what nothing uncertain reaches is step 4's
Decimal figure; insurance applies per event; and the run is recorded once per scenario
version, input digest, seed and draws as a `SimulationResult`, with every version and
limit it rests on and no float. It never raises, and nothing Django loads at start
imports it or numpy; step 6's simulate route (below) calls it.

### The Validity Card and the receipt

`assurance/economics/validity_service.py` takes a stored `SimulationResult` (section
26): it ranks the parameters by their contribution to the variance of the gross cash
loss, on the run's own draws, with a P10/P90 tornado; grades the run A, B, C, D or
Unknown from its evidence mix, each figure, fixed or ranged, weighted by its share of
the base-case level (an additive decomposition at base: each cash component's share
split among its own inputs -- by its additive terms first where its formula is a sum,
such as a fixed fee plus a rate times hours -- a frequency one half), with spec-v1's
downgrades and every figure's freshness -- under a policy the gross and the retained
cash apart, the lower grade the headline; and records the Financial Exposure Validity
Card, every field of
the owner's table, once per result, bound to the system fingerprint the scenario was
built in (or, for a scenario built without one, the deployment's when the card is
issued, said so). `assurance/economics/receipt_service.py` builds the signed Financial
Exposure Receipt with `mythos_core.exposure_receipt`, has the engine sign it as it
signs assurance receipts, records it once per result only after it verifies against
the engine's published economics-receipt keys, and verifies a stored one against the
release it was made under, refusing a tampered card, result, source snapshot,
signature or row with its code. Neither raises, and nothing Django loads at start imports
either; step 6's simulate route (below) calls both.

### Before a receipt: a review, overrides in force, and rows bound to it

Section 28's hardening (spec-v1, section 35). A receipt is signed only once the
scenario version's latest review is approved by a person who authored no version of
it and recorded none of the parameter-set versions it rests on, and who still holds
an admin or analyst role on an active account (`scenario_not_reviewed`;
`POST .../scenarios/<uuid>/reviews/`), ON unless the environment variable
`ATHENA_ECONOMICS_RECEIPT_REVIEW` is exactly `off`; and only once every material
change of its customer parameter-set version against its anchor -- the latest version
of the deployment that passed an approved non-author review, else the version before
it (a figure moved 2x or more, added, removed, a distribution changed) -- is named by
a sensitive override in force: two approvers other than the requester and the
change's authors, not expired (30 days), not revoked (`material_change_unapproved`;
`.../overrides/`, `.../economics/overrides/<uuid>/approve/`). An approver an author or
requester promoted, anywhere up the chain of grants, who promoted themselves, or who
was promoted after the request, is refused (`approver_role_not_independent`), and a
demotion is never refused. `.../economics/overrides/<uuid>/revoke/` is a STOP
(`safety.stops`; its own module, `assurance/economics/revoke_api.py`): no body,
gateway, throttle, rule or lock holds it back, and it is one insert. A result and its
card are bound by a MAC under `ATHENA_ECONOMICS_ROW_KEY` (read in code, never stored;
without it no receipt is signed, `row_key_unavailable`, and rows recorded meanwhile
are bound later by `manage.py bind_economics_rows`), and where a receipt is recorded,
every served path checks that its signed document still binds the stored rows
(`receipt_binding`). A snapshot file registers `unverified` at the feed registry's
licence whatever it states; a rewritten observation row, or a blanked digest,
demotes its version (`snapshot_rows_mismatch`). A refresh (E6) rebuilds into a new,
unreviewed version: its receipt waits for that version's review, the obligations stay
open meanwhile, and the refresh of the rebuilt version then issues the receipt and
closes them.

### The scenario endpoints and the report

A third route module (`assurance/economics/report_api.py`), imported guarded in a
guard of its own, serves what steps 5, 7b and 8 record (section 27), and the reads the
dashboard needs (section 30):

- `GET /api/assurance/deployments/<uuid>/economics/scenarios/<scenario uuid>/`: the
  scenario version, every parameter it reads with its provenance and what reads it,
  its validity (each simulation result with its grade) and its evidence as SPINE ids,
  never copies;
- `POST .../economics/scenarios/<scenario uuid>/simulate/`: `{"seed": ..., "policy":
  "standard_100k" | "quick_10k" | "detailed_1m", "receipt": false}` runs, or returns,
  a simulation through the simulation service (idempotent: the same inputs return the
  stored result, 200; a new one is 201), then issues its Validity Card, its chart
  series and, when asked, its signed receipt, each once per result; an admin or
  analyst only;
- `GET .../economics/scenarios/<scenario uuid>/results/?simulation=<uuid>`: the report
  JSON of one result (else the scenario's latest), `mythos.economics.report/v2`:
  identity and versions, loss events and components at low, base and high, P10, P50,
  P90, mean, expected annual loss and severe-but-plausible with their bands and every
  "not reported" reason, the exceedance curve and histogram, the sensitivity
  tornado, the grade, the Validity Card and the receipt's reference, limitations and
  unknowns, and `currency_bridge`: the run's valuation date (the build's as-of date,
  as the receipt signs it) and the normalization record of each figure its build
  normalized (spec, section 36), as the run's inputs hold it -- none where the build
  normalized nothing. v2 is v1 and that key; a v1 report stays readable, and
  `may_be_totalled` reads both;
- `GET .../economics/scenarios/?page=<n>&page_size=<n>`: the deployment's scenario
  versions in record order, 25 a page (at most 100; a larger page is refused), each
  with its title, its templates, its latest exposure run's status (a residual run is
  never listed) and that run's grade, banner and `excluded_from_totals`;
- `GET .../economics/receipts/<receipt id>/`: a Financial Exposure Receipt's signed
  DSSE envelope as stored, as a download (`attachment`, `nosniff`) with the SHA-256
  of its bytes in `X-Content-SHA256`; the receipt id is the report's, dashed; another
  deployment's receipt is 404, and nothing is signed or verified on the way;
- `GET .../economics/exposure-report/?output=html|pdf` (spec, section 38; owner
  decision 12): the deployment's economic-exposure report, a document a customer can
  be handed, read-only. It shows the most recent approved scenario version with a
  completed run whose integrity checks verify -- its gross and net EAL, P10 to P90 and
  severe figure, its residual after a remediation option, its receipt ("on record";
  the signature is not re-verified), its assumptions with their sources, its as-of
  date and limitations -- and names every gap under "What is not measured"; a report
  with a gap reads `AUDIT_INCOMPLETE`. With no such version it says so and shows no
  figure. Every text is escaped; it is answered `no-store`, and it writes nothing.
  Its "Deployment total" section is the deployment total: the latest portfolio's own
  figures, exactly as `GET .../economics/portfolio/` serves them (never recomputed),
  shown only where the portfolio may be totalled, its stored rows verify and every
  version it totals is this deployment's and approved; each version it does not total
  is named with its reason, each total carries the portfolio's integrity line (which
  runs it vouches for and which not), and one gap makes it read `AUDIT_INCOMPLETE`.
  Every figure of loss or exposure it shows says what kind of figure it is (AT-6; spec,
  section 38.2): each is held as a measure of `mythos_core.measures` -- its kind, its money
  in one currency at the minor unit, the period it is for and the snapshot it rests
  on -- and listed under "What kind of figure each amount is". The kinds are the
  core's nine, in the core's words:
  - `confirmed_loss`: value lost, as the one who lost it confirms it;
  - `remediation_expense`: money spent responding and restoring: incident and exceptional costs, as booked;
  - `revenue_deferral`: revenue the incident delayed or held back: deferred, which is not lost;
  - `modeled_exposure`: a figure a model computed for a scenario: never booked, and never added to another;
  - `insurance_promised`: cover stated, committed or claimed, and not yet paid;
  - `insurance_received`: insurance money actually received;
  - `funds_frozen`: assets held where they are, and not yet returned;
  - `funds_returned`: assets actually returned to those they were taken from;
  - `planned_expense`: money a plan or an option says will be spent: not booked, and never added to an expense.
  Every figure of a run, of a residual run and of the deployment total is a
  `modeled_exposure`; none is ever labelled a booked kind. Its period is the
  valuation day alone (first and last day the same: a simulated year is not a
  calendar year). Its basis is the stored inputs of the run that computed it, named
  with that run's input digest (`simulation-inputs:<run>`, or
  `portfolio-inputs:<portfolio>` for the deployment total). An assumption is not a
  measure: it is an input the model reads, as someone stated it, listed with the
  assumptions as recorded, with no kind, and never a gap for having none. A figure
  whose kind cannot be established reads `unknown`, with the reason, and is never
  shown under a kind. The kinds are never added: a total is `mythos_core.measures.total`'s to
  make, which refuses two kinds, two currencies and any two modelled exposures, so
  the report adds no two figures and sets them side by side instead; the deployment
  total stays the portfolio's own figure, typed and never recomputed. A figure the
  core will not hold (an amount off the minor unit, a run with no valuation date) is
  still shown, is not a measure, says why, and is a named gap. No amount changed.

  **The report as JSON** (`?output=json`; `mythos.economics.exposure-report/v1`; AT-6b; spec,
  section 38.3): the same report, as data. It carries every figure as the measure it is
  (kind, money, period, basis, source), the kinds shown in the core's words, the
  assumptions as inputs as stated (each as recorded, with the line that says they are
  not measures), the rule, the period and the basis in words, the input digest of the
  run shown, every gap under `not_measured`, and its own `sha256:` digest. It is
  canonical JSON (the same bytes for the same rows), answered `no-store` and `nosniff`,
  and uses none of the words clean, resolved, secure or safe.

The report is deterministic: the same stored rows give byte-identical canonical JSON,
with no clock but the stored times, and it carries its own `sha256:` digest. Every
stored row it serves is checked first against its digest and its result (a card's
grade is its document's, never its column's); a result whose rows fail a check is
served as a refusal, `stored_row_unverified`. Money is shown at the currency's minor
unit (0 places for JPY, 3 for KWD). A refused run is served as its refusal, never as
figures. A result graded Unknown, refused, unverified, or not graded still shows what
figures it may, with `banner: "Unknown: not for capital decisions"` and
`excluded_from_totals: true`, and nothing may sum it into a total: `may_be_totalled`
fails closed (the report's own digest, and a grade of A to D). The builder's events
route (above) applies the same rule to the version's latest result. One 120 s deadline
bounds a simulate request, shared by the run, the analysis and the series.
Access, tenancy (404), strict JSON, 64 KiB and, on a route that needs the currency
table, the 503 while it cannot be read are the parameter set's; a run the engine
cannot make now is 503 and records nothing. None of its routes (the review and override routes above
included) is a stop -- the override revoke, which is, is served from a module of its
own -- and a fault in this module leaves only these routes unserved. A residual run under a remediation option (below) is never the
scenario's exposure: `results/`, the scenario list and the scenario document serve only
its own runs. The list and the receipt read their query strictly (an unknown key is
400), answer `Cache-Control: no-store` (as `results/`, the ROI route, the scenario
document, `simulate/` and `refresh/` do too),
and hold no lock or transaction, so a Stop is
answered while one is held open.

### The remediation option and its ROI

A fourth route module (`assurance/economics/remediation_api.py`), imported guarded in a
guard of its own, serves ONE remediation option per scenario version and its economics
(section 28; the owner's specification, section 21):

- `POST .../economics/scenarios/<scenario uuid>/mitigations/`: records the version's
  one option, authored by the signed-in admin or analyst: its implementation cost and
  annual recurring cost (money, low/base/high, a source), time to implement,
  dependencies (text or SPINE ids, never copies), and its control effect -- a
  frequency reduction and/or a magnitude reduction, each a ratio with low/base/high and
  a source, acting on every component or on the families or components it names; an
  observed effect cites the Achilles retest it was observed in, by its digest, and is
  refused unless the retest gate's own verdict is that the control held. 201, the same
  option again 200, another 409 (a new option is a new version);
- `POST .../mitigations/<option uuid>/simulate/`: `{"seed": ..., "policy": ...}` runs, or
  returns, the current run (where missing) and the residual run -- the same engine,
  seed and streams (common random numbers), each occurrence of a component the option
  acts on kept with probability `1 - r_f` and multiplied by `1 - r_m` -- each with its
  Validity Card, under one 120 s deadline; idempotent; an admin or analyst only;
- `GET .../economics/scenarios/<scenario uuid>/roi/?simulation=<uuid>`: the ROI
  document, `mythos.economics.roi/v2`: current and residual expected annual exposure,
  the expected reduction, the first-year investment, the risk-adjusted ROI (decision
  support, not a guaranteed return; not meaningful over a zero investment), the payback
  in years (never negative or infinite), each run's P90 and P95 and the difference
  between them, utility retained, and the confidence delta between the two runs' cards.

**What the ROI says it nets** (`mythos.economics.roi/v2`; AT-6b; spec, section 28.11).
Every amount of money in the ROI document is held as a measure of `mythos_core.measures`
under `measures`, each with its kind, its money, its period (the valuation day alone)
and what it rests on (a run's stored inputs with its input digest, or the option's record
with its digest):

- each run's expected annual exposure, P90 and P95 is a `modeled_exposure` of that run;
- the expected reduction is a `modeled_exposure`: the current run's mean less the residual
  run's, two runs that draw the same years, so it is the mean of the paired years'
  reductions. It is never booked, and never savings realised;
- the first-year investment is a `planned_expense`, the core's kind for money an option
  says will be spent, and an estimate (`estimate: true`): not money spent, so it never adds
  to a booked expense;
- the ROI and the payback are ratios, not money, so not measures: each sets the modelled
  reduction against the estimated cost, two kinds that never add or net.

`side_by_side` sets each pair the document compares (current against residual, the
reduction against the cost, each percentile against the residual run's) beside each other
with the core's reason they do not add, never a sum or a difference; `nets` says in words
what each figure nets. v2 is v1 with those three keys and one key renamed: a tail's
`reduction` (the current run's percentile less the residual run's: a difference of two
percentiles, not a percentile of the reduction) is `difference_of_percentiles`, its value
unchanged, and it is not held as a measure. No amount changed. The Dashboard reads
`tail_reduction.<p>.reduction`: until it reads the new name, its tail rows show that
figure as not reported.

The ROI document is canonical JSON with its own digest, built from stored rows only,
each run verified as the report verifies one; where either is Unknown, refused,
card-less or unverified it carries the banner and `excluded_from_totals: true`. Beside a
first-year investment or a reduction shown as 0.00 there is no ROI and no payback, and a
cost finer than the currency's minor unit is refused. Under a policy the headline is the
retained cash, with the gross-cash reduction, ROI and payback shown beside it, and the
deployment's standing decision is stated ("this ROI does not override it"), never as a
veto. The hard security veto always wins: where a finding the scenario rests on is a
hard release blocker in Mythos policy (active and high or critical, or accepted with an
acceptance that lapsed, never named an end or was made at a lower severity), or an
observed effect's chain is violated, the document says "remediation is required
regardless of ROI" and the ROI and payback are display-only; a blocker status that
cannot be read is `"unknown"`, which applies. A residual run is never exposure: its
report is marked `residual_of`, `may_be_totalled` refuses it (and anything that is not a
report, the ROI document included), and it is never receipted. None of the three routes is a stop, and a fault in this module leaves only
these routes unserved.

### Economics runs at once: the cap

A simulate request runs its Monte Carlo in the worker that serves it, for up to 120 s,
so the two simulate routes (and any later Monte Carlo route, which registers with one
line, `@capacity.capped`) run only in a free slot (`assurance/economics/capacity.py`;
spec, section 32). A slot is an exclusive lock on a small file every worker on the
host shares (`flock` on POSIX, `msvcrt.locking` on byte 0 on Windows), taken WITHOUT
WAITING: when none is free the request is answered at once, 503 with `Retry-After` and
code `economics_capacity`, and nothing runs or is recorded. The operating system
releases a dead worker's lock, so a slot never leaks; every other exit
(an answer, a refusal, an exception, gunicorn's abort) releases it in a `finally`. The
caps, each read from the environment by name:

- `ATHENA_ECONOMICS_RUN_CAP`: runs the host makes at once; by default
  `max(1, WEB_CONCURRENCY - 2)`, where `WEB_CONCURRENCY` is gunicorn's own worker count
  (1 when unset), so at least two workers stay free for everything else, every stop
  included, on a host of three workers or more. With `--threads`, set it to
  `workers x threads - 2`;
- `ATHENA_ECONOMICS_RUN_CAP_PER_TENANT`: runs one deployment (the tenant) makes at
  once, default 1;
- `ATHENA_ECONOMICS_SLOT_DIR`: where the slot files are, a directory local to the host
  (default `<system temp dir>/athena-economics-slots`).

No stop takes a slot: a scan's Stop and every operator stop are answered within their
bound while every slot is held (`tests/test_economics_run_cap.py`).

On Windows the slots are locked with `msvcrt` (one attempt, `LK_NBLCK`, never the
waiting `LK_LOCK`), so a simulation runs there under the same caps, with the same 503
when they are full, and a worker ended by `TerminateProcess` gives its slots back
(`tests/test_economics_run_cap_on_every_platform.py`, which CI runs on Linux and on
windows-latest). A host with no lock at all (neither `fcntl` nor `msvcrt`) is refused
with the same 503 (`economics_capacity`, "the economics run slots cannot be read on this
server") and never run uncapped (`tests/test_economics_run_cap_without_fcntl.py`).

### Continuous financial assurance (E6)

Every completed exposure run records what it depends on, read before it ran (spec,
section 34): the SPINE claims its scenario's templates rest on (each version, status and
open retest) and the input fingerprint and policy of each claim type, each effect's
asset, each enabling finding (with SPINE's evidence ageing and change state) and
observed effect (with the route it was taken against), the parameter-set version, each
feed source a figure cites, and the engine release; and, for a run resting on what
serves, the served route of each serving asset and the configuration no claim reads
(prompt and generation configuration, system prompt, temperature, region). A run whose
dependencies moved is STALE, and only it: a boundary change SPINE invalidates stales the
scenarios bound to the boundary claim and leaves the others current, and a model's
fallback, quantization, revision or prompt change stales the runs resting on the model
(`route_moved`) and leaves a scenario on an agent current. Every read says so -- the
report (`banner` "Stale: ...", `excluded_from_totals: true`, the reasons in
`banner_reason`, beside any other reason, and `unknowns`), the events route, the
scenario list and document (`freshness`), and the receipt route in headers beside the
signed bytes, which still verify -- and a stale run is never totalled (`may_be_totalled`
refuses it). A downloaded receipt is a point-in-time attestation and carries no
freshness: whoever relies on one checks the receipt route or the freshness route, or
holds it to a maximum age.

- `GET .../economics/scenarios/<scenario uuid>/freshness/`: one run's dependency map,
  its reasons, its obligations and what to refresh;
- `GET .../economics/assurance/`: every current run, current or stale, and the open
  obligations; `POST` (admin or analyst) records each stale run with the refresh it owes,
  once. It runs no Monte Carlo; `manage.py check_financial_assurance [--deployment
  <uuid>]` does the same from the shell. Nothing in this repository runs it: an operator
  runs it after a deploy, or on a schedule the owner sets (every read detects a change
  regardless; the check records it);
- `POST .../economics/scenarios/<scenario uuid>/refresh/`: `{"seed": ..., "policy": ...,
  "receipt": <bool>, "as_of": "YYYY-MM-DD"}`, the one way a stale run is recomputed, and
  only when an analyst asks: the version is rebuilt from its parameter set's current
  version (superseding it), run, carded and, where asked, receipted, under a run slot and
  one deadline. Its obligations close only once the new run stands (graded A to D,
  verified, and current: a refresh made while SPINE's retest of a claim it rests on is
  open closes nothing), each naming SPINE's outcome -- restored, contradicted, Unknown or
  superseded. Nothing is rewritten: the old run, card and receipt stay as signed. A
  refresh whose card or receipt was not issued (its deadline ran out), or whose new run
  did not stand, is finished by a refresh of the version it rebuilt: what is missing is
  issued and the obligations close once the run stands, with nothing run again. A
  version has one successor: a refresh that loses a race to supersede it is 409, naming
  the version that won.

None of the three routes is a stop; stale marking is a read, never a hook on a write of
SPINE's, and a scan's Stop is answered within its bound while a large check is held open.

### The live feeds (step 10, waiting on the owner's keys)

Four official publishers are wired (spec, section 29): the ECB's euro reference rates
(SDMX, labelled an informational average, not a transaction price), the Fed's H.10
rates (with each series' quotation convention), FRED with ALFRED vintages, and BLS PPI
and wage series. `manage.py fetch_financial_source <source> [--as-of DATE]` fetches
one through the platform's outbound client and records it as a new platform-wide
source version at `unverified`, append-only and deduplicated by the answer's normalised
payload hash; a malformed or partial answer is refused with a code and nothing of it
is kept. It sends nothing until the owner sets the keys (`ECONOMICS_FRED_API_KEY`,
`ECONOMICS_BLS_API_KEY`; `source_key_missing` otherwise) and turns on
`ECONOMICS_LIVE_FEEDS_ENABLED`, and every source's licence stays `unreviewed` until the
owner's review. Each source has a freshness SLA (ECB 3 days, H.10 10, FRED and BLS
monthly 45): where a run reads a figure a stale source feeds, the grade of each of its
lines is one step lower, once however many such figures it reads, and a source past
twice its SLA makes the Validity Card's claim stale and refuses the receipt
(`source_stale`). An FX or cost-index source behind a production receipt must be
`authoritative` (`source_not_authoritative`). `GET
/api/assurance/deployments/<uuid>/economics/data-health/` lists each feed's latest
version, age, SLA, state, last fetch failure (its code) and the Unknowns it causes.
A run uses the newest usable version of a source whose observations cover its as-of
date. The HTTP client's own log records (urllib3's request lines) withhold every query
string, so the FRED key reaches no log. The adapters are tested against format-faithful
fixtures, not recorded responses, in `tests/fixtures/economics_feeds/`, under a socket
guard; none of it is a stop.

### The reading desk

What is read from outside for the economics part comes in through one fixed list
(`assurance/economics/reading/`). A source is read only when a person reviewed its licence
and allowed it, an admin switched it on, and `ECONOMICS_LIVE_FEEDS_ENABLED` is on; every
source begins as not reviewed. Three lanes: official figures go where the feeds above
already go; penalties and losses are kept as proposals, which change no figure (a penalty
can become an entry of the collection of incidents, and a filing or a rule one of the watches, below); the rest is to read only and reaches no figure. `manage.py
read_outside_sources` goes through the list once and says for each source what was read,
unchanged, refused or failed; nothing schedules it. A text from outside is kept as data:
cut to what the licence allows, without the characters nobody sees, and marked where it
looks as if it spoke to an AI. `GET /api/assurance/economics/reading/sources/`, `rounds/`
and `records/` show it; an admin records a licence review or a switch there, with a reason.

### Incidents and losses of others

`/api/assurance/economics/incidents/` (`assurance/economics/reading/incidents.py`; spec,
section 45) keeps one entry per incident that happened to somebody else, with the reports
about it and each published amount as claimed, reported, confirmed or corrected. An admin
enters reports by hand, or makes a draft of a penalty the desk proposed and accepts it once
read. No two amounts are added; what is not confirmed is `not_known`, with the claims beside
it. `incidents/use/` counts per kind and industry and gives a range from ten confirmed
amounts on. No starting value and no scenario reads it, nothing is fetched, and no stop
reads it.

### Changes in insurance, new duties, and the dates ahead

`/api/assurance/economics/watches/` (`assurance/economics/reading/watches.py`; spec, section
49) keeps published changes in insurers' policies for AI and new duties to report, each as an
admin read it in its source. Under `deployments/<uuid>/economics/`, `insurance-watch/` says
how many changes a customer may be asked about before a policy renews and what rests on that
policy, and adds the questions to `insurance-check/`; `duties/` says whether a duty may
concern the deployment, by what `about/` holds, or that it is not known; `dates-ahead/` lists
the next 12 months. Nothing here says that a change or a duty applies, and nothing is
recorded as a legal obligation by itself. No figure changes, and no stop reads it.

### Costs that rise together, values from a money test, and what the news means

`deployments/<uuid>/economics/scenarios/<scenario>/together/` holds which costs of a scenario
version rise together, as a person states it; the run then keeps every figure's own values and
changes only which year gets which (spec, section 51). `deployments/<uuid>/economics/measured-values/`
takes in one value of a money test, as an estimate and never as a frequency (section 52).
`deployments/<uuid>/economics/concerns/` lists what the news from outside may mean for one
deployment, only by links that are on record, and `other-names/` the other names of its
suppliers (section 53). No stop reads any of it.

### The primary source, and sources that disagree (step 12)

A normalization (event-date FX, cost index, valuation-date FX; spec, section 12) reads
the policy's PRIMARY: the first provider in its `providers` with a usable rate, never
chosen by value (section 12.8). For a deployment (`normalization_service.normalize_for`)
the books hold only the source versions a run of it may use on the valuation date: those
that pass the production gate and cover the date, platform-wide and its own, never
another deployment's. Where the first provider has no usable rate and a later one's is
used, the record names both (`primary_unavailable`) and carries that downgrade: a
fallback is never silent. Every other usable source quoting the same pair on the same
date (or the same index series and month) more than the tolerance away from the value
used, relative to it (FX 0.5%, cost index 1.0%), is listed in the record's `conflicts`
with both sources, both values and the relative difference, and the record carries
`source_disagreement`; at or under the tolerance nothing is flagged. Each of the two
lowers the line one grade step however many steps carry it. A build that states a
normalization policy normalizes the figures its run reads (spec, section 36, below), so a
run's report and card carry each figure's record; the data-health route reads none. `GET
/api/assurance/deployments/<uuid>/economics/normalization/?amount=&currency=&event_date=&valuation_date=&base_currency=&reporting_currency=&providers=&index_series_id=&index_geography=&index_category=&index_base=`
answers one such normalization for a deployment, its record with its conflicts,
fallbacks and downgrades, over the sources a run of it may use and never another
deployment's: its query read strictly, tenant-scoped, `no-store`, no stop (spec, section
12.9).

### Figures normalized into a run's reporting currency (spec, section 36)

An admin records a stored normalization policy (`FinancialNormalizationPolicy`,
platform-wide or a deployment's own, versioned: the base currency, the FX providers IN
ORDER, the rules and the base currency's cost index). A scenario build
(`POST .../economics/scenarios/build/`) may NAME one, `"normalization": "<key>"`; it never
states a policy, so it never chooses which provider is the primary. Each money figure of
the parameter-set version the build reads -- a variable its templates read, or a term of
the version's insurance policy -- that is stated in another currency than the build's, or
at another date than its as-of date, and each money attribute of its effects stated at
another date, is then normalized through `normalization_service.normalize_for` (FX at the
figure's effective date, the cost index to the valuation date, FX at the valuation date;
the source versions a run of the deployment may use), each of its low, base and high,
BEFORE the build's transaction, which still only inserts. The build reads the normalized
figure (`normalized:<figure>`, in its currency) and stores the per-figure record
(`FigureNormalization`, migration `0076_figure_normalizations.py`): the native and
normalized figures, each point's chain with every rate and index value, its source and
version, the downgrades, the conflicts and the fallbacks; every record is checked again
whenever it is read, and one that no longer holds is never used or served; and the FX
and cost-index rows a normalization reads are checked against the digests the loader
recorded with their source version (`source_observations_changed` otherwise). A
normalization the stored books cannot make refuses the build (`rate_missing`,
`index_missing`, `index_primary_unset`); a figure stating a distribution is refused
(`distribution_not_normalizable`); without a policy a figure in another currency is
`currency_mismatch` as before, and an effect's attribute in another currency always is.
Every run holds the records in its canonical inputs, so its input digest covers them;
the report's `currency_bridge` lists them (a source whose licence does not allow
redistribution shown by its provenance only, and its normalized figure withheld wherever
it would give the rate away); the card, issued only from inputs that give their digest,
grades under `mythos.economics.confidence-grade/v4`, lowering each line that reads a
figure one step per normalization downgrade it carries; the receipt names the records as
`scenario-normalizations:<scenario>`; and E6 records the source versions read: a newer
usable version stales the run (`source_superseded`), and a refresh rebuilds a new
version that reads it. A build that normalizes nothing is exactly as before, digests
included.

### Cloud prices, SEC EDGAR and enforcement (step 11, context only)

The same fetch reads three more families (spec, section 31): the AWS Price List offer
file, the Azure Retail Prices API's pages and the Google Cloud Billing Catalog (a SKU's
USD price per unit, region and effective date); a public company's SEC EDGAR filing
watch, its XBRL `companyfacts` (revenue and operating income by period, each with its
form, filing date and accession number) and its segment revenue from its newest
periodic filing's XBRL instance; and the CFPB's, FTC's privacy and security, SEC's, HHS
OCR's, OCC's, FDIC's and the Federal Reserve's enforcement listings. Each fetch is an
append-only, `unverified` version, deduplicated on its normalised payload, every licence
`unreviewed` until the owner's review. They are CONTEXT ONLY. A cloud price may
prefill a cost variable, and an EDGAR fact a listed company's revenue or operating
margin, only as a suggestion (`GET /api/assurance/deployments/<uuid>/economics/suggestions/`)
that a person accepts by recording it in a parameter set as their own
`EXPERT_ESTIMATE`, the snapshot version its evidence; nothing writes it for them
(`prefill_not_accepted`). An enforcement record is listed as a scenario's precedent
with its citation (`GET .../economics/scenarios/<uuid>/precedents/`), and never becomes
a fine or penalty figure or reaches a loss (`context_only_source`). Freshness: cloud 7
days, acting as step 10's rules do on a figure resting on it; EDGAR 1 day, shown and
never acted on; enforcement 7 days, context, never stopping a receipt. Data health
lists them under `catalog_sources`. The keys are `ECONOMICS_GCP_BILLING_API_KEY` and
SEC's declared `ECONOMICS_SEC_USER_AGENT`. The fixtures in
`tests/fixtures/economics_catalogs/` are format-faithful, not recorded responses, with
fictitious companies and amounts; the enforcement listings' endpoints and formats are
assumptions a recording confirms.

### The portfolio

A sixth route module (`assurance/economics/portfolio_api.py`), imported guarded in a
guard of its own, totals a deployment's scenarios from their draws (Economic Exposure
E5, `docs/economics/spec-v1.md` section 33):

- `POST /api/assurance/deployments/<uuid>/economics/portfolio/simulate/`:
  `{"seed": ..., "policy": "quick_10k", "reporting_currency": "USD",
  "valuation_date": "2026-10-06", "normalization": {...}, "groups": [...]}` takes each
  current scenario version's latest exposure run that `may_be_totalled` admits (never
  a remediation option's residual run), lists every other with its reason (Unknown,
  refused, unverified, not graded, stale (E6), never simulated, not annual, superseded,
  inputs changed, or a currency that cannot be normalised), draws the included scenarios
  again on one seed with aligned years, scenarios in one correlation group (two at
  least, a strength from 0.000001 to 10 with a source type) sharing one Gamma driver
  of their annual rates, counts a loss event two scenarios share (one SPINE effect, or
  step 5's key and window) once a year, at the largest of their losses of it that
  year, normalises every draw into the reporting currency at the valuation date
  before summing, and records the result (idempotent: the same inputs return it, 200;
  a new one is 201); an admin or analyst only. Its `groups` name recorded group
  versions by uuid, never a group stated in the request;
- `POST /api/assurance/deployments/<uuid>/economics/portfolio/groups/`: records a
  version of one of the deployment's correlation groups (key, strength, source type,
  evidence, two scenario versions at least), authored by the caller, an admin or
  analyst; `GET` lists every version with its author and time;
- `GET /api/assurance/deployments/<uuid>/economics/portfolio/?result=<uuid>`: the
  portfolio's report (else the latest), `mythos.economics.portfolio-report/v1`: P10,
  P50, P90, mean, expected annual loss, severe-but-plausible and the expected
  shortfall per line, each included scenario's own figures over the same years (the
  portfolio is at least each), each scenario's contribution to the mean and to the
  tail (summing to them exactly), the groups, the shared events, every exclusion with
  its reason, the grade (no higher than the lowest included scenario, lower for an
  expert's correlation strength; none for a refused portfolio) and the banner. A
  stored portfolio whose included scenario has gone stale since it was totalled reads
  stale (`banner` "Stale: ...", `excluded_from_totals: true`, `banner_reason` naming
  each stale scenario and why): its total is never read as current.

The report is built from the stored rows only and is deterministic, with its own
digest; every stored row it rests on, each included scenario's result, card and
series among them, and the record's binding to its inputs, is checked first, and a
failure is served as a refusal. A source whose licence forbids redistributing its raw
data has its rates and index values withheld from the report, its provenance kept. No
transaction or lock is held during the draws, and the simulate route runs only in a
free economics run slot (`@capacity.capped`): when none is free it answers 503
`economics_capacity` with `Retry-After` at once, never waiting.
Access, tenancy, strict JSON, 64 KiB, the 503 while the currency table cannot be read
and the one 120 s deadline are step 6's. No route here is a stop, and a fault in this
module leaves only these three unserved.

### What abuse costs, in four columns

One more route module (`assurance/economics/abuse_costs_api.py`), imported guarded in a guard
of its own, answers what abuse costs with four figures and not with one
(`docs/economics/spec-v1.md` section 39):

- `POST /api/assurance/deployments/<uuid>/economics/abuse-costs/`: for one `period`, the
  figures the caller states and, where the body names a `scenario` version, that version's own
  run, as `mythos.economics.abuse-costs/v1`:
  - **money really spent**: what the customer's own records show was billed, paid out or spent.
    A range, an estimate or a benchmark is refused there (`not_money_spent`);
  - **load avoided**: requests not served, messages not sent, model units not used, machine
    hours not run. Counts and hours only: an amount of money, or a price for one blocked
    request, is refused (`load_is_not_money`);
  - **loss from the model**: the figures of the named version's run, read only where that
    version is approved now and the run's stored rows verify, as the exposure report reads
    them. It is never taken from the request (`modeled_loss_is_not_stated`);
  - **what the defence costs**: what was paid, what is planned, and the people it held up by
    mistake, who are counted and not priced.

The columns are never added: the document holds no total, difference or ratio, and says for each
two columns why they do not add. A line nobody gave a figure for reads "not known", never zero,
and the document reads `AUDIT_INCOMPLETE` while one does. A stated amount is the customer's own
word, so it never reads `measured`; the evidence it names is not looked up. Each figure is an
entry of the parameter set's document, with its parser, its refusals and its rounding. The route
records nothing and signs nothing, is answered `no-store`, is no stop, and may be asked by an
analyst or an admin, not by a viewer (403).

## When a dependency fails

`tests/test_no_fault_makes_a_decision_ready_or_holds_a_stop.py` makes each
dependency of the deployment decision fail, one at a time. It asks decision-support,
the recompute and the receipt what they serve, and times every stop against a 1 s
bound. Its `MATRIX` is the full table. What each fault reads as:

- A table the decision is computed from cannot be read (findings, claims, retest
  obligations, latent conditions, the asset inventory, the workflow chains), or the
  chain composition raises. Decision-support and the recompute answer 500, and the
  stored decision stays the one its inputs implied. Nothing serves READY.
- A claim revoked or contradicted while the decision cannot be recomputed still
  lands. The decision it moved is held at `needs_more_evidence`, or where it stood if
  that is worse. The answer carries `"decision_recomputed": false` and names the
  error's type in `decision_unrecomputed`. The held decision carries no policy stamp,
  so the first publishing read that can recompute it does. Until then those reads
  fail rather than publish it.
- A claim's take-down holds the decision it moved and answers; nothing runs after its
  commit. The claim row and the decision held (`needs_more_evidence`, or where it stood
  if worse) are one write, held at least where the stop itself caps it (a contradiction
  at `needs_remediation`), so it is never more permissive than the recompute will be.
  The answer says it is held pending its recompute (`"decision_recomputed": false`,
  `"decision_pending_recompute": true`). The take-down starts no thread, schedules no
  recompute and waits on none: a recompute run beside the stop lane, under the write
  lock or not, slowed the stops made next. The first publishing read recomputes the
  held row. It reads the inputs with no write transaction open and writes in one short
  transaction only if the row is unchanged since; after three tries it leaves the row
  held, never READY, and serves it held
  (`tests/test_no_stop_waits_on_a_take_downs_recompute.py`). No request transaction
  wraps the route (`transaction.non_atomic_requests`), whatever `ATOMIC_REQUESTS` says.
  A take-down made inside a caller's own transaction writes the hold in it; a rollback
  leaves nothing. A held row nobody reads is recomputed by the sweep,
  `python manage.py recompute_held_decisions`: run it once a process has started (after
  `migrate`), and whenever an operator asks. It recomputes at most `--rows` held rows
  (200) and begins none after `--seconds` (60), each read with no write transaction open
  and written in one short transaction only if the row is unchanged since; a row it
  cannot recompute, or one with a live watch (left for its first publishing read), stays
  held. The command does all it can, then exits non-zero while any row is still held,
  naming each it tried; so does `python manage.py recompute_chain_decisions` while any
  decision it was run for is not brought current. The sweep runs from its command alone:
  never at import, in a request or inside a transaction, so no stop waits on it
  (`tests/test_a_held_decision_nobody_reads_is_swept.py`).
- The pause, the dispatch kill switch and a claim take-down load their row with
  nothing a stop does not need. A failed read of the findings, chain outcomes, assets
  or transition log no longer drops them.
- The clock stepping back: the decision is judged no earlier than the deployment
  record's last write, so an acceptance the record has seen lapse does not stand
  again. A step back that nothing wrote across is not seen.
- A stored check-coverage record whose rows cannot be read counts them as checks
  with an unknown outcome (`audit_incomplete`). It never reads as "not reported".
- An engine answer whose findings list holds nothing readable is no report. It is
  not ingested as a clean completed scan.
- The outcome keyring unreadable: no chain outcome can be shown signed, and the
  decision reads `needs_more_evidence` until the keyring is back.
- The rules are module constants, so no policy file is read. The pin is read before
  any rule is applied, so a decision is stamped with the rules it was read under. One
  computed while a rule moved names the old rules, and the first publishing read
  recomputes it under the rules in force.

What does not hold, and is named in `MATRIX` with its severity: a database that
refuses every write records no stop (each answers 500 and claims nothing). A pause
cannot land while the transition log cannot be read or the decision cannot be
written; the failsafe relay still does. A take-down while the decision cannot be
written, or its transition log read, lands, but leaves the stored decision as it was
until the next refresh. An engine answer that holds readable findings beside rows
this side cannot read ingests the readable ones and drops the rest uncounted, so
one `info` finding beside unreadable rows reads `ready`.

### Every operation says how it degrades

`safety/degraded.py` names four operation classes and what each does when a
dependency (the database, an engine, Mythos-Core, a connector, a signer) is down,
slow or answering garbage (the owner's decision 13):

- **Stop** (the stop set of `safety/stops.py`): always works. Nothing in this policy
  gates one or changes what it answers.
- **Evidence read**: an honest `unknown`, with the reason.
- **Effect** (every write, a dispatch, an approval, a scan launch): `HOLD`. It never
  proceeds.
- **Assessment** (decision-support, receipts, compliance, posture, the defender's
  verdict): `AUDIT_INCOMPLETE`, never a pass.

Every route and method declares its class there. Stops are declared only in
`safety/stops.py`. `tests/test_every_operation_says_how_it_degrades.py` walks the
URLconf and fails on a route with no class. A failure that no view caught used to
answer a bare HTML "Server Error (500)" that named nothing. It still answers 500,
but as JSON: `detail` says why, `status` is the class's word (`unknown`, `HOLD`,
`AUDIT_INCOMPLETE`), and `dependency` names what failed by its type, never by its
message. A stop keeps Django's own 500.

Every launch asks the preflight gate first: the scan launch, the reconcile's resend,
and the LLM scan (`POST /api/pentest/llm-scan/`), which used to ask nothing. Each is
held (409) in every mode when the engine cannot be asked, hangs past its timeout or
answers in a shape nothing can read. They used to proceed under the default
`observe`. Observe still lets a `blocked` verdict proceed and records it on the scan;
`enforce` refuses it. `tests/test_no_effect_launches_without_the_preflight.py` says,
for every effect route, whether it launches, and fails on a launch call the
preflight does not come before. `tests/test_no_launch_path_skips_the_preflight.py`
reads all of this backend's code, routed or not, and fails on any place that can
start a scan (a launch call, held or named in a string, or the engine's launch route)
unless the preflight is asked first in the same function, or the place is a private
helper reached only from code that asks it. An unrouted LLM scan view that asked
nothing (`pentest/views_llm.py`) was deleted for that reason. The routed LLM scan
keeps what it tested on the scan (`target_config`): the adapter, the model, the
target's name and the endpoint (scheme, host, port and path; no login, query or
fragment). Nothing else the caller sent is kept, so no key reaches the record. It is
written only once the preflight lets the launch go, and the scan's ingest registers
the model as a Provider and Asset, so the asset inventory names the model each LLM
scan tested. A defender
answer with no `alerts` list is refused 502 `AUDIT_INCOMPLETE`. It is not recorded
as "nothing detected".

### Liveness and readiness

`GET /api/health/` is liveness. It answers `{"status": "ok"}` at once from this
process, whatever is down, so a load balancer does not restart a backend for an
outage that is not its own.

`GET /api/health/ready/` is readiness. It asks each dependency on a bounded check of
its own and names each one, with the reason:

- **the database**: `SELECT 1`, and the row read back must be the one asked for;
- **the engine**: its own `GET /health`, which must answer `{"status": "ok"}`. It is
  asked under its own short timeout (0.5 s to connect, 1 s to read), never the long
  one a scan is given, and answered within 1.5 s in all. A hung engine, or one that
  sends a byte inside every read timeout, reads `unknown` inside the bound. The ask
  runs on a thread of its own, one at a time: a dripped body is cut off at 1.5 s, and
  while a dripped status line or headers hold that thread, the check answers at once
  without asking again. An engine that holds itself and takes no work answers
  `/health` all the same, so it reads `ok` here: the failsafe state view's
  `engine_hold` shows the hold;
- **Mythos-Core**: the modules this backend loads import, and its word for unknown
  is still `unknown`.

Each reads `ok` (it answered as asked), `degraded` (it answered, and the answer was a
failure: refused, raised, or not the answer) or `unknown` (no answer within the
bound, or nothing configured to ask). The answer waits at most 2 s in all. A check
still running then reads `unknown`, and the next probe waits on that same check, so
a hung dependency holds one thread however often the probe polls. Every reason is
named by the exception's type, never its message.

A finished check's reading is served again for 1 s, counted from when the check was
asked, so a flood of probes costs at most one check per dependency per second. The
cache never serves an `ok` older than that: a reading that ages out while the answer
waits on another check, or between a probe's start and the moment its answer is
built, is asked again inside the 2 s bound. A dependency that answers therefore never
reads `unknown` only because a probe began just inside a reading's second. Each
reading carries `age_seconds`.

Every dependency `ok` answers 200 with `status: "ok"`. Anything else answers 503,
in the evidence-read shape above (`status: "unknown"`, `dependency` naming the first
one that is not `ok`). Both list `dependencies` and `not_probed`: connectors are per
deployment, and asking the receipt signer would sign something. The route is not a
stop and gates nothing: no stop, gate or control reads it. Like liveness, it needs
no sign-in, is not throttled, and is not sent through the gateway.

```powershell
curl.exe -s http://localhost:8000/api/health/ready/
```

## Verifying a receipt

`GET /api/assurance/deployments/<uuid>/signed-assurance-receipt/` returns a
deployment's Assurance Receipt beside the DSSE envelope the engine signed it in.
`assurance-receipt/` returns the unsigned copy. The receipt is specified in
[`docs/receipt-spec/`](docs/receipt-spec/README.md); the current version is
`mythos.assurance.receipt/6.0` (what `RECEIPT_VERSION` in `assurance/receipt.py` emits). The specification covers every member, the
canonical form and digests, the signature, the verification steps with every
refusal, and how older versions are read. Anyone can verify a receipt offline with
the specification and `tools/verify_receipt.py`, which needs only Python and
`cryptography`:

```bash
python tools/verify_receipt.py signed-receipt.json --keyring keyring.json
python tools/verify_receipt.py signed-receipt.json --keyring keyring.json --max-age 86400
```

Take the keyring from the engine's `GET /api/assurance/keyring` (this backend does
not serve it), out of band from the receipt. The exit status is 0 when the receipt
is verified, 1 when it is refused (the first line names the reason), and 2 when the
verifier could not run. A verified receipt attests integrity and provenance only,
and does not say the assessment is correct.

A signed receipt from 4.1 on carries the time it was issued, `issued_at`, inside the
signature: this backend's clock when it had the receipt signed, in UTC. An
`issued_at` edited after signing fails the signature, and the verifier prints the
signed time. It is the issuer's clock, not proof of when the state held, and how
old is too old is the reader's call: `--max-age SECONDS` refuses a receipt issued
longer ago than that (`stale`), and a 4.0 receipt, which carries no signed time
(`no_signed_time`). A 4.0 receipt still verifies, and the verifier says its issue
time is not signed.

Every receipt version ever emitted reads back, 1.0 included. The verifier and
`receipt_schema(version)` name each one and who emitted it, and say what it lacks
against the current version. 2.0 was emitted in two shapes under one version string
(#56's five-member `coverage` and #67's nine), and each is read and named as the one
it is. No route signed a receipt before 3.1, so an envelope over a 1.0, 1.1, 2.0 or
3.0 receipt is refused (`never_signed`). `tests/fixtures/receipts/` holds a 1.0
receipt and one of each 2.0 shape, generated from the commits that emitted them
(`generate.py`, with each vector's provenance beside it).

`tests/test_receipt_spec_conformance.py` builds vectors from the real routes and
from those fixtures. It holds the verifier to the backend's own answer on every
check the backend makes, and to the known signer and the known issue time on the
signature and the age, which the backend never checks.

## Tests

```bash
pytest
```

In PowerShell, with the environment from "Running it": `.\.venv\Scripts\python.exe -m pytest`.

Every run starts with Mythos-Core's shared pin guard (`mythos_core.pinguard`), run
through `tests/pin_bootstrap.py`, a byte-for-byte copy of Mythos-Core's
`templates/pin_bootstrap.py`. Before a test is collected it checks that the mythos-core
Python imports is exactly the commit `requirements.txt` and `requirements-dev.txt` both
pin, from the install pip recorded; otherwise it stops the run with one error naming each
failed check and what to do. Each run ends with its verdict, for example
`pin guard <sha>: mythos-core pinned 825d0ac, imported 825d0ac from <path>: OK`. Its one
switch is described under "The shared pin guard" in Mythos-Core's README.
`ATHENA_MYTHOS_CORE_PIN_GUARD` is retired: set to anything, it makes the guard refuse the
run. `tests/test_pin_guard.py` holds the wiring, and runs on Windows in CI too.

The suite uses `tests/settings_test.py`, which reuses the real settings and
overrides only the database, mail and throttling. The engine contract tests in
`tests/test_engine_contract.py` skip unless `CYBERENGINE_URL` and
`CYBERENGINE_OPERATOR_KEY` are set, because they need a live engine.

The frontend's tests run with `npm test` (`node --test`, Node 22.6 or later):
`refresh-token.test.ts`, `idempotency.test.ts`, `scan-request.test.ts`,
`measured.test.ts`, `views.test.ts`, `scan-history.test.ts`, `cve-result.test.ts`,
`controls.test.ts`, `scan-actions.test.ts` and `fixed-words.test.ts`, all in
`frontend/src/lib/`.
`tests/fixtures/console/` holds what the routes the console reads really answer:
`tests/test_the_console_reads_what_the_routes_answer.py` compares it with the routes, and
the console's tests read it, so a changed serializer fails until the console reads it.

### SPINE's query paths: the golden output and the database-size guard

Claim derivation, the ripple traversal and the decision recompute were measured
against a seeded corpus and made faster with identical outputs (Phase 5 item 3;
`docs/performance/spine-queries.md` has the table and the method).
`tests/test_spine_paths_publish_what_they_published.py` compares everything those
paths publish and store -- and every set of decision inputs a recompute reads -- byte
for byte with `tests/fixtures/spine_golden.json`, recorded from master before the
change. `tests/test_spine_queries_follow_their_own_deployment.py` holds each path to
its own deployment: the same statements with other deployments' data beside it, no
`SCAN` of a deployment-owned table, and no read that visits another deployment's
rows. `pytest tests/spine_measure.py::test_measure` repeats the measurements; its
`test_record_golden` rewrites the fixture, so run it only on the code before an
optimization.

### SPINE's statement budget

`tests/spine_statement_budget.toml` holds one line for each SPINE path (`derive_claims`,
`assess_ripple`, `recompute_decision`, `refresh_stored_decisions`, the refresh of a
decision another writer left, `decision_support`) and each finding profile of the
seeded corpus. Each line is the exact number of SQL statements that path issues there.
`tests/test_spine_statement_budget.py` builds the corpus with the clock held and the ids
seeded. It counts each path's statements through `connection.execute_wrapper`
(savepoints included, on the path's second call) and compares every count with its
line. There is no margin:

- **More statements** fail, and the failure names the line, both counts and the most
  repeated statement. If the rise is meant, raise the line and say why on the same line,
  so the diff shows the two together:
  `recompute_decision.all-accepted = { statements = 31, approved = "one line: why" }`.
  `test_a_raised_line_carries_a_reason_of_its_own` refuses a raised line that has no
  reason, a blank one, or the reason the line already carried. It compares against the
  budget the change started from: the commit `SPINE_BUDGET_BASE` names, else where HEAD
  left `origin/master` (and it fails, saying what to set, if neither can be read). CI sets
  `HEAD^1`, the base side of the pull request's merge commit; under GitHub Actions an
  unset base fails rather than compare the budget with itself.
- **Fewer statements** fail too, until the line is lowered to the count the failure
  reports, so the budget keeps no headroom that a later rise could spend unseen. Keep a
  line's reason only if the rise it explains still stands.

Run it with `pytest tests/test_spine_statement_budget.py`, or in PowerShell with
`.\.venv\Scripts\python.exe -m pytest tests\test_spine_statement_budget.py`. CI runs it
in the backend job's full suite and in the Windows job, and each run prints its own cost
(`SPINE statement budget: ... counted in N s`). A statement count cannot see a read whose
scope widens inside the same statement, so the Windows job also runs the
deployment-scope test, which the Linux job's full suite already does.

## What a span carries, and the advisories this service tracks

A span (`assurance/observability.py`) carries the deployment's primary key and
the step, never a deployment's name or a finding (`tests/test_assurance_tracing.py`),
and an exception that leaves one is recorded by its type alone (`error.type`, and
the class name as its status): left to the OpenTelemetry SDK's defaults, an
exception raised while deriving claims went to the collector with its message,
stack trace and chained cause, quoting whatever it was reading
(`tests/test_an_exception_reaches_a_span_as_its_type_alone.py`). The caller gets
that exception even when ending the span raises.

`advisories.toml` registers the upstream advisories against the dependencies on
the path from an engine's answer to this service's record, with the test of this
service's own that pins each; `tests/test_every_registered_advisory_is_fixed_here.py`
fails in CI, with no network, when one is installed or declared at an affected
version. Two Pydantic AI advisories fixed in 1.107.6 and 2.44.0 started it
(GHSA-4x9p-g9wm-8q7f, telemetry content escaping a disabled-content setting;
GHSA-22h6-qm39-v87j, a domain list bypassed by a hostname the resolver normalises
differently). Pydantic AI is not a dependency of this service, directly or
transitively; the same behaviours are tested on its own spans and on the
scan-target guard (`tests/test_the_target_guard_decides_on_the_host_the_client_dials.py`).
Nothing here says any deployment was affected.

The register also holds PyJWT, which reads every token, Django and the REST framework. The
versions of these pinned before had published flaws that reach this service before anybody is
signed in, so an installation made from them should be updated. `requirements.txt` names an
exact version of everything production installs, `cryptography` included, and
`tests/test_every_library_is_at_or_above_the_version_that_cures.py` keeps each library that
had a published flaw from going back below the release that cures it. A package that nothing
here imports is not listed.

The register reads every way a requirement can be declared -- `-r` and `-c`
includes, `\` continuations and `--hash` options, setup.py through `ast` --
probes both ranges' edges so an exact pin inside an affected range is seen, and
fails on any declaration it cannot read rather than passing over it.

## Reading advisories and component lists

`assurance/advisories/` reads the two inputs of a check that is not wired to anything yet: which published advisories name something a deployment is built from.

- `osv.py` reads one downloaded OSV file, record by record, and keeps the records that name an owned product, as documents in the core's advisory format. No request ever names a component. Each bound (file, directory, record, total, count, time) is asked before what it bounds is read, and a copy that meets one is refused whole.
- `lists.py` reads a customer's own list: `pip list --format=json`, `npm ls --all --json`, the `dpkg-query` and `rpm` commands in its first lines, and CycloneDX or SPDX 2 bills of materials in JSON. It keeps no path of the customer's machine and no address with a login in it.

Neither loads Django, opens a file or a connection, or is on a stop path.

Real lists printed by pip, npm and dpkg, and real CycloneDX and SPDX 2 bills, have been read
with it. No real OSV file and no real rpm list has been read yet: only files its tests make.

## Where a secret cannot go

A credential this service holds or is sent reaches no answer, record, export,
e-mail, log, file, span or command output: a connector's or posture binding's
token, the key they are encrypted under, the engine's `X-API-Key`, the closure
forward's `MINOTAUR_OUTCOMES_KEY`, the gate's and the observed-effect service's
tokens, the closure-evidence and failsafe tokens, a signing key, a proxy's
userinfo, a password, the economics feeds' FRED and BLS keys. And an error page
says that something failed, never what it was given or what the exception said.

`tests/test_no_planted_secret_leaves_through_a_sink.py` holds the service to that.
It plants a distinct canary in every one of those origins, and in what a tenant
sends (a request body, a scan target's userinfo, an uploaded file, a closure
document); drives a scan that completes, fails, times out and is reconciled, and
is stopped (its Stop delivered, and owed and delivered by `deliver_owed_stops`),
connector pushes and posture reads that succeed, fail and run past their
deadline, a closure forwarded and retried, the gate's read, an observed effect, a
signed receipt, the failsafe's poll and a stop draft, uploads, every outbound call
with a credentialed proxy in the environment, and a route that raises; and then
searches every sink whole, in every encoding (the engines' search, Athena-Engine
#76): every API answer, receipt and pack, the PDFs, e-mail, every record of every
logger at every level with stdout and stderr, every row of every model, every file
under `MEDIA_ROOT`, every span, and every management command's output. A PDF is
searched in the text it shows, read through its own fonts' maps (`tests/pdf_text.py`),
and one that cannot be read fails the search. The whole run is made once with
WeasyPrint, which production's reports are made with, and once with ReportLab; where
WeasyPrint is not installed, each of its tests is skipped and says so. A route,
model, management command, file writer, log configuration or span attribute it
does not classify fails it, so a new sink cannot ship unchecked. What a tenant
sends is the record itself in most of those places; where it is found is printed
(`test_the_observed_matrix`), never claimed absent.

Every request this service sends with `requests` itself -- to the engine, from the
defender gateway, to a customer's connector or posture source, and the closure
forward to Minotaur -- goes through `safety/outbound.py`: no `.netrc` login is
read, an error it raises (and every exception that error carries) says one fixed
message, its class and an opaque reference (`the outbound request failed
(ConnectTimeoutError; ref ob-1a2b3c-7)`) and never the target's host, port, path,
query, login or fragment, and an answer is read with every credential the request
carried withheld from its body (`tests/test_no_outbound_call_follows_a_redirect_or_reads_the_environment.py`,
`tests/test_the_outbound_transport_shows_no_target_detail.py`). A call may ask for
a total deadline (`total=`, seconds): a timer shuts its sockets down when it passes,
however slowly the far end drips its status line, headers or body, and the call
raises `TotalDeadlineExceeded`, leaving no thread or socket behind. It is opt-in: a
call that does not pass it, every stop's included, is sent exactly as before, with
no timer, thread, lock or wait added.

- **The engine** (the engine client: a scan's launch, its status, its Stop, file
  uploads and every other engine call; and the defender gateway's `/defend`, which
  asks the same engine) follows a redirect only while it stays on
  the engine's host: a 307 or 308, and a 301, 302 or 303 answering a GET, to the
  same host (compared case-insensitively after IDNA) at any port, with the scheme
  kept or moved from http to https, at most three hops, sending the method, body
  and key again. Another host, https to http, a 301, 302 or 303 answering a POST,
  and a fourth hop are refused and nothing is sent where they point. It is
  reached through the proxy the process environment names (`HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY`, read by `urllib.request.getproxies()`), and directly
  for a host `NO_PROXY` names; a proxy's userinfo is withheld from every error
  and answer. An engine a deployment reaches only through its proxy, or that
  moved its stop route or onto https, still hears a scan's Stop.
- **Everything else** -- a connector, a posture source, the closure forward --
  follows no redirect at all and reads no proxy: a deployment
  that reached a connector or posture source through `HTTP_PROXY` or `HTTPS_PROXY`
  must reach it directly, and a call site that comes to need a proxy names it in
  a setting of its own.

A scan target's login (`user:password@` in its URL) is kept on the scan, since a
reconcile sends the launch again unchanged, and is withheld from every error the
engine client raises for a call carrying it, and from every text the scan stores
or answers: an engine's refusal may quote the launch back. It is never withheld
from the engine's answer before it is read, so a login can never rewrite the run
id a Stop names.

## Taking one customer out of this service

Two administrators order it and one command carries it out (`assurance/customer_data/`). A
customer is what the order names: permissions to test, by id, and systems, by uuid. Nothing
is guessed from a name.

```bash
python manage.py customer_holdings --engagement 12          # only reads: kinds and counts
python manage.py remove_customer ask --engagement 12 --reason customer_asked --as first
python manage.py remove_customer approve ORDER --as second  # never the one who asked
python manage.py remove_customer run ORDER --as second      # one of the two; prints the list
python manage.py remove_customer show ORDER
```

Each account's password is typed at the terminal. An order lapses after seven days.

- **The list** says of every kind of row how many there were, how many were removed, how many
  stay without what they held, how many could not be read, and how many are kept and why. It
  holds counts, ids, digests and fixed sentences, and no name, host or finding. It is complete
  only when nothing is left open. `assurance/customer_data/catalogue.py` names every table of
  this service with what a removal does to it, and a new table that is not there fails a test.
- **What stays, and why.** The permission to test, which shows that a test was allowed. The
  records of stops, the log of who did what, accounts, and answers kept for a repeated
  request. A signed claims file. A scan that was asked to stop keeps its row and its Stop,
  without its target, its results and its report; a paused system keeps its row and its pause,
  without its name. Tables that name no customer (uploaded logs, flaw lookups) are searched for
  the customer's names and hosts, and the list says how many rows a person has to look at.
- **What it does not reach:** the engines' own records (the list names the run ids), the
  console, tickets and mails that were sent, log files and backups.
- **Signed papers.** The digest of each exposure and recovery receipt stays in the list, so the
  customer can still show that the one in their hands is the one that was issued.
- **Another customer's rows are never touched.** A system recorded under a permission that is
  not named, or fed by a scan of one, is refused by its number.
- **No stop waits for it.** It is refused while a scan may still run, while a Stop is still
  owed, or while a permission is open. It removes a few rows in each transaction and holds
  nothing between two (`assurance/short_writes.py`). Ended half way, it says how far it came,
  and the same order goes on.

On SQLite the database is asked to write over what is removed (`secure_delete`), and the list
says whether it does. What the write-ahead log or a copy of the file still holds is not
reached. `tests/test_one_customer_is_removed_and_the_list_says_what_stayed.py` holds all of
this with two customers in every table.

## A customer takes the whole record out, and checks it alone

```bash
python manage.py take_out_evidence --engagement 12 --out /srv/handover/evidence.zip
```

One zip, readable by its owner alone and never written over a file that is there:

- `records/`: one file for each kind of record and one line of JSON for each record, times in
  UTC, links by id. The tables are the ones a removal goes by, so what an order would remove
  can be taken out first. `records/shared/` holds the rows for everybody that the customer's
  lead to, such as a provider, and of an account its number and name.
- `reports/`: the report files. `signed/`: the exposure and recovery receipts, as they were
  signed. Their digests are the ones a removal's list keeps.
- `manifest.json`: every file with its size and SHA-256, every kind with its columns, and what
  was left out and why. A stored credential, a scan's recipient and a target's login are never
  in it.
- `check_evidence.py`: the check. It needs Python 3.9 or later, nothing else, and no network.

```bash
python check_evidence.py evidence.zip --digest THE_NUMBER --keyring KEYRING.json
```

It finds a file that was changed, lost or added, a count that does not fit, and a link that
leads out of the evidence, which it counts. The command prints the digest of the manifest:
give that number to the customer another way than the file, because a whole that was made again
fits itself. `--keyring` takes public keys that the customer has from the signer, and checks
the signatures where the `cryptography` package is installed; without either it says that no
signature was checked. It shows that nothing was changed, not that a finding is right.

The evidence is read while the service works, with nothing held: the manifest says between
which two times. It does not hold what the engines and the console keep of their own.

## Before deploying

```bash
python manage.py check --deploy --fail-level WARNING
```

CI runs this and it must stay clean. `DJANGO_SECRET_KEY` is required outside
development, and the process refuses to start without it.

Run with `DJANGO_DEBUG` off. With `DEBUG=True`, Django shows its technical error page
for an uncaught failure, and the root URLconf's `handler500` (`safety.degraded.server_error`,
"Every operation says how it degrades", above) does not run. Every failure then
answers that HTML page, never the JSON reason and status word. The deploy check above
refuses `DEBUG=True`.

Point the load balancer's readiness check at `/api/health/ready/`, and its liveness
check at `/api/health/` ("Liveness and readiness", above).

### Serving it

```bash
./serve.sh
```

That is how this backend is served: gunicorn, three processes of eight threads, on
`127.0.0.1:8000`. `ATHENA_BIND` moves it, `WEB_CONCURRENCY` sets the number of
processes, and a proxy that ends TLS stands in front, since it speaks plain HTTP/1.1.
It runs on Linux.

Serve it no other way: what is said of a stop in this document holds for a stop that has
reached a thread, and `serve.sh` is what sees that it does, however many callers there are
and however slowly they send. What it does for that:

- a thread is given a whole request. A request's head has 10 s and 16 KiB, and a body of
  up to 64 KiB is collected first, within 30 s. A larger one is read only from a caller
  with a known key;
- two threads of each process are kept for stops, and a stop goes first. Which request is
  one is told by `safety/serving.py`, by the judgement the gateway makes
  (`safety/stops.py`). It is an order and no permission;
- past 1,000 connections in a process, the one open longest that has shown no known key is
  closed. The log says how many were closed, why, and where most came from;
- a request that finds no thread for 30 s is answered 503. A stop never is;
- nothing a process writes is waited for by its requests, and there is no access log.

A browser session of the admin site is not a known key here, so its requests wait behind
the others when threads are short, and it cannot send a body of more than 64 KiB.

The worker (`mythos_core.served_connections`) is written for the gunicorn version
`requirements.txt` pins, and a test fails when the two part.

Run at least three processes, as `serve.sh` does: the economics run cap is derived from
`WEB_CONCURRENCY`, or set `ATHENA_ECONOMICS_RUN_CAP` explicitly ("Economics runs at once:
the cap", above).

### In a container

`deploy/Dockerfile` and `deploy/compose.yaml` start this service with no more than it needs. They are
**written, not built**: no Docker ran where they were written. What was tried without it, in a Linux
namespace with a read-only root, uid 10001 and no capability, is the migration, the start with
`serve.sh`, the health check, writing a report's file and the end on SIGTERM. The reason for each line
stands beside it in the files.

**How a stop gets there.**

- A pause and its signatures are rows in the database, so `ATHENA_BACKEND_DATABASE` is a mount of its
  own, apart from the reports. Give it a disk of its own. A restart finds every command as it was left.
- Two threads of each process are kept for stops, as `serve.sh` has it, and the container's bound of
  processes is far above what the service starts.
- Memory is bounded without swap. A worker the kernel ends is started again by gunicorn, and a
  container that ends by itself is started again by Docker.
- `docker stop` lets the requests that are being answered finish for up to 30 seconds, and Docker waits
  for 45. **It does not end a scan.** A scan runs in the engine and goes on: stop it first.
- `healthy` means that a stop could be taken: the database and Mythos-Core answer
  (`deploy/health.py`). An engine that is away does not make this service unhealthy.

**Trying it.** Docker 23 or later. `TOKENFILE` holds a token that may read the private core.

```bash
export ATHENA_BACKEND_FILES=/srv/athena-backend-files ATHENA_BACKEND_DATABASE=/srv/athena-backend-db
export DJANGO_ALLOWED_HOSTS=athena.example.com      # the names it answers to
sudo install -d -o 10001 -g 10001 -m 0700 $ATHENA_BACKEND_DATABASE $ATHENA_BACKEND_FILES/values
openssl rand -hex 32 | sudo install -o 10001 -m 0400 /dev/stdin $ATHENA_BACKEND_FILES/values/DJANGO_SECRET_KEY
docker network create --internal athena-inside
docker build --secret id=mythos_core_token,src=TOKENFILE -f deploy/Dockerfile -t athena-backend:local .
docker compose -f deploy/compose.yaml run --rm backend python manage.py migrate --no-input
docker compose -f deploy/compose.yaml up --detach --wait
docker compose -f deploy/compose.yaml stop
```

1. The build ends with `athena-backend:local`, and `docker history --no-trunc athena-backend:local`
   shows no token.
2. `run` names each migration with `OK`.
3. `up --wait` comes back once the service is `healthy`, in about a minute at most.
4. `curl -i -H "Host: athena.example.com" http://127.0.0.1:8000/api/health/` answers a redirect to
   HTTPS, and with `-H "X-Forwarded-Proto: https"` as well, `{"status": "ok"}`.
5. `stop` is over within 45 seconds, and `docker compose -f deploy/compose.yaml ps -a` shows exit 0.

**Secrets** are files in `$ATHENA_BACKEND_FILES/values`, each named after the variable it is for:
`DJANGO_SECRET_KEY`, `CYBERENGINE_OPERATOR_KEY`, `CYBERENGINE_ECONOMICS_SIGNER_KEY`,
`CYBERENGINE_RECOVERY_SIGNER_KEY`, `FAILSAFE_SERVICE_TOKEN`, `FAILSAFE_POLL_TOKEN` and any other. This
service reads them as variables, so `deploy/start.py` reads the files into its own environment before
it starts `serve.sh`: they are in no image, no run file and no `docker inspect`. One that is empty or
cannot be read is named in the log and the start goes on. Settings that are no secret may be given the
same way. `ATHENA_SIGNIN_RECORD_KEY_FILE` and `ATHENA_GRANT_RECORD_KEY_FILE` are paths: their files in
`values/` hold the path, below `/etc/athena-backend`.

**Who reaches whom.** This machine reaches the service on `127.0.0.1:8000`, for a proxy that ends TLS.
The engine, the console and a proxy in a container reach it as `athena-backend:8000` on
`athena-inside`, which has no way out. The proxy is not in the run file. Plain HTTP is answered with a
redirect unless the proxy says `X-Forwarded-Proto: https`, so the address an engine polls for its
commands is the proxy's `https` one. The service reaches the engine as `athena-engine:8099`. What else
it calls goes out through `athena-be-out`: connectors, mail and the sign-in provider, where they are set.

**What a run file cannot do.** It cannot say which addresses a container may call. That is for the
machine's firewall, here with one address left open:

```bash
sudo iptables -I DOCKER-USER -i athena-be-out -m conntrack --ctstate NEW ! -d 203.0.113.10 -j DROP
```

The way between this service and the engine does not go through `athena-be-out`. Nor can a run file
give a volume a size, or make a folder a disk of its own.

**To know.** `requirements.txt` pins versions without hashes; what a build took is in the image, in
`/opt/athena-backend/what-was-installed.txt`. `sh` stays in the image because `serve.sh` needs it, and
Python because it is what runs. The log goes to the container's output alone. The site (`dist/`) is not
in this image. If your settings put the reports elsewhere than `media/`, move the volume with them.

## Connector dispatch that a stop owes

A pause, or any recompute that leaves a blocking decision, never waits on a
connector. When the deployment's dispatch policy opts into the decision trigger,
the stop records the dispatch as owed (a `DecisionDispatchDue` row, in the stop's
own transaction) and a background thread pushes the findings after the stop has
answered. If the stop could not write that record, its thread is started anyway
(past any bound) and writes the record before anything else. What is not finished
stays recorded, and three things retry it:

- the thread itself, 2 s and then 8 s later;
- a sweeper in every serving process. The WSGI and ASGI entry points start it on
  the process's first request -- never at import, so under a pre-forking server
  (`gunicorn --preload` included) each worker has its own and the master none --
  5 s after that and then every `ASSURANCE_DISPATCH_SWEEP_SECONDS` (default 300;
  `0` turns it off). A sweep claims each row it starts, so several processes share
  the backlog instead of racing for the same rows;
- `python manage.py retry_blocking_dispatches`, which you should also run on a
  schedule. It exits non-zero while anything is owed, so the scheduler reports
  it. For example, cron every five minutes:

  ```cron
  */5 * * * * cd /srv/athena && .venv/bin/python manage.py retry_blocking_dispatches >> /var/log/athena/dispatch-retry.log 2>&1
  ```

  or a systemd timer with `OnUnitActiveSec=5min` running the same command.

Only one runner pushes for a deployment at a time, in any process: a run claims
the row first, and a claim left by a process that died lapses after five minutes.
Every push is recorded as `sending` before the request goes out, with the marker it
carries. Before a first push, and for a push whose answer was lost, the provider is
asked for the finding's issue, oldest first, 100 a page:

- **Jira**: one JQL over the marker label, the older labels `athena-<uuid>` and
  `<uuid>`, and `text ~ "<uuid>"` (every issue Athena ever created says
  `Athena finding: <uuid>`), through `/rest/api/3/search/jql` (Jira Cloud), falling
  back to `/rest/api/2/search` (Data Center and Server) when the first is missing;
- **GitHub**: the issues list by each of those labels, then the search for the uuid
  in bodies (GitHub drops the labels of a token without push access; the create
  then says so);
- **ServiceNow**: `correlation_id`, which every release has sent.

Each issue Athena creates carries its marker twice: the label
`athena-<installation>-<finding uuid>`, and the body line
`Athena marker: <label> <tag>`, where the tag is an HMAC, keyed by a secret only this
backend holds, over the installation id, the connector and its destination (base URL
plus repository, project or table), the finding and its deployment -- so a tag read
in one tracker never verifies in another. Only an issue whose tag verifies, or the
one already recorded for the finding (read directly by its id), is adopted; of
several that verify, the one created first, since a copy (a Jira clone, a pasted
body) is always made after what it copies. Anything else the search matches -- a
copied label, a planted body, a forged tag, another installation's or another
tracker's tag -- is ignored and named in a WARNING; it never holds a dispatch.

An issue in a format older than tags (master's `Athena finding: <uuid>` body, or an
earlier label) is never adopted: anyone who can edit an old issue can make it
mention a finding. One the provider says was created before this installation began
tagging is a possible duplicate: the ticket filed for the finding names it in its
body, and a WARNING names it too, so a person can close one of the two. A push an
earlier release made (no marker recorded on its attempt) is pushed again the same
way when the look names such issues; when nothing at all is found for it, it is
held, not pushed again blind.

A closed issue for the finding is not reopened and not duplicated: it is commented
on (on the first push and on a lost answer's alike), and the attempt is recorded
`sent_to_closed`, with a WARNING and a note on the attempt that the tracker says the
work is done while the decision still blocks. Where a push cannot be looked for
(Splunk HEC), or is held, it stays owed until someone records what happened:
`python manage.py reconcile_dispatch_attempt <attempt uuid> --provider-has-it --by <you>`
(or `--provider-lacks-it`). The deployment's `dispatch-attempts` read shows what is owed.

The installation id and the marker secret are random, generated once and kept in
the database (`AssuranceInstallation`); neither is derived from `DJANGO_SECRET_KEY`,
so rotating that key changes no marker. `ASSURANCE_INSTALLATION_ID` overrides the id.
Every id the database has used is kept (`AssuranceInstallationId`) and a marker made
under any of them verifies, so setting or changing it after go-live files no second
ticket. A database restored into another environment (staging from production) is
the same installation, markers and all: to make it a separate one before it pushes
to a tracker production also uses, give it a new identity with
`python manage.py shell -c "from assurance.models import AssuranceInstallation as I, AssuranceInstallationId as J; J.objects.all().delete(); I.objects.all().delete()"`.

Settings, read from the environment (see `.env.example`):
`ASSURANCE_DISPATCH_MAX_CONCURRENT_RUNS` (default 4) runs push at once per process,
with at most `ASSURANCE_DISPATCH_MAX_WAITING_RUNS` (default 32) more threads waiting;
past that nothing recorded is started now, and the next sweep starts it. A dispatch
the stop could not record is started past that bound, but never past twice it.
`ASSURANCE_DISPATCH_SWEEP_SECONDS` (default 300; `0` off).
`ASSURANCE_CONNECTOR_DEADLINE_SECONDS` (default 30) bounds each connector request in
total, including name resolution, and each fetch of a posture read over all its pages:
one that runs out reads unknown. An answer of more than 4 MiB (`safety.outbound.ANSWER_LIMIT`,
as decoded) from a connector or a posture service is not read: a look for an issue and a
posture check read unknown, and a push may have been carried out. A value that is not a number fails
`manage.py check` (`assurance.E303`), is logged once at start, and the default is
used. `ASSURANCE_AUTO_DISPATCH_ENABLED=False` stops all of it without dropping
anything owed.

**How much of a posture source was read** (`assurance/posture/reading.py`). A posture check passes only on a
list that ended by the source's own word: a next-page mark that is null or empty, a flag, a `Link` header
with no next page, a stated total that was reached, a page without a mark after one that had it, or
`"complete": true` from a source that keeps no marks. A source that says nothing of the end reads unknown.
An empty list passes only where the source also says that this account may see entries:
`"field_access": "readable"`, or a word for each list by name. The other words there are `not_readable`,
`not_asked` and `not_there`, and a row may carry the same key for its own fields. Each report says under
`reading` how the read of each resource ended (the source said so, our limit, an error, a repeated page).
After a read that was cut a resource "must be read anew", kept with the binding, until one whole read of it
has succeeded. A binding without such a record reads "how much was read is not known".

Logging. A stop's thread never writes to a log handler. A dispatch that is neither
recorded nor started is named at ERROR, with the `retry_blocking_dispatches
--deployment N` command to run: at once, in the stop's own thread, as one line to
stderr -- only if stderr can take it without waiting -- and, for the log handlers,
through the background log thread. A line stderr cannot take at once (a full pipe;
on Windows, where a thread writes each line, the line before it still being written)
is never dropped silently: it waits, queued, for the one stderr writer thread, which
writes it as soon as stderr takes it, and the stop never waits for it. Past 100
waiting lines, or when stderr fails to take one, the line is counted and the count
is logged; each line is in the log as well. When no thread can start, the record and
the line wait in their queues (bounded, counted) until the next request, sweep or
exit starts or runs the writers. What a process lost or refused since it started --
lines meant for stderr, log records dropped, unrecorded dispatches refused past the
hard bound -- is counted, and any non-zero count makes `GET /api/health/` answer
`"status": "degraded"` (still 200: the process is alive) with each count, and the
sweep log it at WARNING whenever a count moves. Everything else on a stop's path goes the same way, through a queue of
at most 1000 records (the oldest are dropped and counted); what is queued at exit is
written then, for at most 2 s.

Health counts every worker, not only the one that answers. The counts are kept per
process, and a probe reaches one worker, so each serving worker publishes its counts
as a small JSON file in one directory (`assurance/worker_reports.py`), and
`GET /api/health/` sums its own counts, read live, with every other worker's file:

- **Where.** `ATHENA_WORKER_REPORT_DIR`, else a directory in the system's temporary
  directory named for the checkout. Every worker of a host must name the same one.
  A file, not a database row, so publishing never takes the database's one writer
  a stop's own write needs; the economics run slots keep their per-host state the
  same way. With several hosts, each host's health covers that host's workers --
  the ones a load balancer's probe of that host is about -- unless the variable
  names a directory every host shares (files never collide; keep the clocks in step,
  since staleness is judged by each file's publication time).
- **Off every stop.** A request costs a comparison and a liveness check; the first
  one starts the publisher thread, which reads the counts every second and writes
  when one moves, and every 10 s regardless. A slow or failing directory delays only
  that thread. A failed publish is counted and shown as
  `worker_reports_unpublished`, which reads degraded like the other counts. On
  Windows, a replace refused because a reader has the file open is tried 5 times.
- **Unknown, never ok.** A report that cannot be read, a directory that cannot be
  listed, or a live worker's report not rewritten within 60 s (a worker killed
  outright: SIGKILL, the OOM killer, `taskkill /F`) reads `"status": "unknown"`
  with the reason under `"unknown"`, keyed by the worker's random id. Counts
  anywhere read `"degraded"`, with the sums under `"degraded"` and each counting
  worker under `"workers"`.
- **What `"ok"` carries.** `"status": "ok"` and the message, as before, and every
  count it read under `"counts"`, each 0 (`stderr_lines_lost`, `log_records_dropped`,
  `unrecorded_dispatches_refused`, `worker_reports_unpublished`), with `"workers"`
  empty. A reader can tell an `"ok"` that read its counts from one that reports none
  (a backend from before #217), and need not read a missing count as zero.
- **Exited workers.** A worker that exits normally writes its last counts, marked
  exited; they stay in health's sums until an operator acknowledges them. One that
  exits with nothing counted removes its file. List and acknowledge with
  `python manage.py acknowledge_worker_reports` (`REPORT_ID ... --by NAME`, or
  `--all --by NAME`): each acknowledged report is kept under `acknowledged/` in the
  directory with who acknowledged it (the name given and the account that ran it)
  and when, and the line is logged at WARNING. A live worker's report is refused.

**Migration `assurance.0043`** adds `marker` as a nullable column with no default: a
plain `ADD COLUMN`, so it copies no table and holds the write lock for no time
whatever the table's size, and code still serving from before it (migrate, then
restart) goes on recording its attempts, which read as an earlier release's. Code
deployed AHEAD of it cannot dispatch or push by hand (the columns are missing) until
it runs; stops are unaffected and what is owed stays recorded.
**Rolling back past `assurance.0043`** is refused while an uncertain attempt carries
a marker (code before it cannot look for it), and turns `sent_to_closed` back into
`sent`. **Past `assurance.0042`** it is refused while any
attempt is `sending`, because code from before it would push those again blind.
Check with
`python manage.py shell -c "from assurance.models import DispatchAttempt as A; print(A.objects.filter(outcome__in=['sending','unknown']).count())"`,
and settle them first (let a run finish, or use `reconcile_dispatch_attempt`).

## Retries and duplicates

A request sent again -- its answer was lost, or the client stopped waiting -- must
not do its work twice. What each operation that reaches outside this backend does
(`tests/test_firing_twice_makes_one_effect.py` fires each one twice):

- **A scan launch** (`POST /api/pentest/scan/`, `/api/pentest/llm-scan/`), **a report
  resent** (`POST /api/pentest/scans/<uuid>/email/`) and **a finding pushed to a
  tracker by hand** (`POST /api/assurance/deployments/<uuid>/connectors/<name>/push/`)
  take an `Idempotency-Key` header, 1 to 255 printable ASCII characters. The first
  request with a key is recorded for that account and route, with a digest of the
  request (body, query and the scan or deployment it names) and the answer it got.
  The same key and request again is given that answer (`Idempotent-Replayed: true`)
  and starts nothing. While the first has no answer recorded -- still running, or it
  raised or died first -- it is 409, its outcome unknown; the same key with another
  request is 422. Authentication and the route's permissions are checked on every
  request, a replay included. Keys are kept 24 h (`IDEMPOTENCY_KEY_TTL_SECONDS`), at
  most 1,000 per account, oldest forgotten first (`IDEMPOTENCY_KEYS_PER_ACCOUNT`), and
  an answer is kept whole up to 1 MiB (`IDEMPOTENCY_MAX_RESPONSE_BYTES`; a larger one is
  replayed as its status and top-level fields). A forgotten key is a new request.
  **Without a key nothing changes: a request sent again scans again, mails the report
  again or files a second ticket.** The athena-dashboard server sends one on a scan
  launch (`POST /api/pentest/scan/`) and on a tracker push, where the request from its
  page carried one: a hash of the page's key and the account that sent it, so two
  accounts never share one. It makes none of its own, so a request that came without a
  key goes on without one.
  This backend's own frontend sends one on the one keyed route it calls (the Penetration
  Testing page's Start Scan, `frontend/src/pages/pentest.tsx` through
  `frontend/src/lib/idempotency.ts`). Each press gets its own key. The key is sent
  again only with the same request, and only while that request's outcome is unknown:
  its answer never arrived, or the backend answered 409. A replayed answer is shown
  as that scan's answer, never as a new scan, and a 202 is shown as still running,
  never as complete. A 409 says the scan may or may not have started and points to
  the scans list, which is read again. A 422, or a 400 about the key, is shown as a
  bug in the page. Nothing is sent again with a new key on its own. The frontend
  calls none of the other three keyed routes (`frontend/src/lib/idempotency.test.ts`
  fails on a call to one that does not send its key).
- **Automated dispatch** is one `DispatchAttempt` per finding and connector (above):
  pushed once, looked for by its marker after a lost answer rather than pushed again,
  and sent to a webhook with its operation id as `Idempotency-Key`. A blocking-decision
  dispatch asked for by several pauses is one owed row.
- **Claims**: a re-derive with nothing moved writes no version and no event; an
  invalidation check run again opens no second retest; a person's move sent twice is
  refused the second time (400); an evidence item invalidated twice is refused the
  second time.
- **Stops are never deduplicated.** A pause, revoke, contradiction, stand-down,
  terminate, an engagement's authority withdrawn, a scan's Stop, an operator demoted
  or removed is processed every time it arrives, with or without a key: the key is
  never read on a stop route (`safety.stops`). A revoke or contradiction sent again is
  recorded again on the claim; its status moves once.

### A scan launch whose engine answer was lost

The backend's launch of a scan on the engine (`POST /api/scan`) carries an
`Idempotency-Key` of its own: the scan's, one per scan record, made from its uuid
(`PentestScan.launch_key`). It is not the key a client sends this backend. That one
keeps a request to this backend from running twice; this one keeps one scan's launch
from starting two runs on the engine, which answers the same key and request with
the first launch's answer and starts nothing (athena-engine #77). A stop never
carries one.

What the launch's answer records on the scan:

| What happened to the launch | The scan reads |
|---|---|
| The connection to the engine was never made: refused, no route, the name did not resolve, the connect timed out | `failed`: nothing was sent |
| The engine refused it (a 503 or other refusal it wrote, a 429), or its run ended failed or stopped | `failed`, with the run id where the engine named one |
| The engine named a run that is still going, or named one in an answer this backend cannot read | `pending`, with the run id |
| The request was written and no answer the engine wrote came back: the read timed out, the connection broke, a gateway answered 502 or 504, or a 5xx carried nothing the engine wrote | `unknown`, with the reason in `error_message` |

`unknown` is never `failed`: the engine may have started a run, and a failure would
license launching it again. The launch answers it 202 with `status: "unknown"` and
the reason. The Penetration Testing page tells any 202 by its `status` and `detail`, and
shows the state the scans list gives, never a stage or a percentage. An unknown scan is
not ingested and has no report.

A failure is told by its KIND, in this service's words, wherever it is told: a failed
launch's 502 (`error`, `kind`, `engine_status`) and its scan's `error_message`, the
`detail` of a launch still running and of a collect that could not read the run, and the
gate's report in the 409 of a launch it held (`assurance.kind`,
`assurance.engine_status`). An engine that refused because it is paused, stood down,
terminated or holding itself is said to be. The engine's own text, which can carry its
address, a traceback or a proxy's page, is not answered, stored or logged. Of a run's own
record, why it was stopped is still said, and why it failed is said by the error's type.

It is reconciled by `POST /api/pentest/scans/<uuid>/reconcile/` (on the Penetration
Testing page, "Ask the engine what became of it"): the same launch, sent again with the
same key.

- The engine replays the first launch's answer: its run is adopted and read as it
  stands now -- `pending` while it runs, `completed` with its findings and report,
  `failed` if it failed or was stopped.
- The engine holds the key with no answer recorded (409), or for another request
  (422): still `unknown`, and it says so.
- The engine refuses the resend before it reads the key (it is paused, stood down or
  terminated; the scope or engagement was withdrawn), or cannot be reached: still
  `unknown`, naming the refusal. A refusal of the resend says nothing about the first
  send.
- The engine answers as to a new launch: it never saw the first send, and this run is
  the scan's first and only one.
- A refusal naming a run that never started (a full pool): `failed`, as at launch.

Nothing sends a launch again on its own -- not a read of the scan, not a timer. A
reconcile is asked for by an admin or analyst who can see the scan, and is judged as
a launch is: the engagement must still authorise the target, the target must still
be in bounds, and the preflight gate is asked again. Otherwise nothing is sent and
the scan stays `unknown`. A reconcile mails no report. Only `unknown` scans are
reconciled. Not covered: the LLM scan's launch (`/api/llm-scan`) carries no engine key and
is not reconciled. Athena-Engine does not serve that route: Achilles tests assistants. The
engine is asked first, by a GET that launches nothing, and where it has no such route the
launch is refused (501, `engine_tests_no_assistants`) before a scan is recorded. Start the
test in Achilles and send its signed result to
`POST /api/assurance/deployments/<uuid>/achilles-scan-results/`.

**While a Stop is owed on the scan, a reconcile never sends the launch.** When the
engine never saw the first send, the resend is that launch: it would start the scan the
Stop stops. The reconcile asks the engine what came of the launch instead
(`POST /api/scans/launch-lookup`, with the launch's key), which can start nothing, and
neither the engagement nor the preflight gate is asked first: it delivers a stop. A run
the lookup names is adopted and sent the Stop (202, the scan `pending` under its run); a
launch that started no run ends the scan `failed` with nothing to stop (200); any other
answer is a 409 saying why, the scan still `unknown` and the Stop owed. With no Stop owed
a reconcile looks nothing up: a lookup of a launch the engine never saw makes the engine
refuse that launch, which is the resend the reconcile is for. A reconcile claims the
resend in one statement, only while no Stop is owed (the scan reads `pending` while the
resend is out), so a Stop asked before the claim holds it back, and one asked after it is
a Stop asked while a launch is under way (below).

### A scan's Stop

`POST /api/pentest/scans/<uuid>/stop/` (an admin or analyst who can see the scan)
stops the scan's run on the engine: `POST /api/scans/{run_id}/abort` for exactly that
run, never `abort-all`. It is a stop (`safety/stops.py`): no gateway or throttle holds
it back, the failsafe service token is accepted on it, and it is processed every time
it is sent. It is recorded on the scan before anything is sent to the engine, and
answered 200 once the engine says the stop is in force for the run, that the run had
already ended, or that it has no such run, or 202 while it is owed. In force is not
ended: the run's work ends at its next check, and `stop.detail` says which the engine
said.

The engine can have a Stop and not have it in force yet: the process that answered does
not hold the run, and the registry write that stops it has not completed. The run goes
on, so that Stop stays owed, saying so with the engine's reason, and is sent again by
this backend itself, by the next Stop and by `deliver_owed_stops`. The engine tries that write again from the
one process's memory and does not say how it ended, and a stop sent twice is one stop.

A Stop is owed while the scan names no run -- its launch's answer was lost, or the
launch is still waiting for the engine's answer -- and while the engine cannot be
reached. The Stop's answer and the scan's read (`GET /api/pentest/scans/<uuid>/`) say
so plainly: `stop.state` is `owed`, and `stop.detail` says the Stop is not delivered
and has not stopped the run (or, where the engine did not answer the abort, that the
run is not known to be stopped). `stop_saved` in the answer says only that the Stop
is kept on the scan. It is sent to exactly the run the moment the run is named: by
the launch -- a first one, or a reconcile already sending -- as the engine names it,
before anything is collected; by this backend itself (below); by the next Stop; and by
`python manage.py deliver_owed_stops`, which sends every owed Stop whose scan names a
run, then looks up each launch whose answer was lost (below), and exits non-zero while
any is owed. A Stop never sends a launch again to learn the run: a stop starts nothing.

**Withdrawing an engagement's authority stops its scans** (`pentest/withdrawn.py`). `PATCH
/api/pentest/engagements/<id>/` saves the engagement first, and then every open scan whose
target it no longer authorises gets a Stop, on the same road as a pressed one: owed until the
engine confirms. That is every open scan when it is moved off running, its scope emptied or
its window closed, and only the scans of the hosts taken out when its scope got smaller. The
answer names them in `scans`, each `stopped` (the engine confirmed), `owed` (asked, not
confirmed) or `not-known` (the launch's answer was lost), and does not wait for the engine. A
testing window that runs out by the clock, or a change made in the admin, is found by the
thread below: at the moment the window ends, or up to five seconds later for a scan it has not
seen yet. A launch that is on its way asks once more before it is sent, and is not sent under
an authority that was withdrawn. Giving the authority back takes no Stop back. `DELETE` of an
engagement is refused with 409 while a scan of it is open. A scan of a model endpoint is not
reached: the engine does not name its run, and its result is not kept.

Where nothing is authorised any more, the engine is also asked to stop **everything it runs for
that engagement** (`POST /api/engagements/abort`, with the engagement's number as the reference
its scans were launched with), so a retest somebody else started under the same reference ends
too. That Stop is owed and sent again like any other, and `engagement_stop` in the engagement's
answer says what became of it: `owed`, `stopped`, or `not-known` for an engine that does not
have the route. While it is owed, nothing new is launched for the engagement: delivered late, it
would stop that as well. A scope that only got smaller stops its scans one by one and asks for
no such stop, so a retest of a host that was taken out goes on.

Every scan's launch tells the engine when its testing window ends (`testing_window_ends_at`), and
an engine that reads it ends the run then by itself, whether or not this service can reach it. An
engine that does not read it ignores it. A window changed later does not reach a run that is
going on: made shorter, this service stops the scan at the new end; made longer, the engine
still ends it at the first.

**An owed Stop is sent again by itself** (`pentest/owed_stops.py`). Each process that
serves this backend keeps one thread for it, from its start and whether or not it gets a
request; a worker forked from it keeps its own. It sends an owed Stop a second after it
was asked, then after a wait that doubles to 5 seconds for the first ten minutes and to 30 after them, until the engine
says the stop is in force or that nothing is left to stop. An answer that it is not in
force yet never settles it. The scan's read says when it was asked (`stop.requested_at`),
last tried (`stop.last_tried_at`) and is tried next (`stop.next_try_at`). Where several
processes run, one of them takes each try. No schedule is needed: the command is for a
person who wants everything owed sent now, or for a backend that is not running.
`ATHENA_OWED_STOP_KEEPER=off` in the environment starts none, and is logged; the tests
set it.

**An owed Stop also rides on the engine's own poll** (`pentest/owed_on_the_poll.py`). An
engine behind a link that lets it out and nobody in never gets the request above, and its scan
goes on. So an answered poll names the runs owed a Stop at that moment, in the header
`X-Failsafe-Owed-Stops`, and the engine's next poll says of each `aborting`, `ended` or
`not-known`, in `X-Failsafe-Owed-Stops-Answer`. The first two settle the Stop. `not-known`
settles nothing: which engine holds a run is not known here, so each that polls is told of
every run. Both headers carry a MAC under a key derived from the poll token, bound to the
engine's name. The list can stop a run this backend started and nothing else, and it is never
among the signed commands. At most 32 runs are named at once: the newest sixteen, and sixteen
drawn from the rest. A run is named to none any more once it has been owed a Stop for more than
seven days and every engine that polled since the launch has said `not-known`: the scan and an
ERROR in the log say so, the direct way goes on, and pressing Stop again names it again. While
one of them has not answered, the run stays on the list and the scan says which one. **The poll needs TLS**: without it, somebody on the way can take
the header away or read run ids, though not make one up. An engine from before this ignores
the header.

A Stop owed on an `unknown` launch names no run. It is delivered by asking the engine what
came of the launch, by the launch's own key: this backend asks by itself,
`deliver_owed_stops` asks, a reconcile asks, and so does the launch that lost its answer when a Stop was asked while it waited. The
Stop's own answer does not: it is saved, answered 202 and never waits on a lookup. What
the lookup answers:

| The engine says | The Stop | The scan reads |
|---|---|---|
| `run`, naming it | sent to that run, and to any other the engine names for the key | `pending`, with the run id |
| `no_run`: the launch was answered and registered no run | closed: nothing to stop | `failed`, with the engine's reason |
| `fenced`: the engine holds no launch with the key, and refuses one that arrives later | closed: nothing to stop | `failed`, with the engine's reason |
| `unknown`: the engine cannot say yet | owed, saying so | `unknown` |
| anything else: a 503, a 404 from an engine without the route, a gateway's page, a body not marked as a lookup of this key, a timeout, no connection | owed, saying which | `unknown` |

A lookup holds no lock and no transaction, and its answer is written only to a scan that
still names no run, so a run named while it was out is sent the Stop whatever it says. Its
answer is waited for at most 5 s (or the engine client's read timeout, where shorter).

When a lookup names more than one run for the launch, the first is kept on the scan and
every one is sent the Stop, one request each, at most 10 in a delivery. A run that does
not answer holds back no other. The Stop is delivered once all have answered; until then
it is owed, the scan stays `unknown` with its run id, and `stop.detail` names the runs
that answered, those not known to be stopped, and those not sent to yet.
`deliver_owed_stops` and a reconcile look up and send to every one again; a run that had
already ended says so, and nothing is done to it.

**Migration `pentest.0019`** adds the Stop's three columns as nullable (a plain
`ADD COLUMN` each) and the `unknown` status. Rolling it back drops the Stop record of
every scan, owed Stops included: run `deliver_owed_stops` until it exits zero first.
Code from before it reads an `unknown` scan as neither pending nor completed, so it
makes no report of one and ingests nothing from it.

### A scan that outlasts its launch: `wait_seconds`, `collect`, `collect_pending_scans`

The launch waited for the run in full: the engine held it inline for 20 s
(`SCAN_INLINE_WAIT_SECONDS`) and the run was then collected for `CYBERENGINE_SCAN_TIMEOUT`
(600 s, `SCAN_COLLECT_SECONDS`), so a client that cannot hold a call that long never
got the run's id back. Nothing collected a scan whose run outlasted that wait: it stayed
`pending` with no verdict, no ingest, no report and no mail.

`POST /api/pentest/scan/` reads `url`, `consent`, `engagement_id`, `recipient_email` and
`wait_seconds`. The engine takes no scan type, page limit or list of further targets for a
scan, so the route has no field for one: a body that names one is launched as if it did not,
and the Penetration Testing page no longer offers them.

**`wait_seconds`** on `POST /api/pentest/scan/` is optional: a number of seconds from 0
to `SCAN_COLLECT_SECONDS`, how long the launch waits for the run in all. The engine is
asked to hold the launch inline for the smaller of it and 20 s, and the run is collected
for the rest (each read of the run bounded by the engine client's timeout). `0` is one
read of the run and then the 202; absent, the launch waits as it always has; a value
that is not a number of seconds in range is refused, 400, before anything is sent. The
202 for a run still going is `{scan_id, status: "pending", engine_run_id, detail,
status_url, collect_url}`: `status_url` is `/api/pentest/scans/<uuid>/`, `collect_url` is
`/api/pentest/scans/<uuid>/collect/`. The recipient a launch names is kept on the row
from the start (never served on a read), so a scan collected later is still mailed.

**`POST /api/pentest/scans/<uuid>/collect/`** (an admin or analyst who can see the scan,
as scan detail is scoped) reads the scan's run from the engine once, bounded, and
records how it ended. It is not a stop (`safety/stops.py`: a read of the engine and a
write of this record; it starts and stops nothing); it never sends a launch -- a
reconcile is the only route that does, for an `unknown` launch on an operator's request
-- and it never sends a Stop.

| The run's record says | The scan reads | Answered |
|---|---|---|
| not done, or done in a state this backend does not read | `pending`, untouched | 202 `{scan_id, status, engine_run_id, detail: "still running"}` |
| `completed` | the launch's own completion: the refusal check, the engagement re-authorised under its lock, `completed` with its verdict (the assurance ingest fires on commit), the report rendered, and mailed if the launch named a recipient | 200, the scan as detail serves it |
| `aborted` (stopped on the engine) | **`stopped`**: `error_message` "Stopped on the engine: <reason>" ("Ended by Athena because your site had trouble. ..." where the engine ended the run itself for the site), what the run had when it stopped kept in `engine_response`, no verdict, nothing ingested, no report, no mail | 200 |
| `failed` | `failed`: "Failed on the engine (<the error's type>). The engine's own log says why.", the partial result kept | 200 |
| the engine's own 404 (`No such scan run`) | `failed`: "the engine has no run <id>" | 200 |
| unreachable, any other status, an unreadable body, a 404 anything else wrote | `pending`, untouched | 503 `{detail}` |
| the scan is not `pending`, or names no run | unchanged | 409 `{detail, status}` |

Two collects of one scan (the dashboard's watch and the command, say) record its end
once: the end is claimed in one statement -- `collected_at` set on a row that is still
pending and unclaimed -- before anything is written, so the second answers 409 and
writes, ingests and mails nothing. A claim a dying process left lapses after
`COLLECT_CLAIM_SECONDS` (600 s). `collected_at` is served on every read.

**`stopped`** is a status of its own (migration `pentest.0020`): a run the engine stopped
before it finished is never `failed` (that reads as the engine's fault) and never
`completed` (a run that stopped looking has no verdict, whatever it found first).
A stopped scan has no report to render or send (`pdf/` and `email/` answer 409) and is
never ingested into the assurance record; what it had when it stopped is kept so the
coverage of what did run is not lost. A run that ends `aborted` inside the launch's own
wait is still recorded as the launch always recorded it (`failed`, "Scan aborted: ...",
HTTP 502); only a run collected after the launch has answered is recorded `stopped`.

**`python manage.py collect_pending_scans [--older-than-seconds N] [--limit N]`** runs
the same code for every `pending` scan that names a run, one bounded read each, prints
one line per scan, and exits non-zero while any scan stays pending for longer than
`--older-than-seconds` (default 0: any). Run it on a schedule beside
`deliver_owed_stops`: it is the backstop for a run nobody is watching. It never sends
a launch and never a Stop; a scan that names no run is listed and sent nothing.

**Reads.** `GET /api/pentest/scans/<uuid>/` and the rows of `GET /api/pentest/scans/`
serve the record: `uuid`, `target_url` (as shown: see below), `consent`, `status` (`pending`,
`completed`, `failed`, `stopped`, `unknown`), `verdict`, `verdict_label`, `created_at`,
`collected_at`, `engine_run_id`, `pdf_url`, `email_sent`, `error_message`, `stop` (the
Stop's reading, as before) and `engagement` (`{id, name, client_name, status}`); the
detail also serves `engine_response`, the list does not. The recipient's address is
never served. The preflight report (`PentestScan.assurance`) is not served either: it
carries the engine's own words about its errors (which quote the engine's host) and the
raw route measurements of the deployment's serving assets. A finding
(`GET /api/assurance/findings/`) serves `scan_uuid` and `engine_run_id`, the scan it
was last observed in; a deployment serves `engagement_id`, the authorisation it is
assessed under.

**A scan's target, as shown.** A scan keeps the URL it was launched with: the engine is
sent it whole, and a reconcile sends it again unchanged. Every place that shows it -- these
reads, the launch's, LLM launch's and reconcile's answers, both report renderers, the
e-mail, the admin, the log -- shows it with no credential it carries
(`pentest.models.target_shown`): the userinfo as `[withheld]`, every query value and
every `;param` value as `•••` with its name kept (every value, not those whose names look
like keys), and the fragment as `#•••`; a target that cannot be read is shown as `•••`.
What a scan says -- its errors, and the engine's answer kept for a reader -- says the
target that way, each `name=value` as `name=•••`, and withholds its login and each value
said on its own (`pentest.models.target_said`; a value said alone is withheld when it is
at least 8 characters and not a plain word, so a tenant's `?level=critical` cannot
rewrite the severity a verdict is read from).
`tests/test_no_target_credential_is_ever_shown.py` plants a key in each of those four
places of a standard scan and of an LLM scan and walks every shown site.

The defender gateway (`audit/middleware.py`) is sent a launch's target the same way.
It asks the engine's `/defend` about every request that is not a stop, with the
request's path, method, user agent, query string and body. The body was redacted by
key alone, and `url` names no secret, so a launch's target went to the engine as it was
typed. On `POST /api/pentest/scan/` (`url`) and `POST /api/pentest/llm-scan/`
(`base_url`), the target's field now reaches the engine as `target_shown` shows it, in
the query string too, in JSON, a form or multipart, at any depth and in every
duplicate. The target the view reads is also withheld wherever else the launch says it
(`target_said`). A launch body the gateway cannot read as a form or JSON, or one longer
than it reads, has every URL in it shown that way instead. The scheme, host, port and
path stay as they were, so the engine scores the same structure; a target that carries
no credential reaches it unchanged. The caller's `Authorization` and `Cookie` headers
were never sent and still are not. `tests/test_the_defender_is_sent_no_target_credential.py`
reads what a stub engine on loopback was sent off the wire, and checks that no stop is sent.

**The hybrid (the athena-dashboard).** This backend is the record and the governance
gate: the target's bounds, consent, the engagement's authority and window, the preflight
gate, the launch under the operator key with the scan's own launch key, and the
record of every end. The dashboard launches every scan through `POST /api/pentest/scan/`
with `wait_seconds: 0`, as the signed-in person; polls the ENGINE live by
`engine_run_id` (`GET /api/scans/{run_id}`); stops the engine DIRECTLY from its own stop
path, exactly as before, and only then mirrors the Stop to
`POST /api/pentest/scans/<uuid>/stop/` with the failsafe service token, best-effort and
never awaited -- the mirror's failure is shown, never a reason to wait; and asks for
the collect when its poll sees the run end. `collect_pending_scans` collects what no
dashboard watched. Nothing new sits on any stop path, here or there.

Two PRECONDITIONS for that:

1. `FAILSAFE_SERVICE_USER` must be an admin (above): otherwise the mirrored Stop cannot
   see a scan another person launched, and is answered 404.
2. The dashboard's engine key and this backend's `CYBERENGINE_OPERATOR_KEY` must both be
   platform-operator keys, or belong to the same tenant. The engine scopes
   `GET /api/scans/{run_id}` and `POST /api/scans/{run_id}/abort` to the tenant that
   launched the run, so a run launched under this backend's key is 404 to a dashboard
   key of another tenant: no live poll, and no direct Stop. The dashboard reads the run
   once, directly, before it offers a Stop, and says plainly when it cannot.

**Migration `pentest.0020`** adds `collected_at` as nullable (a plain `ADD COLUMN`) and
the `stopped` status. Rolling it back drops `collected_at`; a `stopped` row keeps its
status text, which code from before the migration reads as neither pending nor
completed, so it makes no report of one and ingests nothing from it.

## Secrets

Nothing belongs in source. A Google app password for the company mailbox and a
Django secret key were both committed as default arguments; the password must
be treated as disclosed and reissued, since removing it from the file does not
remove it from git history.

### What changed since last time, and the ready-made reports

Under `/api/assurance/deployments/<uuid>/economics/` (`assurance/economics/ready_reports_api.py`; spec, section
50): `scenarios/<uuid>/changes/` compares two recorded runs of one scenario and gives each cause (new holes, confirmed
repairs, prices, assumptions, insurance, evidence, another engine) its calculated share of the change; what chance in the
draw explains is not told as a change. `reports/eu-ict-costs/`, `reports/us-materiality/`, `reports/insurer/` and
`reports/board/` fill a form from what is recorded and leave open what is not. Each is a draft for a person to check, as
JSON or as a page to print. They record nothing, and no stop reads them.

### A first answer without an expert

`deployments/<uuid>/economics/money-places/` lists where money moves in a system, or a bill can grow, by what is
recorded of it: "seen" where a record says so, "perhaps" where only a name hints at it, and asked where nothing does.
A person takes or drops each, with a reason. `deployments/<uuid>/economics/guided/` then asks for the figures of a
ready scenario in plain words, the low and the high end before the likeliest. "I do not know" stays open or is marked
as an assumption, and no figure appears before enough is answered. Confirming the draft records a parameter set and
builds the scenario; the run is the usual one. `economics/range-practice/` holds ten practice questions, whose result
only the person sees (spec, section 54). No stop reads any of it.
