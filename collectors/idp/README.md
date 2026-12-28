# Sign-in collector

A small program you run yourself. It reads the sign-in log you exported from your own sign-in
service, signs each finished sign-in with a key of its own, and sends the signed records. With
them, the record of an agent's action can show which person signed in before it.

It holds no password and no token of your sign-in service, and never contacts it.

Run it from a copy of this repository.

1. `python -m collectors.idp.collect_sign_ins new-key KEY.pem` makes the key and prints the line for the
   service's keyring. Put your issuer in it. A key speaks only for the issuers it is bound to.
2. Export the log: from Okta the System Log (`okta`), from Microsoft Entra ID the sign-in log
   as JSON (`entra`), from Keycloak the login events as JSON (`keycloak`).
3. `python -m collectors.idp.collect_sign_ins read LOG --format okta --issuer https://you.okta.com
   --deployment UUID --session-hours 8 --key KEY.pem --out RECORDS.jsonl`. This opens no connection.
4. `python -m collectors.idp.collect_sign_ins send RECORDS.jsonl --to https://the-service.example.com`,
   with the credential of the route in `SIGN_IN_COLLECTOR_TOKEN`. It follows no redirect and uses no
   proxy.

What it prints: how many entries there were, how many were signed, which were left out and why,
and where an entry could not be read. It ends with 0, or with 3 where something was not read or
not sent. Sending the same log twice records nothing twice.

Three things it does not know, and says so each time: when a session ended (`--session-hours` is
your word), whether the log is whole, and whether the file is as your service wrote it.

- Okta's `user.session.start` is left out. Okta says that it does not prove a usable session.
  `user.authentication.sso` with the result `SUCCESS` counts.
- Entra ID's log names a person by the object id, which is not the `sub` of an ID token. Name the
  person the same way wherever a chain names them.
- Records are signed as `customer-signin-collector`: they say that the customer witnessed them.
  There is no signer for a collector that a third party runs.
