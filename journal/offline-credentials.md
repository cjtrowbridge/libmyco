# M02 offline publishing credentials

2026-12-31 on Linux amd64 with Go 1.24.4. The separate consumer initially
failed to compile on missing Accounts, GenerateCredentials and LoadAccount.
After implementation, python3 scripts/bootstrap.py --run passed both source
checks, static analysis, tests, race detection, compilation and the external
consumer. Three additional runs with coverage reported 92.1% of statements.
The consumer measured 2,943,400 bytes against a 1,558,842 byte empty control
and the previous 1,987,694 byte lifecycle consumer. The difference includes
the test driver. No external Go modules or runtime processes were added.

The consumer used disposable directories and separate random keys. It
checked two accounts, wrong credentials, locked export, damaged backup,
restart, missing account and verified restoration under a fresh local key.
Package tests covered signature continuity, duplicate import, corruption,
unsafe file modes, symlinks, cancellation before link, incomplete staging,
concurrent close, secret markers and one active signer among 100 stored
accounts. A fixed synthetic export from Python cryptography 43.0.0 checked
compatibility independently of the Go writer.

One node mutex serializes these local operations with close. No background
worker or duplicate account database was needed. Public filenames are hints.
The account ID is the Ed25519 public key. Only the publishing key is present.
Other roles are deferred until their protocols need them. No IPNS, Tor,
Tox, physical power-loss trial, app integration or security audit is claimed.
Use disposable credentials pending independent review. Recovery requires
the export and independent recovery key. No rotation or revocation yet.
