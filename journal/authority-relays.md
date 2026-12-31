# M03a authority binding and relay extraction

Linux amd64 with Go 1.26.12. A synthetic v3 certificate chain reached a
signed microdescriptor consensus and two ordered IPv4 references. Tests
rejected altered certificates, a cross-signature from another key, malformed
relay data with a valid signature, missing quorum and digest substitution.
Rotating a pinned signing certificate invalidated the old signer. A test
exceeded the 20,000-entry limit and returned no partial list.

Bootstrap passed with 471/474 library statements and 100% directory coverage,
including the race detector and unchanged 3,133,776-byte consumer. The
Go 1.24.4 compatibility suite passed. No real authority list was installed.
No live circuits, full descriptor semantics or persistent guard state are
claimed. These internal operations cannot open a socket or enable an exit.
