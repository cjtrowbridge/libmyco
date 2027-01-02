# Verified public Tor seed and external directory replay

On January 2, 2027, two read-only Linux amd64 runs obtained 3,725,422
consensus bytes and nine pinned authority certificates via the library's
DirectorySeed.Initial. Each used two dedicated first-hop circuits at one
provisioned numeric guard. The [fixed paths](https://spec.torproject.org/dir-spec/general-use-http-urls.html)
were the current microdescriptor consensus and all authority certificates.
The relay provided no trust anchors. Verification with the nine compiled
identity pins yielded 10,341 relays, method 38, and the same signed
digest as the separately verified 18:00 UTC CollecTor reference.

The first run took 6.28 seconds. The first attempt to save a replay
fixture failed during the first download after 15.84 seconds. A separate
invocation succeeded in 7.20 seconds. Each test selected its own relay.
Forcing ENETUNREACH on connect stopped the test after one attempt.
Linux strace recorded one signed guard endpoint per run and two IPv4 TCP
connections on success, one on each failure. No other traced socket calls
appeared. No operator was asked to simulate a fault.

The test writes the compiled authority list separately from the verified
response in the ignored working directory. The external consumer test
imports only the public package and standard library. Under socket denial
it initialized a disposable installation with the downloaded documents,
closed and reopened it, rejected a different key, a shortened roster and
one changed byte in the signed consensus, then accepted the original
documents with matching validity times. Two runs passed.

The seed's endpoint and relay keys came from an authenticated reference
fixture. The result does not establish deployment provisioning, an entire
cold microdescriptor download, continuous refresh or inbound hosting.
The shipping consumer gains no dialer. M03a, M03b and M13 remain partial.

Bootstrap 20270102T183652.796237Z passed with socket controls, race tests,
6,273/6,359 library statements (98.65%), 6,666/6,782 overall (98.29%)
and 96/96 consumer exports. Focused races passed twice. The replay also
passed with race detection and with Go 1.24.4. The minimum-version suite
and standalone consumer passed. The Go 1.26.12 consumer remained
6,445,752 bytes. Ten offline runs including the launcher had median time
383.935 ms and maximum child RSS 15,580 KiB. These measurements omit
the separate tagged fixture, directory capture and live network costs.
