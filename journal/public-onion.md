# Public onion client trial

On 2027-01-02 the tagged Linux amd64 client reached the
[Tor Project website](https://onion.torproject.org/) through its v3
onion address. A HEAD of the root returned HTTP 200 in 8.10 seconds with
temporary stage diagnostics, 8.51 seconds after removing them and 5.63
seconds under syscall tracing. Times include local verification with a
warm cache. These are individual observations. Multiple other attempts
failed during circuit establishment or rendezvous.

## Inputs and scope

CollecTor supplied the 18:00 UTC method 38 consensus, authority
certificates and archive seed over ordinary HTTPS as separate public test
fixtures. November and December seeds matched 2,507 descriptors. An initial
128 fetched over Tor brought the count to 2,635. The repeatable script uses the previous
month and reuses cached data. Two runs filled the remaining 7,706 over
Tor in 65 and four attempts respectively. The first stopped at its six
failure limit. Every page required all requested digests. All 10,341
signed relay entries had verified microdescriptors before the website
check. No relay list, raw descriptor, guard trace or test binary is
committed. This does not validate cold startup without external fixtures.

One HTTP 200 directory reply declared identity content encoding. Accept
that encoding once. Reject duplicates, compression and transfer coding.
The 26,111-byte service descriptor advertised eight introductions.
Accept larger authenticated service replies within 50,000 bytes, verify
both layers and certificates, handle the omitted final newline and
match supported entries to the same signed directory. The observed
148-byte rendezvous payload carried a valid 64-byte proof. Require the
full proof for either length. Offline controls cover altered proof,
unsupported entries, excess entries, envelope size and ambiguous encoding.

## Destination evidence

Linux strace 6.13 followed all test threads. The successful run made three
IPv4 TCP connects to a single numeric endpoint verified against the Guard
flag and OR port in that consensus. A failed live attempt made one.
With ENETUNREACH injected on connect, exactly one attempted guard
connection failed. No additional traced socket calls, DNS queries, listener
or alternate route appeared. This observation covers the tagged onion
test only. A different guard may be sampled on each invocation. No
Wikipedia, third-party exit, live service publication or app deployment
was tested here. M03a and M03b remain partial. The shipping consumer
still needs live hosting, isolation, outage and independent peer trials.

## Offline regression

Bootstrap 20270102T182442.910445Z passed with Go 1.26.12, socket denial,
race tests, 6,280/6,366 library statements (98.65%), 6,662/6,775 overall
(98.33%) and 96/96 consumer exports. The consumer measured 6,445,816 bytes
and the empty control 1,821,735 bytes. The tagged dialer is excluded.

A repeat bootstrap passed at 6,279/6,366 library statements (98.63%).
Focused race tests passed twice. Go 1.24.4 passed the minimum-version
suite and external consumer. Ten offline consumer runs including the
launcher had median elapsed time 379.695 ms and maximum child RSS
15,476 KiB. The separate consumer race build passed. These costs exclude
the test directory cache, network traffic and live process overhead.
