# Bounded Tor microdescriptor pages

M03a, M03b, M13. The cold seed, installed primary and opt-in mirror
test share a fixed GET, flow control, bounded framing and exact signed
digest verification. Every successful worker step checks the epoch again
before committing a whole page. The public mirror fixture uses separate
three-hop circuits. The library still has no public dialer.

The January 2 method 38 fixture had 10,341 descriptors. For that snapshot
an empty cache requires 81 successful pages at 128 hashes each, down from
1,293 at eight. This is arithmetic, excluding retries. A full request
uses 12 relay data cells. The per-page body ceiling grew from 20 KiB to
256 KiB, with 2 KiB of headers and 600 total reply cells. The raw cache
ceiling stays at 16 MiB. A larger valid page can still be refused. Other
application limits remain unchanged.

## Evidence

The tagged TestPublicGuardPage removed 128 entries in memory from a
complete authenticated cache. One library DescriptorSync.Step obtained
59,313 bytes in one page, identical to the previously verified records.
The traced run took 1.94 seconds including local setup. Linux strace
recorded one IPv4 TCP connection to a signed Guard endpoint, with no
additional socket attempts in the traced set. This run used the
already provisioned primary and a warm cache. It establishes neither
unprovisioned startup nor reliability across all directory mirrors.

TestNET001Microdescriptors used a signed 132-relay fixture and verified
both exact requests, flow credit, cancellation, atomic rejection, cache
budget exhaustion and retirement. Tests for hosted readers now check one
complete 12-entry seed response. TestNET002DirectoryLimits previously
stalled on the newly required acknowledgement at cell 50. The peer now
verifies acknowledgements and actually reaches the 120-cell service
descriptor limit. The focused channel tests went from 15.302 to 0.242
seconds in two local runs. This change removes a fixture timeout.

Bootstrap 20270102T183236.284339Z passed under Go 1.26.12 on Linux
amd64, including socket controls, 6,277/6,364 library statements (98.63%),
6,670/6,787 overall (98.28%), race tests and all 96 external operations.
Focused race tests passed twice. The Go 1.24.4 suite and consumer passed.
The ordinary consumer measured 6,445,752 bytes, 64 fewer than the prior
build. Ten offline launches including the filter had a median of 360.395 ms
and maximum child RSS of 13,664 KiB. These exclude connected workload.
