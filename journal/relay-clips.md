# Short recordings on the paired relay

M10b, M11a, M11b and M13 remain partial. MSG-004, AV-001, AV-002 and RES-001 gained offline evidence.

TestAV001PublishedClips carried 9,575 synthetic mono samples at 16 kHz and two 96×64 YUV frames on scheduled fixture circuits. The external consumer decoded both formats. Each direction stays within 49 cells, including seven for setup and offer and up to 14 chunks of 1,371 bytes at three cells each. Both sides must provision the matching budget. A mismatch can interrupt the exchange. The receiver must explicitly approve the file.

TestMSG004RelayProgress, TestMSG004RelayStop and TestNET002ExcessRelayBudget checked ordering, interruption after progress, cleared backing storage, released reservations and excess work. The consumer also refused an offer and rejected a damaged final acknowledgment. No playback, sustained call, arbitrary forwarding or live compatibility is established.

Bootstrap 20270101T034618.539274Z passed under socket denial, including vet, races, 6,051/6,130 library statements and 6,433/6,539 combined. The missed relay file line in the [prior review](relay-decision.md) now ran. Focused races passed twice, along with Go 1.24 tests and consumer, the race consumer and all 96 public operations. The CGO-free consumer measured 7,428,824 bytes against an empty 1,821,735. Ten filtered runs including launcher took a median 261.915 ms with peak child RSS 14,308 KiB. These are local measurements.
