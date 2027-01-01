# Offline qualification at afab8d1

Six of the thirty rows through M13 have their documented local result. M00, M01, M02, M05a, M06a and M06c are complete. The other 24 rows remain partial. The [earlier readiness audit](trial-readiness.md) predates scheduled directory replacement and the integrated private consumer trials.

## Reproduction

A new local Git clone of afab8d10ddc2e058cf9ed053c26eb49f91a97046 used the pinned framework checkout ba69eeb99ee8333d4a1ad349dd598b7d9d8b2b54. An archive alone failed the source gate because Git metadata was missing. The clone contained no reference tree or conversation file. Both modules passed go mod verify. Source governance checked 201 files. Linux amd64, Go 1.26.12, CGO disabled, Go environment overrides and workspaces disabled, proxy off, fresh build cache and previously downloaded dependencies.

The ordinary command in pipeline.yaml reproduced both static executables byte for byte. The consumer measured 6,445,320 bytes and the empty control 1,821,735. The consumer SHA-256 was c95d5eba17fcb1794f8be4d058b591d0f82761606965c77953da277f85a3c626. The 182 entries from go list -deps include the main package. External modules were edwards25519 v1.2.0, x/crypto v0.48.0 and x/sys v0.41.0. No reference checkout, sibling application, net/http or private test fixture appeared. The binary passed inspection and completed under scripts/offline.py with an empty environment except a nonexistent PATH.

Bootstrap 20270101T040507.243474Z passed socket controls, vet, races, 6,125/6,205 library statements and 6,507/6,614 combined. Its separate profile observed 96/96 exported operations. The lifecycle benchmark measured 175.6 ns, 752 bytes and two allocations per operation. See [process measurements](contact-hints.md) for the full scenarios. Startup on other devices, sustained connected load, idle power and network resource costs remain unmeasured.

## Gates

| Rows | Current limit and required evidence |
| --- | --- |
| M03a and M03b | [Timed rollover](scheduled-directory.md) still retires one service generation before starting its successor. The private stream source uses isolated fixtures. A separately implemented peer, independently supplied test trust material and a consenting isolated lab are needed to qualify the actual connector and inspect attempted destinations, DNS, circuit roles, outage, retries and shutdown. No local exit, listener for proxying or remote-selected dial is permitted. |
| M04 through M08 | After isolation, demonstrate independent authentication behind different NATs, native discovery, bounded cooperation, live replica handoff and browser results. Repeat the [withdrawal and recovery trial](../docs/TESTING.md#first-controlled-trial) with independent operators. Two local processes cannot establish these facts. |
| M09 through M12 | [Relay replacement](scheduled-withdrawal.md) assumes current routing keys. A permanent Tox ID alone still cannot initiate this exchange. Establish a compatible cold discovery path with an independent implementation. A substitute needs an explicit decision. Files, recordings, [groups and delayed text](private-provisioning.md) are bounded trials. |
| M13 | Repeat supported scenarios through the shipping public package on the qualified transports after M08b and M09b. Passing the offline operation check does not qualify a live service. |

No consenting participant inventory or independent lab configuration was available for this run. Keep deployment details and all credentials outside Git. No public traffic or operator trial ran. No unattempted observation counts as a success.
