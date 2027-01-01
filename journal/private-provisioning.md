# Private invitations and delayed delivery

M12a, M12b and M13 remain partial. The external module combines MSG-004, MSG-005, MSG-006 and API-002 using public operations only.

The four-member trial transferred a fresh organizer invitation individually over authenticated relay files. It repeated that step for two remaining peers after removal and three peers on rejoin. Each host used received bytes with a separately approved roster and fresh group sessions. A stale author and access by a removed member failed.

The mail trial rejected an unapproved peer, sent a one-use grant to the approved sender and closed the recipient. The sender transferred an encrypted packet to a consenting volunteer, then shut down. The recipient rejected damaged contents, accepted the original and lost the first receipt. After restart, duplicate pickup produced only a receipt. The volunteer host temporarily retained that reply in memory for a new transfer after the sender returned. Storage alone and a damaged reply both failed acceptance.

This is one process with isolated stores, an independent packet fixture and known identities and routing keys. The test driver compares sent and received bytes. Only the endpoints need the grant. The volunteer learns the relationship. This demonstrates neither independent interoperability nor automatic delivery, durable receipt storage or native Tox groups.

Bootstrap 20270101T035629.764908Z passed including symbol and socket checks, vet, races, 6,091/6,170 library statements and 96/96 exports. Focused races passed twice, as did the race consumer and Go 1.24 suite and consumer. The ordinary consumer grew by 10,355 bytes to 6,439,079 with no change to library code. Ten filtered runs including launcher had a median of 392.57 ms and peak child RSS of 13,556 KiB.
