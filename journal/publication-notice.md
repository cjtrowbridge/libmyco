# Publication notifications

M07a M13 API-001 API-002 REP-001 TST-002 RES-002. WatchPublications shares a single lazy channel. Register before reading and register again before rescanning. Close also wakes waiters. Check Done to distinguish shutdown. No publication data, event backlog or worker is retained for subscribers.

TestAPI002PublicationWatch and TestAPI002NoticeRace exercise 24 readers, five changes with no reader draining, canceled and duplicate writes, protected and successful pruning, and shutdown. TestREP003ScheduledReplica checks the background import. The external consumer observes a concurrent import of a child publication, rejects stale or damaged inputs and reopens the store. These are isolated checks. No live update claim.

Bootstrap 20270101T031024.058143Z passed under socket denial including race, vet, 94/94 public calls, 5839/5919 library statements (98.65%) and 6219/6326 including fixtures (98.31%). All added library statements ran. See the [previous coverage review](published-relay.md) for unchanged misses. Repeated focused race, race consumer and local minimum Go tests passed. The CGO-free consumer measured 7,400,353 bytes against 1,821,735 empty. Ten wrapped invocations had median 288.16 ms and largest reported child peak 14,068 KiB including launcher overhead. These are whole scenario costs on the development machine.
