# Local retention, pressure and consent

M07a and M07b are partial. M13 uses the public package to follow before
import, pin the first revision, reject unapproved sharing, approve a copy,
restart, check private claims, unpin, prune, unfollow and revoke a grant.
Other tests exercise two accounts, lock, independent grants, malformed
claim markers, cancellation and storage failure. The common stylesheet
survives pruning. The latest pointer remains protected even after unfollow.

An import one byte over quota left zero files. Exact capacity succeeded.
Reducing the limit to one byte preserved reads and duplicate imports while
rejecting new data. This checks logical accounting only. Physical exhaustion,
orphan reclamation, bandwidth, automatic network tracking, serving over Tor
and announcements still need evidence. The working defaults are provisional.

Linux amd64 Bootstrap `20261231T233119.674336Z` passed governance, vet,
tests, race, benchmark, CGO-disabled build and execution. Consumer 3,945,616
bytes, empty control 1,821,735. Coverage 1,066/1,073 (99.35%). Four earlier
defensive credential and pointer read errors remain. Two further directory
reads would require losing an open locked directory and a final cleanup
error requires a filesystem failure after successful verification and pointer
removal. Cleanup reports the error and can leave unreachable data.
