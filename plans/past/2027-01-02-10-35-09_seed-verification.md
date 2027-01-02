---
plan_id: 2027-01-02-10-35-09_seed-verification
title: Verify signed Tor bootstrap documents over a provisioned first hop
summary: M03a, M03b, M13 under NET-001, NET-003 and SEC-001. Use the authorized read-only validation path and independently pinned authority roster.
status: past
created_at: 2027-01-02-10-35-09
---

# Verify signed Tor bootstrap documents over a provisioned first hop

M03a, M03b, M13 under NET-001, NET-003 and SEC-001. Use the authorized read-only validation path and independently pinned authority roster. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Test the library seed retrieval path against an authenticated public directory and verify the resulting signed consensus. Never publish, follow redirects or trust returned roster data.
- [x] Compare successful socket traces with forced connection failure. Verify framing, quorum and rejection behavior offline.
- [x] Replay the retrieved documents through the external public API under socket denial. Verify wrong-key and damaged-data rejection across restart.
- [x] Run the pipeline, record costs and distinguish provisioned from unprovisioned startup.

[Evidence and limits](../../journal/seed-verification.md)
