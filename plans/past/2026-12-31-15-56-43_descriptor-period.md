---
plan_id: 2026-12-31-15-56-43_descriptor-period
title: Derive Tor descriptor-period credentials
summary: M03a period key and subcredential derivation for NET-001 and SEC-001 with an explicit dependency review.
status: past
created_at: 2026-12-31-15-56-43
---

# Derive Tor descriptor-period credentials

M03a period key and subcredential derivation for NET-001 and SEC-001 with an explicit dependency review. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Use pinned pure-Go filippo.io/edwards25519 for the standard group operations unavailable from crypto/ed25519. Preserve offline builds and Go 1.24, verify license, sums and import scope.
- [x] Match public derivation to independent fixture bytes and use standard Ed25519 verification on period signatures. Reject malformed identities and inconsistent signing material.
- [x] Document dependency setup, security review status and period selection limits. Run full Bootstrap and Go minimum tests.

[Evidence and limits](../../journal/descriptor-period.md)
