---
plan_id: 2026-12-31-01-55-45_offline-credentials
title: Offline publishing credentials
summary: Prove explicit generation, protected offline reopen and portable restoration.
status: past
created_at: 2026-12-31-01-55-45
---

# Offline publishing credentials

The user approved M02 following the documentation push. Use standard Go
primitives with caller-provided random protection keys. Keep M01 open free
of writes. Only generate a publishing key on request. Leave Tor and IPFS
installation keys and per-account Tox credentials to their protocol milestones.
No app changes, network service or release claim.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] ID-001 and API-001. Exercise a failing external call first, then generate,
      list, load and lock multiple accounts under the existing directory lock.
- [x] ID-002 and SEC-001. Authenticate bounded versioned records, verify the
      signing identity, preserve existing files and restore to another root.
- [x] PRV-001. Exercise damaged, swapped and missing records, wrong keys,
      cancellation, concurrent close and redaction. Verify clean shutdown.
- [x] Update contracts, run governance, race, offline integration and graph
      checks. Stop before M03. Record limitations and measured build size.

See [checks and limitations](../../journal/offline-credentials.md).
