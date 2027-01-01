---
plan_id: 2026-12-31-19-50-30_reader-footprint
title: Keep the XML service independent of HTTP clients
summary: M03b, M07c and M13. Verify WEB-002, NET-002 and RES-001 by removing unused client machinery from the restricted service.
status: past
created_at: 2026-12-31-19-50-30
---

# Keep the XML service independent of HTTP clients

M03b, M07c and M13. Verify WEB-002, NET-002 and RES-001 by removing unused client machinery from the restricted service. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Check the restricted request grammar against browser and native examples.
- [x] Exercise byte limits and refusal before lookup, then compare compiled dependencies and sizes.
- [x] Verify coverage, consumer, races and minimum Go version. Record remaining limitations.

[Evidence and limits](../../journal/reader-footprint.md)
