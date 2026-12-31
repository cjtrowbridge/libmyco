# Founding documentation review

The requested M00 baseline defines eight governing documents. It supersedes
the longer proposed file list. Keep protocol discussions under architecture,
observable constraints under requirements and their verification under testing.
The design treats existing projects as references for original work.

## Verification on 2026-12-30

A temporary local check scanned the eight Markdown files, outside fenced
examples. It resolved 147 local links, including 123 section links, against
the initialized checkout. All eight documents were reachable from the README.
The 20 distinct cross-document edges were acyclic, with a longest path of
four edges. AGENTS reached all six downstream documents. No local reference
tree or conversation export was a link target.

The 32 capability rows had ordered, acyclic prerequisites. Each of 47 unique
requirement IDs appeared once in the roadmap, linked to its defining section.
Each definition linked to a verification section. The check rejected mutations
for an authority cycle, orphan, invalid anchor, duplicate ID, missing mapping,
wrong requirement section, missing file, private path and milestone cycle.

The handoff review traced M01 to a clean importing program and the first real
test gate, M08 to independent provider discovery and M14 to a bounded research
decision. The proposed root Go import still requires a layout decision.
Prior art labels came from the sampled checkouts. External URLs were not
exhaustively tested and no product or security claim was validated.

Local bootstrap inspection passed all three prerequisites. The run passed
source governance for three Python files and explicitly skipped the unconfigured
library tests and compilation. No persistent checker was added. Start M01 with
the consumer import decision and a failing external test.
