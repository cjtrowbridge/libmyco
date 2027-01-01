# Compiled offline network inventory

M03b and M13 remain partial. NET-001, NET-002 and API-002 gained a regression check on the CGO-free external consumer.

Bootstrap runs Go's symbol inspector before the ordinary external consumer. The program must include main.main and the public library Open function. The check rejects known Go network function prefixes, including socket, listener, dialer, resolver and HTTP functions. The [previous HTTP build](reader-footprint.md) at 775b6bc failed with 23 matches. The build at 94b8890 passed with zero. The empty control failed its entry check and a stripped build failed inspection. No control binary ran for this comparison.

Bootstrap 20270101T035420.485807Z passed with 13 Python checks including simulated build suppression, socket controls, vet, races, 6,091/6,170 library statements and 96/96 exported operations. Consumer size stayed 6,428,724 bytes.

This checks known symbols in the selected build only. Inlining, raw syscalls, other packages and other builds limit what it can establish. Keep runtime denial, source review and the independent destination trial. No live traffic was used.
