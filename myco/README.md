# Public Go package

This directory owns the offline node lifecycle on Linux.

- `node_linux.go`: Open a node, claim an optional directory and signal shutdown.
- `node_test.go`: Check lifecycle, cancellation, contention, cleanup and allocations.
