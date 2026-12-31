# Public Go package

This directory owns the offline node lifecycle and separate publishing and onion credentials on Linux. The internal directory package tests Tor consensus authentication independently of the public API.

- `node_linux.go`: Open a node, claim an optional directory and signal shutdown.
- `node_test.go`: Check lifecycle, cancellation, contention, cleanup and allocations.
- `credentials_linux.go`: Generate, load, lock and transfer protected publishing keys.
- `storage_linux.go`: List and install credential records under the directory lock.
- `credentials_test.go`: Exercise offline recovery, key validation, corruption and shutdown.
- `storage_test.go`: Force filesystem errors and cancellation during account operations.
- `onion_linux.go`: Create and authenticate a separate offline v3 onion identity.
- `onion_test.go`: Check published address vectors, role separation and cancellation.
