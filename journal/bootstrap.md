# Bootstrap verification

On 2026-12-30 the host adopted agentic-pipelines at `ba69eeb`.
The repository had no library sources or build manifest. Both command slots
remain null until a toolchain is selected. No model package or API preflight
applies to this deterministic host pipeline.

On Linux with Python 3.13, the initial read-only check reported the missing
hook. Setup installed it, repeated setup converged, and the default command
passed source governance with both unconfigured stages visibly skipped.

A temporary Git checkout verified hook preservation on a symlink conflict,
repeat setup, staged checks, successful command ordering, test failure,
interruption (130), and invalid source blocking compilation. The VS Code
launch command matched the default task arguments. Verification ran via
the terminal without opening VS Code. See [TODO](../TODO.md) for follow-up.
