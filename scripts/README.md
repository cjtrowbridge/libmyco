# Local build tooling

- `bootstrap.py`: Dispatch setup, read-only checks or a full run to the selected version.
- `bootstrap-v1.py`: Verify the pinned framework, Linux Go tools, Python and repository Git hook.
- `pipeline.py`: Gate the source, vet both modules, test lifecycle and races, build and exercise the CGO-free consumer and measure binary sizes.
