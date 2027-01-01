# Local build tooling

- `bootstrap.py`: Dispatch setup, read-only checks or a full run to the selected version.
- `bootstrap-v1.py`: Select the module's development toolchain for the run and verify the framework, Linux tools, Python and repository Git hook.
- `pipeline.py`: Gate the source, vet both modules, measure and gate library statement coverage, test lifecycle and races, build and exercise the CGO-free consumer and measure binary sizes.
- `test_pipeline.py`: Verify exact cross-package statement counts, invalid profiles and build suppression.
- `offline.py`: Deny socket operations to offline acceptance binaries and exercise positive and negative controls.
