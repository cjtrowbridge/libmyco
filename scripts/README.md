# Local build tooling

- `torcheck.py`: Provision public directory inputs for the opt-in connectivity test only.
- `bootstrap.py`: Dispatch setup, read-only checks or a full run to the selected version.
- `bootstrap-v1.py`: Select the module's development toolchain for the run and verify the framework, Linux tools, Python and repository Git hook.
- `pipeline.py`: Gate the source, vet both modules, measure and gate library statement coverage, test lifecycle and races, inspect the CGO-free consumer for unexpected network functions, run it under socket denial, compare exported operation coverage and measure ordinary binary sizes.
- `test_pipeline.py`: Verify exact cross-package statement counts, invalid profiles, external operation evidence, offline symbol checks, execution and build suppression.
- `offline.py`: Drop inherited descriptors beyond standard streams, reject socket-backed standard streams, deny socket operations to offline acceptance binaries and exercise positive and negative controls.
