# Local build tooling

- `bootstrap.py`: Dispatch setup and read-only checks to the selected version.
- `bootstrap-v1.py`: Verify the framework, Python dependencies and staged Git hook.
- `pipeline.py`: Bootstrap, run tests, gate compilation and report stage outcomes.
