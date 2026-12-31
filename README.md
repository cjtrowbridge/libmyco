# libmyco
The myco library

## Bootstrap pipeline

Bootstrap prepares the checkout, runs tests, checks source governance and
compiles libmyco in that order. This is boilerplate. Tests and compilation
are skipped until their commands are set in [pipeline.yaml](pipeline.yaml).

| VS Code action | Terminal command | Behavior |
| --- | --- | --- |
| Bootstrap (F5 or default build task) | `python3 scripts/bootstrap.py --run` | Set up and run the pipeline once |
| Bootstrap setup | `python3 scripts/bootstrap.py` | Check and repair prerequisites |
| Bootstrap check | `python3 scripts/bootstrap.py --check` | Inspect without changes and exit nonzero if anything is missing |

Run from the repository root on Linux with Git and Python 3.10+.
Bootstrap initializes the pinned submodule if missing. It uses PyYAML 6
when available or installs it in `.agentic-pipelines/venv` using Python's
venv and pip. First setup may require network access. No administrator
privileges or inference service are needed. Bootstrap installs a staged
source check in `.git/hooks/pre-commit` and chains an existing hook.
Custom hook paths require manual integration.

## Connecting the library

Replace each `null` in `pipeline.yaml` with a YAML list containing the
executable and its arguments. Commands run directly from the repository
root. Declare new source roots and languages in `source-governance.yaml`.
A failed test or source check blocks compilation. Inspect the terminal
and ignored `reports/<timestamp>/run.json` and `run.md` for stage outcomes.

For future local inference only, copy `api.sample.yaml` to ignored
`api.yaml` and follow the [local inference playbook](agentic-pipelines/playbooks/how_to_configure_local_inference.md).
