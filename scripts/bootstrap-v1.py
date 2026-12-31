"""Inspect or prepare libmyco's local Git and Python prerequisites.
Repair only an uninitialized submodule, local environment and repository hook.
Optionally start the pipeline with the same interpreter used for the hook.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FRAMEWORK = ROOT / "agentic-pipelines"
ENV = ROOT / ".agentic-pipelines" / "venv"
LOCAL = ENV / "bin" / "python"
INSTALLER = FRAMEWORK / "scripts" / "install_source_governance_hook.py"


def run(*args, **kwargs):
    result = subprocess.run(args, cwd=ROOT, **kwargs)
    if result.returncode in (-2, 130):
        raise KeyboardInterrupt
    return result.returncode


def framework_ready(check):
    status = subprocess.check_output(
        ["git", "submodule", "status", "--", FRAMEWORK.name], cwd=ROOT, text=True
    )
    if status.startswith("-") and not check:
        print("Initializing pinned framework", flush=True)
        if run("git", "submodule", "update", "--init", "--", FRAMEWORK.name):
            return False
        return framework_ready(True)
    return status.startswith(" ") and INSTALLER.is_file()


def go_ready(check):
    tools = ["go", "gofmt", "gcc"]
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise ValueError("Missing development tools: " + ", ".join(missing))
    output = subprocess.check_output(
        ["go", "env", "GOVERSION", "GOOS", "GOARCH"], cwd=ROOT, text=True,
        env=dict(os.environ, GOTOOLCHAIN="local", GOENV="off", GOWORK="off"),
    )
    version, system, arch = output.splitlines()
    print(f"{version} {system}/{arch}")
    major, minor = version.removeprefix("go").split(".")[:2]
    return (int(major), int(minor)) >= (1, 24) and (system, arch) == ("linux", "amd64")


def python_ready(check):
    if not ENV.resolve().is_relative_to(ROOT) or ENV.is_symlink():
        raise ValueError("unsafe local environment path")
    python = LOCAL if LOCAL.exists() else sys.executable
    probe = ["-B", "-c", "import yaml, sys\nsys.exit(yaml.__version__.split('.')[0] != '6')"]
    if run(python, *probe, stderr=subprocess.DEVNULL) == 0:
        return python
    if check:
        return None
    print("Preparing local PyYAML environment", flush=True)
    if not ENV.exists() and run(sys.executable, "-m", "venv", ENV):
        return None
    if not (ENV / "pyvenv.cfg").is_file():
        return None
    if run(LOCAL, "-m", "pip", "install", "PyYAML>=6,<7"):
        return None
    if run(LOCAL, *probe) == 0:
        return LOCAL
    return None


def hook_ready(check, python, framework):
    if not python or not framework:
        print("Hook blocked by prerequisites")
        return False
    path = subprocess.check_output(["git", "rev-parse", "--git-path", "hooks"], cwd=ROOT, text=True)
    hooks = (ROOT / path.strip()).resolve()
    if hooks != (ROOT / ".git/hooks").resolve() or not hooks.is_relative_to(ROOT):
        raise ValueError("custom hook path requires manual integration")
    command = [python, "-B", INSTALLER, "--repo-root", ROOT]
    if run(*command, "--check") == 0:
        hook = hooks / "pre-commit"
        if not os.access(hook, os.X_OK) and not check:
            print("Restoring executable hook permission")
            hook.chmod(hook.stat().st_mode | 0o100)
        return os.access(hook, os.X_OK)
    if check or run(*command):
        return False
    return run(*command, "--check") == 0


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--run", action="store_true")
    args = parser.parse_args()
    results = []

    def probe(label, function, *inputs):
        try:
            value = function(args.check, *inputs)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(error, file=sys.stderr)
            value = False
        results.append(bool(value))
        print("PASS" if value else "FAIL", label, flush=True)
        return value

    framework = probe("Pinned framework", framework_ready)
    probe("Go 1.24+ linux/amd64, gofmt and gcc for race tests", go_ready)
    python = probe("Python with PyYAML 6", python_ready)
    probe("Repository pre-commit hook", hook_ready, python, framework)
    print(f"Bootstrap: {results.count(True)} passed, {results.count(False)} failed", flush=True)
    if not all(results):
        return 1
    if args.run:
        return run(python, "-B", "scripts/pipeline.py")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Bootstrap interrupted", file=sys.stderr)
        raise SystemExit(130)
