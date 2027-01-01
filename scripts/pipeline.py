"""Run the host's configured commands after bootstrap.
Read argument lists with PyYAML, enforce the source gate before compilation,
and checkpoint stage outcomes without recording command arguments.
"""

from datetime import datetime, timezone
import json
import os
import re
from pathlib import Path
import subprocess
import shlex
import sys

import yaml


def check_coverage(path, record):
    """Count Go statements across packages without rounding the pass threshold."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != "mode: set":
        raise ValueError("Missing set-mode profile")
    counts = {}
    hits = set()
    for line in lines[1:]:
        block = re.fullmatch(r"(.+\.go:\d+\.\d+,\d+\.\d+) (\d+) ([01])", line)
        if block is None:
            raise ValueError("Malformed coverage block")
        location, count, hit = block.groups()
        if counts.setdefault(location, int(count)) != int(count):
            raise ValueError("Inconsistent statement count")
        if hit == "1":
            hits.add(location)
    total = sum(counts.values())
    covered = sum(counts[location] for location in hits)
    for location, count in counts.items():
        if count and location not in hits:
            record("Uncovered", f"{location} ({count} statements)")
    if total == 0:
        raise ValueError("No instrumented statements")
    record("Statements", f"{covered}/{total} ({covered / total:.2%}), minimum 95%")
    passed = covered * 100 >= total * 95
    library = {key: count for key, count in counts.items() if "/testdata/" not in key}
    if len(library) != len(counts):
        size = sum(library.values())
        if not size:
            raise ValueError("No library statements")
        reached = sum(count for key, count in library.items() if key in hits)
        record("Library statements", f"{reached}/{size} ({reached / size:.2%}), minimum 95%")
        passed = passed and reached * 100 >= size * 95
    return passed


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    report = Path("reports") / stamp
    report.mkdir(parents=True)
    events = []

    def record(stage, status):
        print(f"{stage}: {status}", flush=True)
        events.append({"stage": stage, "status": status})
        (report / "run.json").write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
        lines = [f"- {event['stage']} — {event['status']}" for event in events]
        (report / "run.md").write_text("# Bootstrap\n\n" + "\n".join(lines) + "\n", encoding="utf-8")

    os.environ.update(
        GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
        GOFLAGS="", CGO_ENABLED="0", GOCACHE=str(Path(".agentic-pipelines/go-cache").resolve()),
    )
    stage = "Configuration"
    try:
        config = yaml.safe_load(Path("pipeline.yaml").read_text(encoding="utf-8"))
        if not isinstance(config, dict) or set(config) != {"test", "compile"}:
            raise ValueError("Expected test and compile keys")
        for command in config.values():
            if not isinstance(command, list) or not command or not all(isinstance(arg, str) and arg for arg in command):
                raise ValueError("Use a nonempty argument list")
        gate = [sys.executable, "-B", "agentic-pipelines/scripts/check_source_governance.py"]
        offline = [sys.executable, "-B", os.path.abspath("scripts/offline.py")]
        wrapper = "-exec=" + shlex.join(offline)
        stages = [
            ("Source governance", gate),
            ("Socket control", offline + ["--control"]),
            ("Static analysis", ["go", "vet", "./myco/..."]),
            ("Consumer analysis", ["go", "-C", "tests", "vet", "./..."]),
            ("Coverage checks", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "scripts"]),
            ("Tests", [arg.replace("{report}", str(report)) for arg in config["test"]]),
            ("Benchmark", ["go", "test", "-run=^$", "-bench=^BenchmarkLifecycle$", "-benchtime=100ms", "./myco/..."]),
            ("Race tests", ["go", "test", "-race", "-count=1", "-timeout=60s", "./myco/..."]),
            ("Pre-build governance", gate),
            ("Compile", config["compile"]),
            ("External consumer", offline + ["artifacts/consumer"]),
        ]
        for stage, command in stages:
            record(stage, "running")
            env = os.environ.copy()
            if command[:2] == ["go", "test"]:
                command = command[:2] + [wrapper] + command[2:]
            if stage == "Race tests":
                env.update(CGO_ENABLED="1", CC="gcc")
            code = subprocess.call(command, env=env)
            if code in (-2, 130):
                raise KeyboardInterrupt
            if code:
                record(stage, f"failed ({code})")
                return code if code > 0 else 128 - code
            record(stage, "passed")
            if stage == "Tests":
                stage = "Statement coverage"
                if not check_coverage(report / "coverage.out", record):
                    record(stage, "failed")
                    return 1
                record(stage, "passed")
        for name in ("empty", "consumer"):
            size = (Path("artifacts") / name).stat().st_size
            record(name, f"{size} bytes")
        record("Pipeline", "complete")
        return 0
    except KeyboardInterrupt:
        record(stage, "interrupted")
        return 130
    except (OSError, ValueError, yaml.YAMLError) as error:
        record(stage, f"failed ({type(error).__name__})")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
