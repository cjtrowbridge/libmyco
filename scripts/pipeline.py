"""Run the host's configured commands after bootstrap.
Read argument lists with PyYAML, enforce the source gate before compilation,
and checkpoint stage outcomes without recording command arguments.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import yaml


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
        stages = [
            ("Source governance", gate),
            ("Static analysis", ["go", "vet", "./myco/..."]),
            ("Consumer analysis", ["go", "-C", "tests", "vet", "./..."]),
            ("Tests", config["test"]),
            ("Race tests", ["go", "test", "-race", "-count=1", "-timeout=60s", "./myco/..."]),
            ("Pre-build governance", gate),
            ("Compile", config["compile"]),
            ("External consumer", ["artifacts/consumer"]),
        ]
        for stage, command in stages:
            record(stage, "running")
            env = os.environ.copy()
            if stage == "Race tests":
                env.update(CGO_ENABLED="1", CC="gcc")
            code = subprocess.call(command, env=env)
            if code in (-2, 130):
                raise KeyboardInterrupt
            if code:
                record(stage, f"failed ({code})")
                return code if code > 0 else 128 - code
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
