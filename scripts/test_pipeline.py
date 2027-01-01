"""Check the bootstrap coverage gate against synthetic Go profiles.
Run the stage dispatcher with fake commands so failures cannot compile anything.
"""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pipeline


class CoverageTests(unittest.TestCase):
    def test_threshold(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.out"
            for hit, total, expected in [(19, 20, True), (18999, 20000, False), (1, 1, True)]:
                path.write_text(f"mode: set\na.go:1.1,2.1 {hit} 1\nb.go:2.1,3.1 {total-hit} 0\n")
                events = []
                result = pipeline.check_coverage(path, lambda *event: events.append(event))
                self.assertEqual(result, expected)
                self.assertIn(f"{hit}/{total}", events[-1][1])

    def test_multiple_packages(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.out"
            data = ("mode: set\na.go:1.1,1.2 19 0\na.go:1.1,1.2 19 1\n"
                    "a.go:1.1,1.2 19 0\nb.go:1.1,1.2 1 0\nb.go:1.1,1.2 1 0\n")
            path.write_text(data)
            events = []
            self.assertTrue(pipeline.check_coverage(path, lambda *event: events.append(event)))
            self.assertEqual(len(events), 2)
            self.assertIn("19/20", events[-1][1])
            path.write_text(data + "a.go:1.1,1.2 20 1\n")
            with self.assertRaises(ValueError):
                pipeline.check_coverage(path, lambda *_: None)

    def test_shared_fixtures_cannot_mask_missing_coverage(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.out"
            fixture = "mode: set\nmyco/internal/testdata/torlab/lab.go:1.1,1.2 99 1\n"
            path.write_text(fixture)
            with self.assertRaises(ValueError):
                pipeline.check_coverage(path, lambda *_: None)
            for hit, passed in [(0, False), (1, True)]:
                path.write_text(fixture + f"myco/node.go:1.1,1.2 1 {hit}\n")
                events = []
                self.assertEqual(pipeline.check_coverage(path, lambda *e: events.append(e)), passed)
                self.assertEqual(events[-1][0], "Library statements")
                self.assertIn(f"{hit}/1 ", events[-1][1])
            path.write_text(fixture.replace("99 1", "99 0") + "myco/node.go:1.1,1.2 1 1\n")
            self.assertFalse(pipeline.check_coverage(path, lambda *_: None))

    def test_invalid(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.out"
            for data in ["", "mode: set\n", "mode: set\nbroken\n", "mode: set\nx.go:1.1,1.2 1 2\n"]:
                path.write_text(data)
                with self.assertRaises(ValueError):
                    pipeline.check_coverage(path, lambda *_: None)

    def test_gate_stops_build(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)

            def run(command, env):
                if command[0] == "measure":
                    Path(command[1]).write_text("mode: set\na.go:1.1,1.5 1 0\n")
                self.assertNotIn("forbidden-build", command)
                return 0

            config = {"test": ["measure", "{report}/coverage.out"], "compile": ["forbidden-build"]}
            with patch.object(pipeline, "Path", side_effect=lambda name: folder / name):
                (folder / "pipeline.yaml").write_text(pipeline.yaml.safe_dump(config))
                with patch.object(pipeline.subprocess, "call", side_effect=run):
                    with patch.dict(pipeline.os.environ), patch("builtins.print"):
                        self.assertEqual(pipeline.main(), 1)
                report = next(folder.glob("reports/*/run.md")).read_text()
                self.assertIn("Statement coverage — failed", report)
                self.assertNotIn("Compile", report)

    def test_socket_control_stops_pipeline(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder / "pipeline.yaml").write_text("test: [go, test]\ncompile: [forbidden]\n")
            with patch.object(pipeline, "Path", side_effect=lambda name: folder / name):
                with patch.object(pipeline.subprocess, "call", side_effect=[0, 1]) as run:
                    with patch.dict(pipeline.os.environ), patch("builtins.print"):
                        self.assertEqual(pipeline.main(), 1)
                self.assertEqual(run.call_args.args[0][-1], "--control")
                report = next(folder.glob("reports/*/run.md")).read_text()
                self.assertIn("Socket control — failed", report)
                self.assertNotIn("Tests", report)

    def test_offline_launchers(self):
        with tempfile.TemporaryDirectory(prefix="test root ") as root:
            folder = Path(root)
            (folder / "pipeline.yaml").write_text("test: [go, test, ./myco/...]\ncompile: [build]\n")
            with patch.object(pipeline, "Path", side_effect=lambda name: folder / name):
                with patch.object(pipeline, "check_coverage", return_value=True):
                    with patch.object(pipeline.subprocess, "call", side_effect=[0] * 10 + [1]) as run:
                        with patch.dict(pipeline.os.environ), patch("builtins.print"):
                            self.assertEqual(pipeline.main(), 1)
            commands = [call.args[0] for call in run.call_args_list]
            wrapped = [command[2] for command in commands if command[:2] == ["go", "test"]]
            self.assertEqual(len(wrapped), 3)
            for arg in wrapped:
                self.assertTrue(arg.startswith("-exec="))
                self.assertEqual(pipeline.shlex.split(arg[6:]), commands[1][:-1])
            self.assertEqual(commands[-1], commands[1][:-1] + ["artifacts/consumer"])
