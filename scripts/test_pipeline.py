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
