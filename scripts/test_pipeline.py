"""Check the bootstrap coverage gate against synthetic Go profiles.
Run the stage dispatcher with fake commands so failures cannot compile anything.
"""

from pathlib import Path
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import offline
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

    def test_inherited_socket(self):
        def stat_result(number, target):
            mode = stat.S_IFSOCK if number == target else stat.S_IFIFO
            return os.stat_result((mode,) + (0,) * 9)

        for fd in range(3):
            with patch("offline.os.closerange"), patch("offline.os.fstat") as info:
                info.side_effect = lambda number: stat_result(number, fd)
                self.assertFalse(offline.clean_descriptors())
                info.assert_called_with(fd)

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
                with (patch.object(pipeline, "check_coverage", return_value=True),
                      patch.object(pipeline, "offline_symbols", return_value=True)):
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


class OfflineSymbolTests(unittest.TestCase):
    def test_inventory(self):
        base = f"  101 T main.main\n  102 T {pipeline.PUBLIC}.Open\n"
        events = []

        def scan(data):
            with patch.object(pipeline.subprocess, "check_output", return_value=data):
                return pipeline.offline_symbols("consumer", lambda *e: events.append(e))

        self.assertTrue(scan(base + "  103 T net.Pipe\n"))
        for bad in ("", "101 T main.main", base.replace(" T ", " D ")):
            with self.assertRaises(ValueError):
                scan(bad)
        for name in ("net.(*Dialer).DialContext", "net.(*Resolver).lookupIP",
                     "net/http.ProxyFromEnvironment", "net.ListenTCP", "syscall.socket",
                     "net.(*ListenConfig).ListenPacket", "syscall.Connect"):
            self.assertFalse(scan(base + "  103 t " + name))
            self.assertEqual(events[-1], ("Unexpected network function", name))

    def test_stop_before_consumer(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder / "pipeline.yaml").write_text("test: [go, test]\ncompile: [build]\n")
            with (patch.object(pipeline, "Path", side_effect=lambda name: folder / name),
                  patch.object(pipeline, "check_coverage", return_value=True),
                  patch.object(pipeline, "offline_symbols", return_value=False),
                  patch.object(pipeline.subprocess, "call", return_value=0) as run,
                  patch.dict(pipeline.os.environ), patch("builtins.print")):
                self.assertEqual(pipeline.main(), 1)
            self.assertEqual(run.call_args.args[0], ["build"])
            report = next(folder.glob("reports/*/run.md")).read_text()
            self.assertIn("Offline consumer symbols — failed", report)
            self.assertNotIn("External consumer", report)


class ConsumerCoverageTests(unittest.TestCase):
    def test_method_locations_and_child_evidence(self):
        line = pipeline.PUBLIC + "/unit.go:8: Close 100.0%\n"
        other = pipeline.PUBLIC + "/unit.go:15: Close 20.0%\n"
        unrelated = pipeline.PUBLIC + "/internal/foo/foo.go:1: Close 0.0%\n"
        private = pipeline.PUBLIC + "/unit.go:2: local 0.0%\n"
        baseline = line + other + unrelated + private
        events = []
        record = lambda *e: events.append(e)
        self.assertTrue(pipeline.check_exports(baseline, other + line, record))
        self.assertIn(("Consumer exports", "2/2"), events)
        self.assertFalse(pipeline.check_exports(baseline, line + unrelated, record))
        self.assertFalse(pipeline.check_exports(baseline, line + other.replace("20.0", "0.0"), record))
        self.assertIn(("Unexercised export", "unit.go:15: Close"), events)
        self.assertFalse(pipeline.check_exports(line, other + line, record))

    def test_invalid_exports(self):
        row = pipeline.PUBLIC + "/file.go:1: Open 10.0%\n"
        for bad in ["", row + row, row.replace("10.0%", "NaN"), row.replace(":1:", ":0:"),
                    row.replace("Open", "open"), row.replace(" 10.0%", "")]:
            with self.assertRaises(ValueError):
                pipeline.exported_functions(bad)

    def test_probe_is_offline_and_isolated(self):
        row = pipeline.PUBLIC + "/unit.go:1: Open 90.0%\n"
        with tempfile.TemporaryDirectory() as root:
            with patch.object(pipeline.subprocess, "run") as run:
                with patch.object(pipeline.subprocess, "check_output", return_value=row):
                    ok = pipeline.probe_consumer(Path(root), ["offline"], lambda *_: None)
            self.assertTrue(ok)
            build, probe, merge = run.call_args_list
            self.assertIn("-cover", build.args[0])
            self.assertEqual(probe.args[0], ["offline", build.args[0][-2]])
            self.assertIn("-i=" + probe.kwargs["env"]["GOCOVERDIR"], merge.args[0])
            self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))
