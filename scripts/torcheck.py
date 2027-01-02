"""Provision only public Tor test fixtures from Tor Project CollecTor.
Run separately from both the offline pipeline and the onion client.
"""

import argparse
import datetime
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".agentic-pipelines/tor-check"
RECENT = "recent/relay-descriptors/"


def fetch(path, limit):
    command = [
        "curl", "-q", "--fail", "--silent", "--show-error", "--max-time", "90",
        "--max-filesize", str(limit), "--noproxy", "*", "--proto", "=https",
        "https://collector.torproject.org/" + path,
    ]
    return subprocess.check_output(command)


def latest(index, pattern):
    names = re.findall(pattern, index)
    if not names:
        raise SystemExit("Missing CollecTor entry")
    return max(names)


def save(name, data):
    temp = WORK / (name + ".partial")
    temp.write_bytes(data)
    temp.replace(WORK / name)


def prepare():
    os.umask(0o077)
    WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = (ROOT / "myco/internal/channel/public_test.go").read_text()
    pins = re.findall(r'"([A-F0-9]{40})"', source)
    if len(set(pins)) != 9:
        raise SystemExit("Check the test authority list")
    directory = RECENT + "microdescs/consensus-microdesc/"
    index = fetch(directory, 2 << 20).decode()
    name = latest(index, r"[0-9-]{19}-consensus-microdesc")
    save("consensus", fetch(directory + name, 8 << 20))
    index = fetch(RECENT + "certs/", 1 << 20).decode()
    for pin in pins:
        name = latest(index, pin + r"-[0-9-]{19}")
        save(pin, fetch(RECENT + "certs/" + name, 16384))
    if (WORK / "cache").exists():
        return
    first = datetime.datetime.now(datetime.timezone.utc).date().replace(day=1)
    month = (first - datetime.timedelta(days=1)).strftime("%Y-%m")
    archive = "archive/relay-descriptors/microdescs/microdescs-" + month + ".tar.xz"
    save("seed.tar.xz", fetch(archive, 128 << 20))
    command = ["tar", "-xOf", WORK / "seed.tar.xz", "--wildcards", "*/micro/*"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        data = process.stdout.read((24 << 20) + 1)
        if len(data) > 24 << 20:
            process.kill()
            raise SystemExit("Oversized seed")
        if process.wait() or not data:
            raise SystemExit("No public microdescriptor seed")
    save("cache", data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare"])
    parser.parse_args()
    prepare()
