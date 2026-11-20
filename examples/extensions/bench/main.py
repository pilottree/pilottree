#!/usr/bin/env python3
"""An example extension module for PilotTree: devices on a workbench.

The whole conversation with PilotTree is here. The module is started for
each thing asked of it. It reads one line of JSON from its standard input
and writes lines of JSON to its standard output:

    {"log": "…"}                 something to show while it works
    {"result": {…}}              the end: what it came to
    {"error": "…"}               the end: what went wrong

It decides no permission: what reaches it was allowed already.
"""

import json
import os
import pathlib
import re
import sys

DEVICES = pathlib.Path(os.environ.get("HOME", ".")) / "devices"


def say(message):
    print(json.dumps(message), flush=True)


def device_of(node):
    """The directory a node stands for: named by what was found."""
    name = str(node.get("attrs", {}).get("device") or node.get("name", ""))
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", name):
        raise ValueError("the node does not name a device: its `device` attribute is missing")
    path = DEVICES / name
    if not path.is_dir():
        raise ValueError(f"there is no device {name} on this bench")
    return path


def discover():
    # So that there is something to see on a machine that has none.
    if not DEVICES.exists():
        first = DEVICES / "sensor-1"
        first.mkdir(parents=True)
        (first / "model").write_text("X-200\n")
        (first / "firmware").write_text("1.4.0\n")
        (first / "log").write_text("boot ok\n")
    items = []
    for path in sorted(DEVICES.iterdir()):
        if path.is_dir():
            items.append({
                "key": path.name,
                "type": "ext.bench.device",
                "name": path.name,
                "attrs": {"device": path.name},
            })
    return {"items": items}


def identify(device, params):
    model = (device / "model").read_text().strip()
    firmware = (device / "firmware").read_text().strip()
    return {"summary": f"{model}, firmware {firmware}", "output": f"model {model}\nfirmware {firmware}\n"}


def read_log(device, params):
    lines = (device / "log").read_text().splitlines()
    wanted = max(1, int(params.get("lines", 50)))
    shown = lines[-wanted:]
    return {"summary": f"{len(shown)} lines", "output": "\n".join(shown) + "\n"}


def flash(device, params):
    version = params["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("a firmware version is three numbers, as in 1.5.0")
    before = (device / "firmware").read_text().strip()
    say({"log": f"erasing {before}"})
    (device / "firmware").write_text(version + "\n")
    say({"log": f"writing {version}"})
    with (device / "log").open("a") as log:
        log.write(f"flashed {version} (was {before})\n")
    if params.get("verify", True):
        if (device / "firmware").read_text().strip() != version:
            raise ValueError("what was read back is not what was written")
        say({"log": "read back: the same"})
    return {"summary": f"{device.name} now runs {version} (was {before})", "output": ""}


OPERATIONS = {"identify": identify, "read_log": read_log, "flash": flash}


def main():
    asked = json.loads(sys.stdin.readline())
    try:
        if asked["method"] == "discover":
            say({"result": discover()})
        elif asked["method"] == "operate":
            operation = OPERATIONS[asked["operation"]]
            say({"result": operation(device_of(asked["node"]), asked.get("params", {}))})
        else:
            say({"error": f"this module does not know `{asked['method']}`"})
    except (KeyError, ValueError, OSError) as error:
        say({"error": str(error)})


if __name__ == "__main__":
    main()
