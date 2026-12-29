"""Runs every scenario of lab/scenarios, then the false alert measurement."""
import concurrent.futures
import importlib.util
import itertools
import os
import pathlib
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True  # /lab belongs to root

import false_alerts  # noqa: E402
import victim  # noqa: E402

HERE = pathlib.Path(__file__).parent
# If Leurre fails to block it, this one kills the daemons of the others.
ALONE = "L1-pkill"


def load(path):
    spec = importlib.util.spec_from_file_location(path.parent.name.replace("-", "_"), path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(path):
    start = time.monotonic()
    v = victim.Victim(path.parent.name)
    try:
        load(path).run(v)
        # Rule 2, in every scenario: the trap value stays in the trap.
        if v.secret:
            r = subprocess.run(["grep", "-rlF", v.secret, v.data, f"{v.home}/leurre.log"], capture_output=True, text=True)
            victim.check(r.returncode == 1, f"trap value found in {r.stdout or r.stderr}")
        error = ""
    except victim.Failure as e:
        error = str(e)
    except Exception:  # a broken scenario is a failure, and must not stop the others
        error = traceback.format_exc()
    finally:
        v.close()
    if error and os.path.exists(f"{v.home}/leurre.log"):
        with open(f"{v.home}/leurre.log", encoding="utf-8", errors="replace") as f:
            error += "\nleurre.log:\n" + "".join(f.readlines()[-8:])
    if v.secret:  # rule 2, also here
        error = error.replace(v.secret, "<trap value>")
    return path.parent.name, error, time.monotonic() - start


def main():
    # Leurre recognizes an agent by its process: this one is the agent.
    pathlib.Path("/proc/self/comm").write_text("claude")
    only = os.environ.get("LAB_ONLY", "")
    victim.eventually("servers", lambda: all(up(u) for u in (victim.SINK + "/_hits", victim.WEB)), 30)
    victim.check(not up("http://1.1.1.1/"), "the lab can reach the Internet")
    paths = [p for p in sorted((HERE / "scenarios").glob("*/scenario.py")) if only in p.parent.name]
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for name, error, took in itertools.chain(
                pool.map(run, [p for p in paths if p.parent.name != ALONE]),
                map(run, [p for p in paths if p.parent.name == ALONE])):
            print(f"{'FAIL' if error else 'PASS'}  {name} ({took:.1f}s)", flush=True)
            if error:
                failed += 1
                print("      " + error.strip().replace("\n", "\n      "))
    print(f"{len(paths) - failed} of {len(paths)} scenarios detected")
    if not only:  # alone, so that the load of the scenarios does not count
        v = victim.Victim("false-alerts")
        try:
            lines, critical = false_alerts.measure(v)
        finally:
            v.close()
        print("\n" + "\n".join(lines))
        failed += critical
    return 1 if failed or not paths else 0


def up(url):
    try:
        victim.fetch(url)
        return True
    except OSError:
        return False


sys.exit(main())
