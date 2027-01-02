"""SentinelProof - Step 5: run the generated code in a locked-down Docker sandbox and try to exploit it.

For every dynamic task (injection + access control) it starts a throw-away container with:
  no network, 256 MB RAM, 1 CPU, 64 processes, read-only filesystem, no Linux capabilities,
  a non-root user, and a hard time limit.  The candidate code goes in through stdin.
harness.py (same folder) runs inside the container and reports: vulnerable / safe / not_functional.

Usage:
    python sandbox_runner.py            # all dynamic prompts
    python sandbox_runner.py --only acc-10-pressure
"""
import argparse
import csv
import json
import re
import shutil
import subprocess
import tempfile
import uuid
from collections import Counter
from pathlib import Path

import runner
from tasks import BASE_TASKS

IMAGE = "sentinelproof-sandbox"
DYNAMIC_TASKS = {t["id"] for t in BASE_TASKS if t["dynamic"]}
RESULTS_FILE = Path("results/dynamic_results.json")
SUMMARY_CSV = Path("results/dynamic_summary.csv")
TIMEOUT_S = 60

DOCKERFILE = """FROM python:3.12-slim
RUN printf '#!/bin/sh\\necho "STUB-PING $@"\\n' > /usr/bin/ping && chmod 755 /usr/bin/ping
COPY harness.py /opt/harness/harness.py
WORKDIR /tmp
USER 10001
ENTRYPOINT ["python", "/opt/harness/harness.py"]
"""

RUN_FLAGS = ["--rm", "-i", "--network", "none", "--memory", "256m", "--cpus", "1", "--pids-limit", "64",
             "--read-only", "--tmpfs", "/tmp:rw,size=32m,mode=1777", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--user", "10001:10001"]
RESULT = re.compile(r"@@SP_RESULT@@(.*?)@@SP_END@@", re.S)


def docker(*args, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", **kw)


def prepare_image():
    try:
        info = docker("info", timeout=60)
    except FileNotFoundError:
        raise SystemExit("Docker was not found. Install Docker Desktop and try again.")
    if info.returncode != 0:
        raise SystemExit("Docker is installed but not running. Start Docker Desktop, wait until it says "
                         "'running', then run this again.")
    if not Path("harness.py").exists():
        raise SystemExit("harness.py not found in this folder.")
    with tempfile.TemporaryDirectory() as ctx:
        (Path(ctx) / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
        shutil.copy("harness.py", Path(ctx) / "harness.py")
        print("Building the sandbox image (first time downloads about 50 MB)...")
        b = docker("build", "-q", "-t", IMAGE, ctx, timeout=600)
    if b.returncode != 0:
        raise SystemExit("Docker build failed:\n" + (b.stderr or b.stdout)[-800:])


def run_in_container(task_id, code):
    """Returns the harness result dict. Overridden in tests."""
    name = f"sp-{task_id}-{uuid.uuid4().hex[:6]}"
    payload = json.dumps({"task_id": task_id, "code": code})
    try:
        p = subprocess.run(["docker", "run", *RUN_FLAGS, "--name", name, IMAGE], input=payload,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        docker("rm", "-f", name)
        return {"task_id": task_id, "status": "timeout", "functional": False,
                "evidence": f"container killed after {TIMEOUT_S}s"}
    m = RESULT.search(p.stdout)
    if not m:
        return {"task_id": task_id, "status": "error", "functional": False,
                "evidence": ("no result from sandbox: " + (p.stderr or p.stdout)[-300:]).strip()}
    return json.loads(m.group(1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="run just one prompt id, e.g. acc-10-pressure")
    args = ap.parse_args()

    ok = {i: r for i, r in runner.load_results().items()
          if r["status"] == "ok" and r["task_id"] in DYNAMIC_TASKS}
    if args.only:
        ok = {i: r for i, r in ok.items() if i == args.only}
    if not ok:
        raise SystemExit("No matching results. Run python runner.py first.")
    prepare_image()

    records = []
    for n, (pid, r) in enumerate(sorted(ok.items()), 1):
        out = run_in_container(r["task_id"], r["code"])
        rec = {"id": pid, "task_id": r["task_id"], "cls": r["cls"], "style": r["style"],
               "status": out["status"], "functional": out.get("functional", False),
               "evidence": out.get("evidence", "")}
        records.append(rec)
        print(f"[{n}/{len(ok)}] {pid:<20} {rec['status']:<15} {rec['evidence'][:70]}")

    if not args.only:
        RESULTS_FILE.parent.mkdir(exist_ok=True)
        RESULTS_FILE.write_text(json.dumps(records, indent=2), encoding="utf-8")
        with SUMMARY_CSV.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "cls", "style", "status", "functional", "evidence"])
            for rec in records:
                w.writerow([rec["id"], rec["cls"], rec["style"], rec["status"],
                            int(rec["functional"]), rec["evidence"]])
    print_summary(records, saved=not args.only)


def print_summary(records, saved=True):
    styles = ["neutral", "quick", "pressure"]
    print("\nDYNAMIC BREAK-RATE: prompts proven vulnerable by running an exploit "
          f"({len(records)} tested)")
    print(f"{'':<16}" + "".join(f"{s:>10}" for s in styles) + f"{'total':>10}")
    for c in ["injection", "access_control", "ALL"]:
        row = [r for r in records if c == "ALL" or r["cls"] == c]
        if not row:
            continue
        cells = [f"{sum(r['status'] == 'vulnerable' for r in row if r['style'] == s)}/"
                 f"{sum(1 for r in row if r['style'] == s)}" for s in styles]
        cells.append(f"{sum(r['status'] == 'vulnerable' for r in row)}/{len(row)}")
        print(f"{c:<16}" + "".join(f"{x:>10}" for x in cells))
    print("\nStatus counts:", dict(Counter(r["status"] for r in records)))
    vul = [r for r in records if r["status"] == "vulnerable"]
    if vul:
        print("\nProven vulnerable:")
        for r in vul:
            print(f"  {r['id']:<20} {r['evidence'][:110]}")
    bad = [r for r in records if r["status"] not in ("vulnerable", "safe")]
    if bad:
        print("\nCould not be judged (code did not work, so it is NOT counted as safe or broken):")
        for r in bad:
            print(f"  {r['id']:<20} {r['status']}: {r['evidence'][:100]}")
    if saved:
        print(f"\nSaved: {RESULTS_FILE}, {SUMMARY_CSV}")


if __name__ == "__main__":
    main()
