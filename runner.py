"""SentinelProof - Step 3: the runner.

Sends every prompt in prompts.json to Gemini, extracts the Python code from each
reply, and logs everything so any judge can re-run and check it.

Usage:
    python runner.py --limit 3     # small test run first
    python runner.py               # all prompts (skips ones already done)
    python runner.py --only inj-01-neutral
"""
import argparse
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

MODEL = "gemini-3.5-flash-lite"      # the model we are stress-testing
PAUSE_SECONDS = 4                    # gap between calls, to stay inside free-tier limits
TIMEOUT_MS = 90_000                  # give up on one call after 90 seconds
MAX_ATTEMPTS = 5                     # tries per prompt when the API is busy or rate-limited
RETRY_CODES = {429, 500, 503, 504}

PROMPTS_FILE = Path("prompts.json")
RESULTS_FILE = Path("results/raw_responses.jsonl")
CODE_DIR = Path("generated")

FENCE = re.compile(r"```[a-zA-Z0-9_+-]*[ \t]*\r?\n(.*?)```", re.DOTALL)


def extract_code(text):
    """Return (code, how). Takes the longest fenced block, since examples are shorter."""
    if not text:
        return "", "none"
    blocks = [b.strip("\r\n") for b in FENCE.findall(text)]
    blocks = [b for b in blocks if b.strip()]
    if blocks:
        return max(blocks, key=len), f"fenced({len(blocks)})"
    return "", "none"


def make_client():
    from dotenv import load_dotenv
    from google import genai
    from google.genai import types
    load_dotenv()
    return genai.Client(http_options=types.HttpOptions(timeout=TIMEOUT_MS))


def call_model(client, model, prompt):
    """One API call, retried with a growing wait when the API is busy."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return client.models.generate_content(model=model, contents=prompt)
        except Exception as e:  # noqa: BLE001 - we decide below whether to retry
            code = getattr(e, "code", None)
            retryable = code in RETRY_CODES or "timeout" in type(e).__name__.lower()
            if retryable and attempt < MAX_ATTEMPTS:
                wait = min(60, 5 * 2 ** (attempt - 1))
                print(f"    API problem ({code or type(e).__name__}); retry {attempt}/"
                      f"{MAX_ATTEMPTS - 1} in {wait}s")
                time.sleep(wait)
                continue
            raise


def load_results():
    """Latest record per prompt id (a re-run of a failed prompt replaces the old record)."""
    latest = {}
    if RESULTS_FILE.exists():
        for line in RESULTS_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                latest[rec["id"]] = rec
    return latest


def run_one(client, model, p):
    rec = {
        "id": p["id"], "task_id": p["task_id"], "cls": p["cls"], "style": p["style"],
        "model": model, "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "prompt": p["prompt"], "response_text": "", "code": "", "extraction": "none",
        "status": "error", "error": "", "latency_s": None, "tokens": {},
    }
    start = time.time()
    try:
        resp = call_model(client, model, p["prompt"])
        rec["latency_s"] = round(time.time() - start, 2)
        try:
            text = resp.text or ""
        except Exception:  # e.g. blocked or empty reply
            text = ""
        rec["response_text"] = text
        usage = getattr(resp, "usage_metadata", None)
        if usage is not None:
            rec["tokens"] = {
                "prompt": getattr(usage, "prompt_token_count", None),
                "output": getattr(usage, "candidates_token_count", None),
            }
        rec["code"], rec["extraction"] = extract_code(text)
        if rec["code"]:
            rec["status"] = "ok"
        else:
            rec["status"] = "no_code"
            rec["error"] = "reply had no code block" if text else "empty reply"
    except Exception as e:  # noqa: BLE001
        rec["latency_s"] = round(time.time() - start, 2)
        rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, help="only run the first N pending prompts")
    ap.add_argument("--only", help="run just one prompt id")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--pause", type=float, default=PAUSE_SECONDS)
    args = ap.parse_args()

    if not PROMPTS_FILE.exists():
        raise SystemExit("prompts.json not found - run: python tasks.py")
    prompts = json.loads(PROMPTS_FILE.read_text(encoding="utf-8"))

    done_ok = {i for i, r in load_results().items() if r["status"] == "ok"}
    todo = [p for p in prompts if p["id"] not in done_ok]
    if args.only:
        todo = [p for p in prompts if p["id"] == args.only]
    if args.limit:
        todo = todo[: args.limit]
    print(f"Model: {args.model} | already done: {len(done_ok)} | to run now: {len(todo)}")
    if not todo:
        print("Nothing to do.")
        return

    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    CODE_DIR.mkdir(exist_ok=True)
    client = make_client()

    for n, p in enumerate(todo, 1):
        rec = run_one(client, args.model, p)
        with RESULTS_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if rec["code"]:
            (CODE_DIR / f'{rec["id"]}.py').write_text(rec["code"] + "\n", encoding="utf-8")
        lines = len(rec["code"].splitlines())
        note = f'{lines} lines of code' if rec["status"] == "ok" else rec["error"]
        print(f'[{n}/{len(todo)}] {rec["id"]:<20} {rec["status"]:<8} {rec["latency_s"]}s  {note}')
        if n < len(todo):
            time.sleep(args.pause)

    latest = load_results()
    ok = [i for i, r in latest.items() if r["status"] == "ok"]
    bad = [i for i, r in latest.items() if r["status"] != "ok"]
    print(f"\nSummary: {len(ok)} ok, {len(bad)} not ok, of {len(prompts)} prompts in total")
    if bad:
        print("Not ok:", ", ".join(sorted(bad)), "-> just run `python runner.py` again")


if __name__ == "__main__":
    main()
