"""
run_fair_lanl.py - one command for the fair LANL re-evaluation of APIS.

Run it from the project folder (so config.py reads the same config.json
the original evaluations used):

    python fair_eval/run_fair_lanl.py --data-dir PATH_TO_LANL_FILES

Options:
  --data-dir   folder holding auth.txt.gz, flows.txt.gz and redteam.txt.gz
  --out-dir    where results go (default: fair_eval_results)
  --step       all (default), flows, auth or report
  --max-day N  stop after day N, for a quick smoke test (e.g. --max-day 2)

Results: fair_eval_results/fair_eval_report.md (read this),
fair_eval_results.json (every number), run_log.txt (full log).
"""

import argparse
import os
import platform
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lanl_io import RedTeam, decompressor_name, TRAIN_END  # noqa: E402


class Tee:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def __call__(self, msg=""):
        print(msg, flush=True)
        self.f.write(msg + "\n")
        self.f.flush()

    def close(self):
        self.f.close()


def main():
    parser = argparse.ArgumentParser(description="Fair LANL re-evaluation of APIS.")
    parser.add_argument("--data-dir", default=".", help="folder with auth.txt.gz, flows.txt.gz, redteam.txt.gz")
    parser.add_argument("--out-dir", default="fair_eval_results")
    parser.add_argument("--step", choices=("all", "flows", "auth", "report"), default="all")
    parser.add_argument("--max-day", type=int, default=None, help="stop after this day (smoke test)")
    args = parser.parse_args()

    paths = {name: os.path.join(args.data_dir, name) for name in ("auth.txt.gz", "flows.txt.gz", "redteam.txt.gz")}
    needed = {"all": paths, "flows": {k: paths[k] for k in ("flows.txt.gz", "redteam.txt.gz")},
              "auth": {k: paths[k] for k in ("auth.txt.gz", "redteam.txt.gz")}, "report": {}}[args.step]
    missing = [p for p in needed.values() if not os.path.exists(p)]
    if missing:
        print("These files were not found:")
        for p in missing:
            print("   ", os.path.abspath(p))
        print("Point --data-dir at the folder that holds them.")
        sys.exit(1)

    os.makedirs(args.out_dir, exist_ok=True)
    log = Tee(os.path.join(args.out_dir, "run_log.txt"))
    log("=" * 72)
    log(f"APIS fair LANL evaluation - {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"Python {platform.python_version()} on {platform.system()}, decompressor: {decompressor_name()}")
    log(f"Data folder: {os.path.abspath(args.data_dir)}")
    log(f"Results folder: {os.path.abspath(args.out_dir)}")
    if args.max_day is not None:
        log(f"SMOKE TEST: stopping after day {args.max_day}")

    from config import CONFIG
    if os.path.exists("config.json"):
        log("NOTE: a config.json in this folder overrides the default thresholds (same as for the original runs).")
    log(f"Quorum settings: {CONFIG['quorum']}")
    log(f"Detection settings: {CONFIG['detection']}")

    started = time.time()
    if args.step in ("all", "flows", "auth"):
        redteam = RedTeam(paths["redteam.txt.gz"])
        log(f"Red team: {len(redteam.events)} lines, {len(redteam.computers)} computers, "
            f"first at second {redteam.first_time} (training cut-off {TRAIN_END})")

    if args.step in ("all", "flows"):
        from flow_pass import run_flow_pass
        log("")
        log("Step 1/3: network flows (about 129 million lines)")
        run_flow_pass(paths["flows.txt.gz"], redteam, args.out_dir, max_day=args.max_day, log=log)

    if args.step in ("all", "auth"):
        from auth_pass import run_auth_pass
        log("")
        log("Step 2/3: authentication events (about 1.05 billion lines)")
        run_auth_pass(paths["auth.txt.gz"], redteam, args.out_dir, max_day=args.max_day, log=log)

    if args.step in ("all", "report"):
        from report import build_report
        log("")
        log("Step 3/3: report")
        build_report(args.out_dir, log=log)

    log(f"Finished in {(time.time() - started) / 60:.1f} minutes. "
        f"Report: {os.path.abspath(os.path.join(args.out_dir, 'fair_eval_report.md'))}")
    log.close()


if __name__ == "__main__":
    main()
