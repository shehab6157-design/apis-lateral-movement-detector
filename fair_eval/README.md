# Fair LANL re-test of APIS

This folder re-tests APIS on the LANL dataset under the protocol from:

> Corentin Larroche, *On fair and realistic performance evaluations for
> graph-based lateral movement detectors*, arXiv:2607.29390, 2026
> (<https://arxiv.org/abs/2607.29390>, reference code:
> github.com/cl-anssi/LMDEval)

When the paper re-tested published detectors this way, EULER's average
precision fell from 5.23% to 0.02%, Argus's from 32.27% to 0.09%, and
PIKACHU's AUC from 94% to 78%. APIS's original numbers came from a
narrower set-up (about 305 computers, day 8 only, training on days 0, 3
and 4), so this re-test answers one question: **do APIS's results hold
up under the same rules?**

The results are summarised in the main [README](../README.md).

## The rules

- Train on the first 41 hours only (before the first attack).
- Test on everything after that: every remote LogOn event, every
  computer, every account type, every day. Nothing is filtered out.
- Labels come straight from `redteam.txt`, matched exactly the way the
  paper's own code does it.
- Score each event, then report AUC and average precision (AP), the
  two numbers the paper reports.

## It checks itself before it reports

The report starts with two checks. If either fails, don't trust the
rest yet.

1. **Same test set as the paper?** The run counts the events, computers
   and red-team events it found and compares them with the paper's
   Table 4 (369,569,626 events, 16,159 computers, 702 attacks). It also
   shows whether the fast flow detector gave exactly the same alerts as
   the original `detect()` on real day 1 (every computer) and day 8.
2. **Same detector as the README?** In the same pass it re-runs the
   original set-up and compares the result with the README
   (13 / 603 flow, 166 / 7,991 identity, 40% when both agree).

## What it measures

- **Section 3, paper protocol:** APIS's AUC and AP next to the paper's
  fair numbers for PIKACHU, EULER and Argus, and next to a very simple
  reference rule ("this computer pair was never seen before").
- **Section 4, README style:** the README's pair-per-day method, but on
  every computer and every day, so you can see how the README tables
  change. "All days except day 8" is the cleanest number, because the
  thresholds were tuned while looking at day 8.

## Files

| File | What it is |
|---|---|
| `run_fair_lanl.py` | The one command you run |
| `flow_pass.py` | Network-flow side, using the original quorum and `refine_actions()` |
| `fast_flow_detector.py` | `detect()` with sets and a sliding 24-hour window instead of list scans; identical alerts, about 100x faster on busy servers. The run also compares it with the original `detect()` on real day 1 and day 8 and reports the result |
| `auth_pass.py` | Identity side, the paper's event-level scoring, and cross-domain scoring |
| `fast_auth_detector.py` | Layer 7 rewritten to use constant memory over 58 days; tested to give identical signals |
| `metrics.py` | AUC and AP, tested against scikit-learn |
| `report.py` | Writes `fair_eval_report.md` and `fair_eval_results.json` |
| `synthetic_lanl.py` | Small fake data in LANL format, for the tests |
| `test_fair_eval.py` | 17 tests (one slow one runs only with `APIS_SLOW_TESTS=1`) |

## How to run it

You need three files from the LANL dataset
(<https://csr.lanl.gov/data/cyber1/>): `auth.txt.gz`, `flows.txt.gz`
and `redteam.txt.gz`, about 8.7 GB together. Run every command from the
repository root, without a `config.json`, so the default thresholds are
used (the published run used the defaults).

```bash
# 1. Check the harness works on this machine (a few seconds)
python -m pytest fair_eval -q

# 2. Optional: makes reading the 7.6 GB auth file 2-3x faster
pip install isal

# 3. Smoke test: days 0-2 only (a few minutes)
python fair_eval/run_fair_lanl.py --data-dir /path/to/lanl --max-day 2 --out-dir fair_eval_smoke

# 4. Full run (about 2 hours on a desktop PC with isal installed)
python fair_eval/run_fair_lanl.py --data-dir /path/to/lanl
```

On Windows, write the script path as `fair_eval\run_fair_lanl.py` and
give `--data-dir` a Windows path in quotes (or `.` if the three files
are in the repository folder).

Keep the computer plugged in and stop it from sleeping during the full
run. Progress and an estimate of the time left are printed as it goes.

## Results

Everything goes into `fair_eval_results/`:

- `fair_eval_report.md`: the report (start here)
- `fair_eval_results.json`: every number
- `run_log.txt`: the full log, including per-day results
- `flow_summary.json`, `auth_summary.json`, `flow_confirmations.jsonl`: raw outputs

You can re-run just one step with `--step flows`, `--step auth` or
`--step report`.
