"""
flow_pass.py - network-flow side of the fair LANL evaluation.

Nothing here re-implements detection. It runs the ORIGINAL
detector.detect(), the same quorum set-up as cross_signal_evaluation.py
(personalised repetition threshold, VOLUME_OUTLIER excluded from type
diversity) and detector.refine_actions(), over two set-ups:

  fair    every computer; baseline from the first 41 hours of flows;
          then every test day (day 1 from hour 41, day 2 ... day 57),
          each day evaluated the way the original evaluated day 8:
          fresh detector state per day, confirmed (src, dst) pairs
          compared with that day's red-team pairs.

  legacy  the original lanl_evaluation.py set-up exactly: computers that
          appear in redteam.txt only, baseline from days 0, 3 and 4,
          evaluated on day 8. A control: it should reproduce the
          README's 13 true and 603 false positives.

One deliberate shortcut: baseline.build_baseline() fits a Gaussian
mixture per device ("byte_mixture_model"). detect() never reads it (that
approach was reverted, see detector.py), and fitting it for every
device in the first 41 hours would take hours, so it is skipped here.
The values detect() does read are computed by the original code.

Writes into the output folder:
  flow_confirmations.jsonl  one line per confirmed pair per test day,
                            read by the auth pass for cross-domain scoring
  flow_summary.json         per-day and total pair-level results, legacy
"""

import json
import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lanl_io import (DAY, TRAIN_END, LANL_LAST_SECOND, LEGACY_BASELINE_WINDOWS,  # noqa: E402
                     LEGACY_EVAL_WINDOW, open_lanl, seconds_to_dt, dt_to_seconds, eta_text)

import baseline as baseline_module  # noqa: E402
import detector  # noqa: E402
from quorum import QuorumCoordinator  # noqa: E402
from fast_flow_detector import detect_fast  # noqa: E402

_intern = sys.intern


class FlowRow:
    """A flow record shaped the way detect() and build_baseline() read
    rows (row["timestamp"], row["src_ip"], ...), using a quarter of the
    memory of a dict. LANL flows carry no SSH banner."""

    __slots__ = ("timestamp", "src_ip", "dst_ip", "bytes")

    def __init__(self, timestamp, src_ip, dst_ip, nbytes):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.bytes = nbytes

    def __getitem__(self, key):
        if key == "ssh_banner":
            return ""
        return getattr(self, key)

    def get(self, key, default=None):
        if key == "ssh_banner":
            return ""
        return getattr(self, key, default)


def build_flow_baseline(rows):
    """The original build_baseline(), minus the unused mixture model."""
    original = baseline_module.fit_byte_mixture_model
    baseline_module.fit_byte_mixture_model = lambda *args, **kwargs: None
    try:
        return baseline_module.build_baseline(rows)
    finally:
        baseline_module.fit_byte_mixture_model = original


def confirm_pairs(rows, baseline, detect_fn=None):
    """cross_signal_evaluation.get_flow_confirmations_with_timestamps(),
    taking rows and a baseline instead of fixed CSV file names.
    detect_fn defaults to fast_flow_detector.detect_fast, which gives the
    same alerts as detector.detect (see that module).
    Returns ({(src, dst): (summary, path, action, first_confirmed_at)}, raw_alert_count)."""
    alerts = (detect_fn or detect_fast)(rows, baseline)
    return confirm_alerts(alerts, baseline), len(alerts)


def confirm_alerts(alerts, baseline):
    """The quorum and refine_actions() half of confirm_pairs()."""
    confirmed_with_ts = {}
    coordinator = QuorumCoordinator(
        active_detector_types=detector.ACTIVE_DETECTOR_TYPES,
        repetition_threshold_fn=detector.make_repetition_threshold_fn(baseline, detector.QUORUM_REPETITION),
        type_diversity_excluded_types=detector.QUORUM_EXCLUDED_SIGNALS,
    )
    current_ts = {"value": None}

    def on_quorum(src, dst, summary, path):
        if (src, dst) not in confirmed_with_ts:
            confirmed_with_ts[(src, dst)] = (summary, path, current_ts["value"])

    coordinator.on_quorum_reached = on_quorum
    for alert in sorted(alerts, key=lambda a: a["timestamp"]):
        ts = datetime.fromisoformat(alert["timestamp"])
        current_ts["value"] = ts
        coordinator.record_batch(alert["signals"], alert["src_ip"], alert["dst_ip"], timestamp=ts)

    refined = detector.refine_actions({k: (v[0], v[1]) for k, v in confirmed_with_ts.items()})
    return {pair: (v[0], v[1], v[2], confirmed_with_ts[pair][2]) for pair, v in refined.items()}


def _decode_pairs(pairs):
    return {(s.decode(), d.decode()) for s, d in pairs}


def run_flow_pass(flows_path, redteam, out_dir, max_day=None, log=print, progress_every=5_000_000):
    os.makedirs(out_dir, exist_ok=True)
    rt_computers = {c.decode() for c in redteam.computers}
    legacy_labeled = _decode_pairs(redteam.pairs_between(*LEGACY_EVAL_WINDOW))
    stop_at = (max_day + 1) * DAY if max_day is not None else None

    conf_path = os.path.join(out_dir, "flow_confirmations.jsonl")
    conf_file = open(conf_path, "w", encoding="utf-8")

    train_rows = []
    fair_baseline = None
    legacy_base_rows = []
    legacy_eval_rows = []
    legacy_complete = False
    day_rows = []
    current_day = None
    per_day = {}
    checks = {}
    lines = skipped = 0
    last_t = 0
    started = time.time()
    reached_eof = True

    def process_day(day, rows):
        day_started = time.time()
        if "first_test_day" not in checks:
            # Real-data check, every computer: run the original detect()
            # and the fast one on the first test day and compare.
            t0 = time.time()
            alerts = detector.detect(rows, fair_baseline)
            t1 = time.time()
            fast_alerts = detect_fast(rows, fair_baseline)
            t2 = time.time()
            identical = fast_alerts == alerts
            checks["first_test_day"] = {"day": day, "flows": len(rows), "alerts": len(alerts),
                                        "identical": identical, "original_seconds": round(t1 - t0, 1),
                                        "fast_seconds": round(t2 - t1, 1)}
            log(f"    check: fast detector vs original detect() on day {day}, every computer: "
                f"{'IDENTICAL' if identical else 'DIFFERENT - report this'} ({len(alerts):,} alerts; "
                f"original {t1 - t0:.0f}s, fast {t2 - t1:.0f}s)")
        else:
            alerts = detect_fast(rows, fair_baseline)
        n_alerts = len(alerts)
        confirmed = confirm_alerts(alerts, fair_baseline)
        labeled = _decode_pairs(redteam.pairs_for_test_day(day))
        flagged = set(confirmed)
        tp_pairs = sorted(flagged & labeled)
        for (src, dst), (summary, path, action, ts) in sorted(confirmed.items(), key=lambda kv: kv[1][3]):
            conf_file.write(json.dumps({"day": day, "src": src, "dst": dst, "t": dt_to_seconds(ts),
                                        "path": path, "action": action}) + "\n")
        per_day[day] = {
            "flows": len(rows), "raw_alerts": n_alerts, "confirmed_pairs": len(flagged),
            "tp": len(tp_pairs), "fp": len(flagged) - len(tp_pairs), "labeled_pairs": len(labeled),
            "tp_pairs": [list(p) for p in tp_pairs],
        }
        log(f"    flows day {day:2d}: {len(rows):>10,} flows, {n_alerts:>9,} raw alerts, "
            f"{len(flagged):>7,} confirmed pairs ({len(tp_pairs)} red-team, {len(labeled)} labeled) "
            f"[{time.time() - day_started:.0f}s]")

    log(f"  Reading {flows_path}")
    with open_lanl(flows_path) as f:
        for line in f:
            lines += 1
            parts = line.split(b",")
            if len(parts) != 9:
                skipped += 1
                continue
            try:
                t = int(parts[0])
                nbytes = int(parts[8])
            except ValueError:
                skipped += 1
                continue
            if stop_at is not None and t >= stop_at:
                reached_eof = False
                break
            last_t = t
            src = _intern(parts[2].decode())
            dst = _intern(parts[4].decode())
            row = FlowRow(seconds_to_dt(t), src, dst, nbytes)

            # Legacy control: lanl_evaluation.py extract() logic.
            if t <= LEGACY_EVAL_WINDOW[1]:
                if src in rt_computers or dst in rt_computers:
                    if any(a <= t < b for a, b in LEGACY_BASELINE_WINDOWS):
                        legacy_base_rows.append(row)
                    elif LEGACY_EVAL_WINDOW[0] <= t < LEGACY_EVAL_WINDOW[1]:
                        legacy_eval_rows.append(row)
            elif not legacy_complete:
                legacy_complete = True

            if t < TRAIN_END:
                train_rows.append(row)
                continue
            if fair_baseline is None:
                log(f"  Building the fair flow baseline from {len(train_rows):,} flows in the first 41 hours...")
                fair_baseline = build_flow_baseline(train_rows)
                train_rows = None
                log(f"    baseline covers {len(fair_baseline):,} devices")

            day = t // DAY
            if day != current_day:
                if day_rows:
                    process_day(current_day, day_rows)
                day_rows = []
                current_day = day
            day_rows.append(row)

            if lines % progress_every == 0:
                elapsed = time.time() - started
                frac = min(t / (stop_at or LANL_LAST_SECOND), 1.0)
                log(f"  flows: {lines:,} lines, day {t // DAY}, {elapsed / 60:.0f} min, {eta_text(elapsed, frac)}")

    if day_rows:
        process_day(current_day, day_rows)
    conf_file.close()

    if reached_eof:
        legacy_complete = True

    legacy = None
    if legacy_complete and legacy_eval_rows and legacy_base_rows:
        log("  Legacy control (original set-up: red-team computers, days 0/3/4 -> day 8)...")
        legacy_baseline = build_flow_baseline(legacy_base_rows)
        # The legacy numbers come from the ORIGINAL detect(), exactly as
        # lanl_evaluation.py ran it. The fast version runs on the same
        # real rows as a check that the two really are identical.
        started_orig = time.time()
        alerts = detector.detect(legacy_eval_rows, legacy_baseline)
        orig_seconds = time.time() - started_orig
        started_fast = time.time()
        fast_alerts = detect_fast(legacy_eval_rows, legacy_baseline)
        fast_seconds = time.time() - started_fast
        fast_matches = fast_alerts == alerts
        checks["legacy_day_8"] = {"day": 8, "flows": len(legacy_eval_rows), "alerts": len(alerts),
                                  "identical": fast_matches, "original_seconds": round(orig_seconds, 1),
                                  "fast_seconds": round(fast_seconds, 1)}
        log(f"    check: fast detector vs original detect() on real day-8 flows: "
            f"{'IDENTICAL' if fast_matches else 'DIFFERENT - report this'} "
            f"({len(alerts):,} alerts; original {orig_seconds:.0f}s, fast {fast_seconds:.0f}s)")
        confirmed = confirm_alerts(alerts, legacy_baseline)
        n_alerts = len(alerts)
        flagged = set(confirmed)
        tp = len(flagged & legacy_labeled)
        legacy = {
            "baseline_flows": len(legacy_base_rows), "eval_flows": len(legacy_eval_rows),
            "fast_detector_matches_original": fast_matches,
            "raw_alerts": n_alerts, "confirmed_pairs": len(flagged), "tp": tp, "fp": len(flagged) - tp,
            "labeled_pairs": len(legacy_labeled),
            "confirmations": [[s, d, dt_to_seconds(v[3]), v[1], v[2]] for (s, d), v in confirmed.items()],
        }
        log(f"    legacy flow result: {tp} true positives, {len(flagged) - tp} false positives")

    days = sorted(per_day)
    totals = {k: sum(per_day[d][k] for d in days) for k in ("flows", "raw_alerts", "confirmed_pairs", "tp", "fp", "labeled_pairs")}
    summary = {
        "complete": reached_eof,
        "max_day": max_day,
        "lines": lines,
        "skipped_lines": skipped,
        "last_time": last_t,
        "baseline_devices": len(fair_baseline) if fair_baseline else 0,
        "per_day": {str(d): per_day[d] for d in days},
        "totals": totals,
        "legacy": legacy,
        "fast_detector_checks": checks,
        "seconds": round(time.time() - started, 1),
    }
    with open(os.path.join(out_dir, "flow_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    log(f"  Flow pass done in {summary['seconds'] / 60:.1f} min: {totals['confirmed_pairs']:,} confirmed pairs, "
        f"{totals['tp']} red-team pairs caught of {totals['labeled_pairs']} labeled.")
    return summary
