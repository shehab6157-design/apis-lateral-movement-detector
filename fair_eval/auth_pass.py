"""
auth_pass.py - identity side of the fair LANL evaluation, the paper's
event-level protocol, and cross-domain scoring.

One pass over auth.txt.gz (about 1.05 billion lines). Each line can
feed three independent things:

1. The paper's protocol (event level). Every remote LogOn event is in
   the evaluation set: orientation "LogOn" and source computer !=
   destination computer, exactly the filter in the paper's
   extract_lanl.py, with no filtering by account, success or protocol.
   Its label is 1 when (time, destination user, source, destination)
   is a line in redteam.txt, again exactly the paper's rule. Events in
   the first 41 hours are training data; every later one is scored.
   APIS's score for an event:
       0  no Layer 7 signal on this event
       1  raw Layer 7 signal (PTH_SUSPECTED or PTT_SUSPECTED)
       2  raw signal, and the pair has reached quorum (Layer 4, same
          set-up as auth_pipeline.py)
       3  raw signal, and the network-flow side confirmed the same pair
          in the previous 30 minutes (cross-domain; only the past is
          used, so it could run live)
       4  raw signal + quorum + cross-domain
   A simple reference rule is scored next to it: 1 if this (source,
   destination) computer pair has never been seen before, else 0.

2. README-style pair metrics, fair scope: for each test day, the
   (source, destination) pairs with any Layer 7 signal, compared with
   that day's red-team pairs. Same method as auth_lanl_evaluation.py,
   but on every computer and every test day, with the baseline from
   the first 41 hours. Cross-domain uses the original 30-minute
   correlate() from cross_signal_correlator.py, per day.

3. Legacy control: the original auth_lanl_evaluation.py set-up exactly
   (red-team computers only, baseline days 0, 3 and 4, day 8 with a
   one-hour lookback). It should reproduce the README's 166 / 7,991.
"""

import json
import os
import sys
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lanl_io import (DAY, TRAIN_END, LANL_LAST_SECOND, LEGACY_BASELINE_WINDOWS,  # noqa: E402
                     LEGACY_EVAL_WINDOW, LEGACY_LOOKBACK, open_lanl, seconds_to_dt, eta_text)
from fast_auth_detector import BaselineBuilder, FastChemicalMimicryDetector  # noqa: E402
from metrics import LevelCounts  # noqa: E402

from quorum import QuorumCoordinator  # noqa: E402
from cross_signal_correlator import correlate, CORRELATION_WINDOW_MINUTES  # noqa: E402

AUTH_TYPES = {"PTH_SUSPECTED", "PTT_SUSPECTED"}       # auth_pipeline.AUTH_ACTIVE_TYPES
CROSS_WINDOW_SECONDS = CORRELATION_WINDOW_MINUTES * 60
LEVEL_NAMES = {
    0: "no signal",
    1: "raw signal",
    2: "raw signal + quorum",
    3: "raw signal + cross-domain",
    4: "raw signal + quorum + cross-domain",
}


class FlowConfirmations:
    """Reads flow_confirmations.jsonl (written by flow_pass.py in day
    order) one test day at a time."""

    def __init__(self, path):
        self.available = bool(path) and os.path.exists(path)
        self._f = open(path, encoding="utf-8") if self.available else None
        self._next = None

    def day(self, day):
        records = []
        if not self._f:
            return records
        while True:
            if self._next is None:
                line = self._f.readline()
                if not line:
                    break
                self._next = json.loads(line)
            rec = self._next
            if rec["day"] < day:
                self._next = None
                continue
            if rec["day"] > day:
                break
            records.append(rec)
            self._next = None
        records.sort(key=lambda r: r["t"])
        return records

    def close(self):
        if self._f:
            self._f.close()


def _sweep_stale(coordinator, now_seconds):
    """Drops quorum evidence too old to matter. Equivalent to the
    coordinator's own pruning (it would empty these entries the next
    time the pair is seen), but keeps memory flat over 58 days."""
    cutoff = seconds_to_dt(now_seconds) - timedelta(seconds=coordinator.window_seconds)
    pending = coordinator._pending
    stale = [key for key, seen in pending.items()
             if all((not ts_list) or ts_list[-1] < cutoff for ts_list in seen.values())]
    for key in stale:
        del pending[key]
    return len(stale)


def run_auth_pass(auth_path, redteam, out_dir, max_day=None, log=print, progress_every=20_000_000):
    os.makedirs(out_dir, exist_ok=True)
    stop_at = (max_day + 1) * DAY if max_day is not None else None

    rt_set = redteam.event_set
    rt_computers = redteam.computers
    legacy_labeled = redteam.pairs_between(*LEGACY_EVAL_WINDOW)
    legacy_start = LEGACY_EVAL_WINDOW[0] - LEGACY_LOOKBACK
    legacy_eval_start, legacy_end = LEGACY_EVAL_WINDOW
    (b0s, b0e), (b1s, b1e) = LEGACY_BASELINE_WINDOWS

    flow_conf = FlowConfirmations(os.path.join(out_dir, "flow_confirmations.jsonl"))
    if not flow_conf.available:
        log("  No flow_confirmations.jsonl found: cross-domain scores (levels 3-4) will be empty. "
            "Run the flows step first to include them.")

    fair_builder = BaselineBuilder()
    history = FastChemicalMimicryDetector()        # tracks last-seen times during training only
    legacy_builder = BaselineBuilder()
    legacy_detector = None
    legacy_flagged = {}

    fair_detector = None
    coordinator = None
    confirmed_pairs = set()
    seen_edges = set()
    remote_computers = set()

    # cnt[level][label]; ref[score][label]
    cnt = [[0, 0] for _ in range(5)]
    ref = [[0, 0], [0, 0]]

    n_lines = n_skipped = 0
    n_remote = n_remote_train = n_remote_test = 0
    n_mal = n_mal_train = 0
    n_signals = 0
    last_t = 0

    per_day = {}
    current_day = None
    day_flagged = {}
    flow_records = []
    flow_idx = 0
    flow_day_dict = {}
    last_flow_conf = {}
    next_sweep = None
    swept = 0
    reached_eof = True
    started = time.time()

    def close_day(day):
        labeled = redteam.pairs_for_test_day(day)
        flagged = set(day_flagged)
        tp_pairs = flagged & labeled
        auth_conf = {pair: ({}, seconds_to_dt(t0)) for pair, t0 in day_flagged.items()}
        corr = set(correlate(flow_day_dict, auth_conf, window_minutes=CORRELATION_WINDOW_MINUTES))
        corr_tp = corr & labeled
        per_day[day] = {
            "flagged_pairs": len(flagged), "tp": len(tp_pairs), "fp": len(flagged) - len(tp_pairs),
            "labeled_pairs": len(labeled),
            "cross_domain_pairs": len(corr), "cross_domain_tp": len(corr_tp),
            "cross_domain_fp": len(corr) - len(corr_tp),
            "flow_confirmed_pairs": len(flow_day_dict),
        }
        log(f"    auth day {day:2d}: {len(flagged):>8,} flagged pairs ({len(tp_pairs)} red-team of "
            f"{len(labeled)} labeled); both domains agree on {len(corr)} ({len(corr_tp)} red-team)")

    log(f"  Reading {auth_path}")
    with open_lanl(auth_path) as f:
        for line in f:
            n_lines += 1
            parts = line.strip().split(b",")
            if len(parts) != 9:
                n_skipped += 1
                continue
            try:
                t = int(parts[0])
            except ValueError:
                n_skipped += 1
                continue
            if stop_at is not None and t >= stop_at:
                reached_eof = False
                break
            last_t = t
            _, su, du, sc, dc, at, lt, ori, ok = parts

            remote = ori == b"LogOn" and sc != dc
            label = 0
            if remote:
                n_remote += 1
                remote_computers.add(sc)
                remote_computers.add(dc)
                if (t, du, sc, dc) in rt_set:
                    label = 1
                    n_mal += 1

            # 3. Legacy control (auth_lanl_evaluation.py, exactly).
            if t <= legacy_end and (sc in rt_computers or dc in rt_computers):
                if b0s <= t < b0e or b1s <= t < b1e:
                    legacy_builder.observe(su, dc, ori, ok)
                elif t >= legacy_start:
                    if legacy_detector is None:
                        legacy_detector = FastChemicalMimicryDetector(baseline=legacy_builder.freeze())
                    sig = legacy_detector.process(t, su, sc, dc, at, lt, ori, ok)
                    if sig and t >= legacy_eval_start and (sc, dc) not in legacy_flagged:
                        legacy_flagged[(sc, dc)] = t

            # Training period: first 41 hours.
            if t < TRAIN_END:
                fair_builder.observe(su, dc, ori, ok)
                history.note_history(t, su, ori, ok)
                if remote:
                    n_remote_train += 1
                    n_mal_train += label
                    seen_edges.add(hash((sc, dc)))
                continue

            if fair_detector is None:
                baseline = fair_builder.freeze()
                fair_detector = FastChemicalMimicryDetector(baseline=baseline, last_seen=history.last_seen)
                coordinator = QuorumCoordinator(active_detector_types=AUTH_TYPES)
                next_sweep = t + 3600
                log(f"  Fair identity baseline: {len(baseline):,} users learned from the first 41 hours")

            day = t // DAY
            if day != current_day:
                if current_day is not None:
                    close_day(current_day)
                current_day = day
                day_flagged = {}
                flow_records = flow_conf.day(day)
                flow_idx = 0
                flow_day_dict = {(r["src"].encode(), r["dst"].encode()): ({}, r["path"], seconds_to_dt(r["t"]))
                                 for r in flow_records}
                floor = day * DAY - CROSS_WINDOW_SECONDS
                last_flow_conf = {p: ft for p, ft in last_flow_conf.items() if ft >= floor}

            if t >= next_sweep:
                swept += _sweep_stale(coordinator, t)
                next_sweep = t + 3600

            sig = fair_detector.process(t, su, sc, dc, at, lt, ori, ok)
            level = 0
            if sig:
                n_signals += 1
                pair = (sc, dc)
                if pair not in day_flagged:
                    day_flagged[pair] = t
                if coordinator.record_batch(sig, sc, dc, timestamp=seconds_to_dt(t)):
                    confirmed_pairs.add(pair)
                if remote:
                    level = 2 if pair in confirmed_pairs else 1
                    while flow_idx < len(flow_records) and flow_records[flow_idx]["t"] <= t:
                        rec = flow_records[flow_idx]
                        last_flow_conf[(rec["src"].encode(), rec["dst"].encode())] = rec["t"]
                        flow_idx += 1
                    seen_flow = last_flow_conf.get(pair)
                    if seen_flow is not None and seen_flow >= t - CROSS_WINDOW_SECONDS:
                        level += 2

            if remote:
                n_remote_test += 1
                cnt[level][label] += 1
                h = hash((sc, dc))
                if h in seen_edges:
                    ref[0][label] += 1
                else:
                    seen_edges.add(h)
                    ref[1][label] += 1

            if n_lines % progress_every == 0:
                elapsed = time.time() - started
                frac = min(t / (stop_at or LANL_LAST_SECOND), 1.0)
                log(f"  auth: {n_lines:,} lines, day {day}, {elapsed / 60:.0f} min, {eta_text(elapsed, frac)}")

    if current_day is not None:
        close_day(current_day)
    flow_conf.close()

    legacy = None
    legacy_complete = reached_eof or last_t > legacy_end
    if legacy_complete and legacy_detector is not None:
        flagged = set(legacy_flagged)
        tp = flagged & legacy_labeled
        legacy = {"flagged_pairs": len(flagged), "tp": len(tp), "fp": len(flagged) - len(tp),
                  "labeled_pairs": len(legacy_labeled),
                  "labeled": [[s.decode(), d.decode()] for s, d in sorted(legacy_labeled)],
                  "flagged_first_seen": [[s.decode(), d.decode(), t0] for (s, d), t0 in legacy_flagged.items()]}
        log(f"  Legacy identity control: {len(tp)} true positives, {len(flagged) - len(tp)} false positives, "
            f"{len(legacy_labeled)} labeled pairs")

    counts = LevelCounts(range(5))
    ref_counts = LevelCounts(range(2))
    for lvl in range(5):
        counts.add(lvl, 0, cnt[lvl][0])
        counts.add(lvl, 1, cnt[lvl][1])
    for s in range(2):
        ref_counts.add(s, 0, ref[s][0])
        ref_counts.add(s, 1, ref[s][1])

    days = sorted(per_day)
    totals = {k: sum(per_day[d][k] for d in days)
              for k in ("flagged_pairs", "tp", "fp", "labeled_pairs", "cross_domain_pairs",
                        "cross_domain_tp", "cross_domain_fp")}
    summary = {
        "complete": reached_eof,
        "max_day": max_day,
        "lines": n_lines,
        "skipped_lines": n_skipped,
        "last_time": last_t,
        "first_red_team_time": redteam.first_time,
        "protocol": {
            "remote_logon_events": n_remote,
            "remote_logon_computers": len(remote_computers),
            "remote_logon_train": n_remote_train,
            "remote_logon_test": n_remote_test,
            "malicious_events": n_mal,
            "malicious_in_train": n_mal_train,
            "red_team_lines": len(redteam.events),
        },
        "event_level": {"counts": counts.to_dict(), "level_names": {str(k): v for k, v in LEVEL_NAMES.items()},
                        "reference_new_edge": ref_counts.to_dict()},
        "signals": n_signals,
        "quorum_confirmed_pairs": len(confirmed_pairs),
        "stale_quorum_entries_swept": swept,
        "cross_domain_available": flow_conf.available,
        "per_day": {str(d): per_day[d] for d in days},
        "totals": totals,
        "legacy": legacy,
        "seconds": round(time.time() - started, 1),
    }
    with open(os.path.join(out_dir, "auth_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    log(f"  Auth pass done in {summary['seconds'] / 60:.1f} min: {n_remote_test:,} test events scored, "
        f"{n_mal} red-team events found.")
    return summary
