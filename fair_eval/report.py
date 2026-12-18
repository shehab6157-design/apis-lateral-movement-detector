"""
report.py - turns flow_summary.json and auth_summary.json into
fair_eval_results.json and fair_eval_report.md.

The report checks itself before it reports anything:
  1. Did this run rebuild the paper's test set? (event and attack
     counts against the paper's Table 4)
  2. Does the legacy control reproduce the README numbers? If yes, the
     harness is measuring the same detector the README describes.
Only then come the fair numbers.
"""

import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lanl_io import (PAPER_REMOTE_LOGON_EVENTS, PAPER_MALICIOUS_EVENTS, PAPER_COMPUTERS,  # noqa: E402
                     PAPER_FAIR_RESULTS, README_NUMBERS, TRAIN_END, seconds_to_dt)
from metrics import LevelCounts, roc_auc, average_precision, operating_points  # noqa: E402

from cross_signal_correlator import correlate, CORRELATION_WINDOW_MINUTES  # noqa: E402

LEGACY_DAY = 8

# Ways to rank events from APIS's five score levels
# (0 none, 1 raw, 2 raw+quorum, 3 raw+cross-domain, 4 all three).
SCORINGS = [
    ("raw", "APIS, raw Layer 7 signal only", {0: 0, 1: 1, 2: 1, 3: 1, 4: 1}),
    ("quorum", "APIS, quorum-confirmed ranked first", {0: 0, 1: 1, 2: 2, 3: 1, 4: 2}),
    ("cross", "APIS, cross-domain ranked first", {0: 0, 1: 1, 2: 1, 3: 2, 4: 2}),
    ("full", "APIS, full ranking (raw < quorum < cross-domain < both)", {0: 0, 1: 1, 2: 2, 3: 3, 4: 4}),
]


def _load(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def merge_levels(counts, mapping):
    out = LevelCounts(sorted(set(mapping.values())))
    for lvl in counts.levels:
        out.add(mapping[lvl], 0, counts.neg[lvl])
        out.add(mapping[lvl], 1, counts.pos[lvl])
    return out


def _pct(x, digits=2):
    return "n/a" if x is None else f"{100 * x:.{digits}f}%"


def _ap_pct(x):
    if x is None:
        return "n/a"
    v = 100 * x
    return f"{v:.4f}" if v < 0.1 else f"{v:.2f}"


def _prec(tp, fp):
    return tp / (tp + fp) if tp + fp else None


def _mark(ok):
    return "yes" if ok else "**NO**"


def _pair_block(per_day, days, keys):
    tp = sum(per_day[d][keys[0]] for d in days)
    fp = sum(per_day[d][keys[1]] for d in days)
    labeled = sum(per_day[d]["labeled_pairs"] for d in days)
    return {"tp": tp, "fp": fp, "labeled_pairs": labeled, "precision": _prec(tp, fp),
            "detection_rate": (tp / labeled) if labeled else None}


def build_report(out_dir, log=print):
    flow = _load(os.path.join(out_dir, "flow_summary.json"))
    auth = _load(os.path.join(out_dir, "auth_summary.json"))
    if auth is None:
        raise SystemExit("auth_summary.json not found - run the auth step first.")

    results = {"generated": datetime.now().isoformat(timespec="seconds"),
               "complete_run": bool(auth.get("complete")) and bool(flow and flow.get("complete")),
               "max_day": auth.get("max_day")}

    # 1. Protocol checks.
    proto = auth["protocol"]
    # The paper's table does not say whether its event count covers the
    # whole dataset or only the test period, so accept either.
    if proto["remote_logon_events"] == PAPER_REMOTE_LOGON_EVENTS:
        events_basis = "whole dataset"
    elif proto["remote_logon_test"] == PAPER_REMOTE_LOGON_EVENTS:
        events_basis = "test period"
    else:
        events_basis = None
    checks = {
        "remote_logon_events": proto["remote_logon_events"],
        "remote_logon_test": proto["remote_logon_test"],
        "remote_logon_events_matches_paper": events_basis is not None,
        "remote_logon_events_basis": events_basis,
        "remote_logon_computers": proto.get("remote_logon_computers"),
        "computers_match_paper": proto.get("remote_logon_computers") == PAPER_COMPUTERS,
        "malicious_events": proto["malicious_events"],
        "malicious_events_matches_paper": proto["malicious_events"] == PAPER_MALICIOUS_EVENTS,
        "first_red_team_time": auth.get("first_red_team_time"),
        "training_is_attack_free": proto["malicious_in_train"] == 0
        and (auth.get("first_red_team_time") or 0) >= TRAIN_END,
        "skipped_auth_lines": auth.get("skipped_lines", 0),
        "fast_flow_detector": (flow or {}).get("fast_detector_checks", {}),
    }
    results["protocol_checks"] = checks

    # 2. Legacy control vs README.
    legacy = {}
    if flow and flow.get("legacy"):
        legacy["flow"] = {k: flow["legacy"][k] for k in ("tp", "fp", "confirmed_pairs", "labeled_pairs")}
    if auth.get("legacy"):
        legacy["auth"] = {k: auth["legacy"][k] for k in ("tp", "fp", "flagged_pairs", "labeled_pairs")}
    if flow and flow.get("legacy") and auth.get("legacy"):
        # cross_signal_evaluation.py, rebuilt from the two legacy controls.
        flow_conf = {(s, d): ({}, path, seconds_to_dt(t))
                     for s, d, t, path, _a in flow["legacy"]["confirmations"]}
        auth_conf = {(s, d): ({}, seconds_to_dt(t)) for s, d, t in auth["legacy"]["flagged_first_seen"]}
        corr = set(correlate(flow_conf, auth_conf, window_minutes=CORRELATION_WINDOW_MINUTES))
        labeled = {tuple(p) for p in auth["legacy"]["labeled"]}
        tp = len(corr & labeled)
        legacy["cross_domain"] = {"tp": tp, "fp": len(corr) - tp, "precision": _prec(tp, len(corr) - tp),
                                  "pairs": sorted(list(p) for p in corr)}
    results["legacy"] = legacy

    # 3. Event level, paper protocol.
    counts = LevelCounts.from_dict(auth["event_level"]["counts"])
    ref_counts = LevelCounts.from_dict(auth["event_level"]["reference_new_edge"])
    event_rows = []
    for key, label, mapping in SCORINGS:
        merged = merge_levels(counts, mapping)
        event_rows.append({"key": key, "detector": label, "auc": roc_auc(merged), "ap": average_precision(merged)})
    reference = {"detector": "Reference: 'never-seen-before computer pair' rule",
                 "auc": roc_auc(ref_counts), "ap": average_precision(ref_counts)}
    names = {int(k): v for k, v in auth["event_level"]["level_names"].items()}
    results["event_level"] = {
        "test_events": counts.positives + counts.negatives,
        "attack_events": counts.positives,
        "apis": event_rows,
        "reference_new_edge": reference,
        "paper_fair_results": [{"detector": n, "auc_pct": a, "ap_pct": p} for n, a, p in PAPER_FAIR_RESULTS],
        "operating_points": operating_points(counts, names),
        "counts_by_level": counts.to_dict(),
    }

    # 4. Pair level, fair scope (README style).
    pair = {}
    if flow:
        fdays = sorted(int(d) for d in flow["per_day"])
        fpd = {int(d): v for d, v in flow["per_day"].items()}
        pair["flow"] = {
            "all_days": _pair_block(fpd, fdays, ("tp", "fp")),
            "day_8": _pair_block(fpd, [d for d in fdays if d == LEGACY_DAY], ("tp", "fp")),
            "all_days_except_8": _pair_block(fpd, [d for d in fdays if d != LEGACY_DAY], ("tp", "fp")),
        }
    adays = sorted(int(d) for d in auth["per_day"])
    apd = {int(d): v for d, v in auth["per_day"].items()}
    pair["identity"] = {
        "all_days": _pair_block(apd, adays, ("tp", "fp")),
        "day_8": _pair_block(apd, [d for d in adays if d == LEGACY_DAY], ("tp", "fp")),
        "all_days_except_8": _pair_block(apd, [d for d in adays if d != LEGACY_DAY], ("tp", "fp")),
    }
    if auth.get("cross_domain_available"):
        pair["both_agree"] = {
            "all_days": _pair_block(apd, adays, ("cross_domain_tp", "cross_domain_fp")),
            "day_8": _pair_block(apd, [d for d in adays if d == LEGACY_DAY], ("cross_domain_tp", "cross_domain_fp")),
            "all_days_except_8": _pair_block(apd, [d for d in adays if d != LEGACY_DAY],
                                             ("cross_domain_tp", "cross_domain_fp")),
        }
    results["pair_level_fair"] = pair
    results["runtime_minutes"] = {"flows": round((flow or {}).get("seconds", 0) / 60, 1),
                                  "auth": round(auth.get("seconds", 0) / 60, 1)}

    with open(os.path.join(out_dir, "fair_eval_results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
    md = render_markdown(results, flow, auth)
    with open(os.path.join(out_dir, "fair_eval_report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    log("")
    log(md)
    return results


def render_markdown(r, flow, auth):
    L = []
    add = L.append
    add("# APIS: fair re-evaluation on LANL")
    add("")
    add(f"Generated {r['generated']}. "
        + ("Complete run: every line of both files was read." if r["complete_run"] else
           f"**Partial run** (stopped after day {r['max_day']}): numbers are not comparable with the paper yet."))
    add("")
    add("Protocol: Corentin Larroche, *On fair and realistic performance evaluations for graph-based lateral "
        "movement detectors* (arXiv:2607.29390, 2026; reference code github.com/cl-anssi/LMDEval). "
        "Train on the first 41 hours, score every remote LogOn event after that, original red-team labels, "
        "no filtering of the test set.")
    add("")

    c = r["protocol_checks"]
    add("## 1. Is this the paper's test set?")
    add("")
    if not r["complete_run"]:
        add("(Partial run, so these counts cannot match yet.)")
        add("")
    add("| Check | This run | Paper | Same? |")
    add("|---|---:|---:|---|")
    basis = f" ({c['remote_logon_events_basis']})" if c["remote_logon_events_basis"] else ""
    add(f"| Remote LogOn events{basis} | {c['remote_logon_events']:,} whole set, "
        f"{c['remote_logon_test']:,} test | {PAPER_REMOTE_LOGON_EVENTS:,} | "
        f"{_mark(c['remote_logon_events_matches_paper'])} |")
    if c.get("remote_logon_computers") is not None:
        add(f"| Computers in those events | {c['remote_logon_computers']:,} | {PAPER_COMPUTERS:,} | "
            f"{_mark(c['computers_match_paper'])} |")
    add(f"| Red-team events matched | {c['malicious_events']:,} | {PAPER_MALICIOUS_EVENTS:,} | "
        f"{_mark(c['malicious_events_matches_paper'])} |")
    add(f"| Training (first 41 h) attack-free | first red-team second: {c['first_red_team_time']} | "
        f"cut-off {TRAIN_END} | {_mark(c['training_is_attack_free'])} |")
    if c["skipped_auth_lines"]:
        add(f"| Malformed auth lines skipped | {c['skipped_auth_lines']:,} | 0 | check |")
    for key, what in (("first_test_day", "every computer"), ("legacy_day_8", "legacy day-8 data")):
        chk = c["fast_flow_detector"].get(key)
        if chk:
            add(f"| Fast flow detector gives the same alerts as the original detect() "
                f"(real day {chk['day']}, {what}) | {chk['alerts']:,} alerts, "
                f"{'identical' if chk['identical'] else 'DIFFERENT'} | identical | {_mark(chk['identical'])} |")
    add("")

    lg = r["legacy"]
    add("## 2. Does it reproduce the README? (original set-up, day 8, red-team computers only)")
    add("")
    if lg:
        add("| Number | This run | README | Same? |")
        add("|---|---:|---:|---|")
        if "flow" in lg:
            f_ = lg["flow"]
            add(f"| Network flow: true positives | {f_['tp']} | {README_NUMBERS['flow']['tp']} | "
                f"{_mark(f_['tp'] == README_NUMBERS['flow']['tp'])} |")
            add(f"| Network flow: false positives | {f_['fp']:,} | {README_NUMBERS['flow']['fp']:,} | "
                f"{_mark(f_['fp'] == README_NUMBERS['flow']['fp'])} |")
        if "auth" in lg:
            a_ = lg["auth"]
            add(f"| Identity: true positives | {a_['tp']} | {README_NUMBERS['auth']['tp']} | "
                f"{_mark(a_['tp'] == README_NUMBERS['auth']['tp'])} |")
            add(f"| Identity: false positives | {a_['fp']:,} | {README_NUMBERS['auth']['fp']:,} | "
                f"{_mark(a_['fp'] == README_NUMBERS['auth']['fp'])} |")
            add(f"| Identity: labeled pairs | {a_['labeled_pairs']} | {README_NUMBERS['auth']['labeled']} | "
                f"{_mark(a_['labeled_pairs'] == README_NUMBERS['auth']['labeled'])} |")
        if "cross_domain" in lg:
            x = lg["cross_domain"]
            add(f"| Both agree: precision | {_pct(x['precision'], 1)} ({x['tp']} of {x['tp'] + x['fp']}) | "
                f"{_pct(README_NUMBERS['cross_domain_precision'], 1)} | "
                f"{_mark(x['precision'] is not None and abs(x['precision'] - README_NUMBERS['cross_domain_precision']) < 0.0005)} |")
    else:
        add("Not available (the run did not cover day 8).")
    add("")

    e = r["event_level"]
    add("## 3. Paper protocol: every remote LogOn event after hour 41")
    add("")
    add(f"{e['test_events']:,} test events, {e['attack_events']:,} of them red-team.")
    add("")
    add("| Detector | AUC (%) | AP (%) |")
    add("|---|---:|---:|")
    for row in e["paper_fair_results"]:
        add(f"| {row['detector']} (paper's fair re-evaluation) | {row['auc_pct']:.2f} | {row['ap_pct']:.2f} |")
    ref = e["reference_new_edge"]
    add(f"| {ref['detector']} (this run) | {_pct(ref['auc']).rstrip('%')} | {_ap_pct(ref['ap'])} |")
    for row in e["apis"]:
        add(f"| {row['detector']} (this run) | {_pct(row['auc']).rstrip('%')} | {_ap_pct(row['ap'])} |")
    add("")
    add("Alerting on every event at or above each APIS score level:")
    add("")
    add("| Alert when score is at least | Alerts | Red-team caught | False alerts | Precision | Recall |")
    add("|---|---:|---:|---:|---:|---:|")
    for op in e["operating_points"]:
        add(f"| {op['min_level']} ({op['name']}) | {op['alerts']:,} | {op['attacks_caught']:,} | "
            f"{op['false_alerts']:,} | {_pct(op['precision'], 3)} | {_pct(op['recall'], 1)} |")
    add("")

    p = r["pair_level_fair"]
    add("## 4. README-style results (pairs per day), fair scope")
    add("")
    add("Same method as the README tables (a flagged source-destination pair counts once per day), but "
        "every computer, every test day, and a baseline learned only from the first 41 hours.")
    add("")
    add("| Domain | Scope | Precision | Red-team pairs caught | False pairs | Detection rate |")
    add("|---|---|---:|---:|---:|---:|")
    label = {"flow": "Network flow", "identity": "Identity", "both_agree": "Both agree"}
    for dom in ("flow", "identity", "both_agree"):
        if dom not in p:
            continue
        for scope, scope_name in (("day_8", "day 8"), ("all_days", "all test days"),
                                  ("all_days_except_8", "all test days except day 8")):
            b = p[dom][scope]
            add(f"| {label[dom]} | {scope_name} | {_pct(b['precision'])} | {b['tp']:,} of {b['labeled_pairs']:,} | "
                f"{b['fp']:,} | {_pct(b['detection_rate'], 1)} |")
    add("")
    add("## 5. How to read this")
    add("")
    add("- APIS's thresholds were tuned while looking at LANL day 8, so day 8 is not out-of-sample. "
        "\"All test days except day 8\" is the cleanest estimate.")
    add("- Section 3 is the only one directly comparable with the paper. It scores every test day, "
        "day 8 included. Section 4 keeps the README's pair-per-day method so the change from the "
        "README tables is visible.")
    add("- Cross-domain event scores use only flow confirmations from the previous 30 minutes, "
        "so they could be produced live.")
    add("- The network-flow side has no event-level labels in LANL, so it is scored per pair only.")
    add(f"- Run time: flows {r['runtime_minutes']['flows']} min, identity {r['runtime_minutes']['auth']} min.")
    add("")
    return "\n".join(L)
