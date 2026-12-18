"""
Tests for the fair LANL evaluation harness (fair_eval/).

They use a small synthetic dataset in LANL format, so the normal ones
run in a few seconds. The slow one (the harness against the original
evaluation scripts) also needs scikit-learn and runs only when the
environment variable APIS_SLOW_TESTS=1 is set.
"""

import gzip
import json
import os
import random
import subprocess
import sys
from datetime import datetime, timedelta

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for p in (HERE, REPO):
    if p not in sys.path:
        sys.path.insert(0, p)

import auth_detector  # noqa: E402
import auth_baseline  # noqa: E402
import detector  # noqa: E402
from quorum import QuorumCoordinator  # noqa: E402

from fast_auth_detector import BaselineBuilder, FastChemicalMimicryDetector  # noqa: E402
from metrics import LevelCounts, average_precision, roc_auc  # noqa: E402
from synthetic_lanl import generate  # noqa: E402
import flow_pass  # noqa: E402

TRAIN_END = 41 * 3600


@pytest.fixture(scope="module")
def synth(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("lanl"))
    generate(d, days=10, auth_per_day=6000, flows_per_day=2500, seed=11)
    return d


def _auth_lines(path):
    with gzip.open(os.path.join(path, "auth.txt.gz"), "rt") as f:
        return f.readlines()


def _original_baseline(lines):
    events = []
    for line in lines:
        e = auth_detector.parse_auth_row(line)
        if e is None or e["time"] >= TRAIN_END:
            continue
        if auth_detector._is_excluded_account(e["src_user"]):
            continue
        if e["orientation"] != "LogOn" or e["success"] != "Success":
            continue
        events.append(e)
    return auth_baseline.build_auth_baseline(events)


def _to_bytes_baseline(baseline):
    return {u.encode(): frozenset(d.encode() for d in p["known_destinations"]) for u, p in baseline.items()}


def _fields(line):
    parts = line.strip().encode().split(b",")
    t = int(parts[0])
    return t, parts[1], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8]


def test_baseline_builder_matches_original(synth):
    lines = _auth_lines(synth)
    expected = _to_bytes_baseline(_original_baseline(lines))
    builder = BaselineBuilder()
    for line in lines:
        t, su, sc, dc, at, lt, ori, ok = _fields(line)
        if t < TRAIN_END:
            builder.observe(su, dc, ori, ok)
    assert builder.freeze() == expected


@pytest.mark.parametrize("use_baseline", [True, False])
def test_fast_detector_gives_identical_signals(synth, use_baseline):
    lines = _auth_lines(synth)
    base = _original_baseline(lines) if use_baseline else None
    original = auth_detector.ChemicalMimicryDetector(baseline=base)
    fast = FastChemicalMimicryDetector(baseline=_to_bytes_baseline(base) if base else None)
    fired = {"PTH_SUSPECTED": 0, "PTT_SUSPECTED": 0}
    for line in lines:
        event = auth_detector.parse_auth_row(line)
        expected = original.process_event(event)
        got = fast.process(*_fields(line))
        assert list(got) == expected, line
        for s in expected:
            fired[s] += 1
    # The comparison only means something if both rules actually fired.
    assert fired["PTH_SUSPECTED"] > 50 and fired["PTT_SUSPECTED"] > 50
    if use_baseline:
        privileged = [u for u, p in base.items() if len(p["known_destinations"]) > 13]
        assert privileged, "synthetic data should include privileged users"


def test_fast_detector_edge_cases():
    base = {"U1@DOM1": {"known_destinations": ["C2"]}}
    original = auth_detector.ChemicalMimicryDetector(baseline=base)
    fast = FastChemicalMimicryDetector(baseline=_to_bytes_baseline(base))
    stream = [
        "100,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",      # known dest
        "200,U1@DOM1,U1@DOM1,C1,C3,Kerberos,Network,LogOn,Success",      # history 100s old -> no PTT
        "3801,U1@DOM1,U1@DOM1,C1,C3,Kerberos,Network,LogOn,Success",     # 3601s gap -> PTT
        "3802,U1@DOM1,U1@DOM1,C1,C3,NTLM,Network,LogOn,Success",         # PTH, new dest
        "3803,U1@DOM1,U1@DOM1,C3,C3,NTLM,Network,LogOn,Success",         # local -> no PTH
        "3804,U1@DOM1,U1@DOM1,?,C3,NTLM,Network,LogOn,Success",          # '?' source -> no PTH
        "3805,U1@DOM1,U1@DOM1,C1,C9,NTLM,Network,LogOn,Fail",            # failure -> nothing
        "3806,C5$@DOM1,C5$@DOM1,C5,C9,NTLM,Network,LogOn,Success",       # machine account
        "3807,ANONYMOUS LOGON@C586,ANONYMOUS LOGON@C586,C5,C9,NTLM,Network,LogOn,Success",
        "3808,?,U2@DOM1,C5,C9,NTLM,Network,LogOn,Success",               # '?' user
        "9000,U2@DOM1,U2@DOM1,C5,C9,Kerberos,Network,LogOn,Success",     # unknown user -> PTT
        "9000,U2@DOM1,U2@DOM1,C5,C9,Kerberos,Network,LogOn,Success",     # same second -> history now
        "9500,U2@DOM1,U2@DOM1,C5,C9,Kerberos,Network,LogOff,Success",    # LogOff -> nothing
    ]
    for line in stream:
        assert list(fast.process(*_fields(line))) == original.process_event(auth_detector.parse_auth_row(line)), line


def _brute_auc(scores, labels):
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
    total = 0.0
    for p in pos:
        for n in neg:
            total += 1.0 if p > n else 0.5 if p == n else 0.0
    return total / (len(pos) * len(neg))


def _brute_ap(scores, labels):
    P = sum(labels)
    ap, prev_r, tp, fp = 0.0, 0.0, 0, 0
    for thr in sorted(set(scores), reverse=True):
        tp += sum(1 for s, y in zip(scores, labels) if s == thr and y)
        fp += sum(1 for s, y in zip(scores, labels) if s == thr and not y)
        r = tp / P
        ap += (r - prev_r) * tp / (tp + fp)
        prev_r = r
    return ap


@pytest.mark.parametrize("seed", range(6))
def test_metrics_from_counts_match_per_event_metrics(seed):
    rng = random.Random(seed)
    levels = list(range(rng.randint(2, 5)))
    scores, labels = [], []
    counts = LevelCounts(levels)
    for _ in range(rng.randint(50, 400)):
        s = rng.choice(levels)
        y = 1 if rng.random() < 0.05 + 0.1 * s else 0
        scores.append(s)
        labels.append(y)
        counts.add(s, y)
    if counts.positives == 0 or counts.negatives == 0:
        pytest.skip("degenerate sample")
    assert roc_auc(counts) == pytest.approx(_brute_auc(scores, labels), abs=1e-12)
    assert average_precision(counts) == pytest.approx(_brute_ap(scores, labels), abs=1e-12)
    sk = pytest.importorskip("sklearn.metrics")
    assert roc_auc(counts) == pytest.approx(sk.roc_auc_score(labels, scores), abs=1e-12)
    assert average_precision(counts) == pytest.approx(sk.average_precision_score(labels, scores), abs=1e-12)


def test_quorum_sweep_does_not_change_confirmations():
    from auth_pass import _sweep_stale
    rng = random.Random(3)
    start = datetime(2013, 1, 1)
    types = {"PTH_SUSPECTED", "PTT_SUSPECTED"}
    events = []
    t = 0
    for _ in range(20000):
        t += rng.choice([0, 1, 2, 5, 30, 200, 900])
        pair = (f"C{rng.randint(1, 40)}", f"C{rng.randint(1, 40)}")
        sig = rng.choice([["PTH_SUSPECTED"], ["PTT_SUSPECTED"], ["PTH_SUSPECTED", "PTT_SUSPECTED"]])
        events.append((t, pair, sig))

    def run(sweep):
        coord = QuorumCoordinator(active_detector_types=types)
        out = []
        coord.on_quorum_reached = lambda s, d, summary, path: out.append((s, d, path, dict(summary)))
        next_sweep = 3600
        for t, (s, d), sig in events:
            if sweep and t >= next_sweep:
                _sweep_stale(coord, t)
                next_sweep = t + 3600
            coord.record_batch(sig, s, d, timestamp=start + timedelta(seconds=t))
        return out, len(coord._pending)

    plain, plain_pending = run(False)
    swept, swept_pending = run(True)
    assert plain == swept and len(plain) > 100
    assert swept_pending <= plain_pending


def test_flow_rows_behave_like_csv_rows(synth):
    with gzip.open(os.path.join(synth, "flows.txt.gz"), "rt") as f:
        lines = [ln.strip().split(",") for ln in f]
    start = datetime(2013, 1, 1)

    def rows(lo, hi, cls):
        out = []
        for p in lines:
            t = int(p[0])
            if lo <= t < hi:
                if cls == "dict":
                    out.append({"timestamp": start + timedelta(seconds=t), "src_ip": p[2], "dst_ip": p[4],
                                "dst_port": p[5], "bytes": int(p[8]), "ssh_banner": ""})
                else:
                    out.append(flow_pass.FlowRow(start + timedelta(seconds=t), p[2], p[4], int(p[8])))
        return out

    base_dict = flow_pass.build_flow_baseline(rows(0, TRAIN_END, "dict"))
    base_row = flow_pass.build_flow_baseline(rows(0, TRAIN_END, "row"))
    assert base_dict == base_row
    day8_dict, day8_row = rows(8 * 86400, 9 * 86400, "dict"), rows(8 * 86400, 9 * 86400, "row")
    assert detector.detect(day8_dict, base_dict) == detector.detect(day8_row, base_row)

    # confirm_pairs (the cross_signal_evaluation.py route) gives the same
    # pairs as lanl_evaluation.py's apply_quorum + refine_actions route.
    alerts = detector.detect(day8_dict, base_dict)
    confirmed, _ = detector.apply_quorum(alerts, baseline=base_dict)
    refined = detector.refine_actions(confirmed)
    ours, _ = flow_pass.confirm_pairs(day8_row, base_row)
    assert set(refined) == set(ours) and len(ours) > 0
    assert {k: v[2] for k, v in refined.items()} == {k: v[2] for k, v in ours.items()}


def _run(cmd, cwd):
    env = dict(os.environ, PYTHONPATH=REPO)
    return subprocess.run([sys.executable] + cmd, cwd=cwd, env=env, capture_output=True, text=True, check=True)


@pytest.mark.skipif(os.environ.get("APIS_SLOW_TESTS") != "1", reason="slow: set APIS_SLOW_TESTS=1")
def test_legacy_control_reproduces_the_original_scripts(tmp_path):
    pytest.importorskip("sklearn")
    data = tmp_path / "data"
    generate(str(data), days=10, auth_per_day=8000, flows_per_day=3000, seed=5)
    out = tmp_path / "out"
    _run([os.path.join(HERE, "run_fair_lanl.py"), "--data-dir", str(data), "--out-dir", str(out)], cwd=REPO)
    results = json.load(open(out / "fair_eval_results.json"))

    work = tmp_path / "orig"
    work.mkdir()
    for name in ("auth.txt.gz", "flows.txt.gz", "redteam.txt.gz"):
        (work / name).write_bytes((data / name).read_bytes())
    for script in ("lanl_evaluation.py", "auth_lanl_evaluation.py"):
        _run([os.path.join(REPO, script), "extract"], cwd=str(work))
        _run([os.path.join(REPO, script), "evaluate"], cwd=str(work))
    cross = _run([os.path.join(REPO, "cross_signal_evaluation.py")], cwd=str(work)).stdout

    flow_orig = json.load(open(work / "lanl_evaluation_results.json"))
    auth_orig = json.load(open(work / "auth_evaluation_results.json"))
    legacy = results["legacy"]
    assert (legacy["flow"]["tp"], legacy["flow"]["fp"]) == (flow_orig["true_positives"], flow_orig["false_positives"])
    assert (legacy["auth"]["tp"], legacy["auth"]["fp"], legacy["auth"]["labeled_pairs"]) == (
        auth_orig["true_positives"], auth_orig["false_positives"], auth_orig["labeled_pairs"])
    tp_line = [ln for ln in cross.splitlines() if ln.startswith("True positives")][0]
    fp_line = [ln for ln in cross.splitlines() if ln.startswith("False positives")][0]
    assert legacy["cross_domain"]["tp"] == int(tp_line.split(":")[1])
    assert legacy["cross_domain"]["fp"] == int(fp_line.split(":")[1])


# ---------------------------------------------------------------------------
# fast_flow_detector.detect_fast must give exactly what detector.detect gives.

from fast_flow_detector import detect_fast  # noqa: E402


class _BannerRow(flow_pass.FlowRow):
    __slots__ = ("ssh_banner",)

    def __init__(self, timestamp, src, dst, nbytes, banner):
        super().__init__(timestamp, src, dst, nbytes)
        self.ssh_banner = banner

    def __getitem__(self, key):
        return getattr(self, key)

    def get(self, key, default=None):
        return getattr(self, key, default)


def _both_row_kinds(records):
    """records: (seconds, src, dst, bytes, banner). Same order for both."""
    start = datetime(2013, 1, 1)
    dict_rows, fast_rows = [], []
    for t, s, d, b, banner in records:
        ts = start + timedelta(seconds=t)
        dict_rows.append({"timestamp": ts, "src_ip": s, "dst_ip": d, "bytes": b, "ssh_banner": banner})
        fast_rows.append(_BannerRow(ts, s, d, b, banner) if banner else flow_pass.FlowRow(ts, s, d, b))
    return dict_rows, fast_rows


@pytest.mark.parametrize("seed", [11, 12, 13])
def test_detect_fast_matches_original_on_synthetic_days(tmp_path, seed):
    generate(str(tmp_path), days=10, auth_per_day=500, flows_per_day=4000, seed=seed)
    with gzip.open(os.path.join(str(tmp_path), "flows.txt.gz"), "rt") as f:
        records = [(int(p[0]), p[2], p[4], int(p[8]), "") for p in (ln.strip().split(",") for ln in f)]
    train = [r for r in records if r[0] < TRAIN_END]
    test = [r for r in records if r[0] >= TRAIN_END]          # several days at once: the 24 h window slides
    train_dict, train_fast = _both_row_kinds(train)
    test_dict, test_fast = _both_row_kinds(test)
    base = flow_pass.build_flow_baseline(train_fast)
    assert base == flow_pass.build_flow_baseline(train_dict)
    expected = detector.detect(test_dict, base)
    got = detect_fast(test_fast, base)
    assert got == expected
    assert sum("NEW_PEER" in a["signals"] for a in expected) > 100


def test_detect_fast_matches_original_stress():
    rng = random.Random(99)
    devices = [f"D{i}" for i in range(6)]
    pool = [f"P{i}" for i in range(60)]
    base = {}
    for i, dev in enumerate(devices[:5]):                   # D5 has no baseline at all
        base[dev] = {
            "known_peers": sorted(rng.sample(pool, 20)),
            "active_hours": sorted(rng.sample(range(24), 14)),
            "avg_bytes": 1000.0, "std_bytes": 0.0 if i == 0 else 300.0,
            "avg_fanout_per_hour": [1.0, 0.4, 2.5, 6.0, 1.7][i],
            "std_fanout_per_hour": 0.0 if i == 1 else 1.3,
            "avg_flows_per_hour": 10.0,
            "known_ssh_banners": ["SSH-2.0-OpenSSH_8.9"] if i == 2 else [],
        }
    records = []
    t = 0
    for _ in range(12000):
        # Bursts (same second), normal gaps and long silences (> 24 h) so
        # SLOW_FANOUT switches on, off and on again.
        t += rng.choice([0, 0, 1, 5, 60, 600, 3600, 30000, 90000])
        dev = rng.choice(devices)
        banner = rng.choice(["", "", "SSH-2.0-OpenSSH_8.9", "SSH-2.0-paramiko_3.4"]) if dev == "D2" else ""
        records.append((t, dev, rng.choice(pool), rng.choice([0, 900, 1000, 1200, 50000]), banner))
    dict_rows, fast_rows = _both_row_kinds(records)
    expected = detector.detect(dict_rows, base)
    got = detect_fast(fast_rows, base)
    assert got == expected
    kinds = {s for a in expected for s in a["signals"]}
    assert {"NEW_PEER", "OFF_HOURS", "VOLUME_OUTLIER", "FANOUT_SPIKE", "SLOW_FANOUT", "UNKNOWN_SSH_CLIENT"} <= kinds
    assert sum("SLOW_FANOUT" in a["signals"] for a in expected) > 20
