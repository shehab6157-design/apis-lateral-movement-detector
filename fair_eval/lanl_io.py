"""
lanl_io.py - shared constants and readers for the fair LANL evaluation.

Everything is read in binary mode and split as bytes: about twice as
fast as text mode on a billion lines, and LANL is plain ASCII, so the
results are identical.
"""

import gzip
import os
import sys
from datetime import datetime, timedelta

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

DAY = 86400

# Fair protocol (Corentin Larroche, "On fair and realistic performance
# evaluations for graph-based lateral movement detectors", arXiv:2607.29390,
# 2026; reference code github.com/cl-anssi/LMDEval): train on the first
# 41 hours, test on everything after, score every remote LogOn event.
TRAIN_END = 41 * 3600
LANL_LAST_SECOND = 5011199          # end of the 58 days, used only for progress/ETA

# Numbers the paper reports for its LANL test set (Table 4), used as a
# check that this harness rebuilt exactly the same event set.
PAPER_REMOTE_LOGON_EVENTS = 369_569_626
PAPER_MALICIOUS_EVENTS = 702
PAPER_COMPUTERS = 16_159

# The paper's fair re-evaluation of published detectors on LANL
# (Table 5): AUC and AP, both in percent.
PAPER_FAIR_RESULTS = [
    ("PIKACHU", 78.28, 0.00),
    ("EULER", 97.97, 0.02),
    ("Argus", 98.44, 0.09),
]

# The original APIS evaluation (lanl_evaluation.py, auth_lanl_evaluation.py,
# cross_signal_evaluation.py), reproduced as a control.
LEGACY_BASELINE_WINDOWS = ((0, 86400), (259200, 432000))
LEGACY_EVAL_WINDOW = (691200, 777600)
LEGACY_LOOKBACK = 3600
README_NUMBERS = {
    "flow": {"tp": 13, "fp": 603},
    "auth": {"tp": 166, "fp": 7991, "labeled": 173},
    "cross_domain_precision": 0.40,
}

# Same reference date the original scripts use to turn LANL seconds
# into datetimes.
REFERENCE_START = datetime(2013, 1, 1)


def seconds_to_dt(seconds):
    return REFERENCE_START + timedelta(seconds=seconds)


def dt_to_seconds(dt):
    return int((dt - REFERENCE_START).total_seconds())


def open_lanl(path):
    """Opens a LANL .gz file in binary mode. Uses the isal decompressor
    when installed (pip install isal), which is roughly 2-3x faster on
    the 7.2 GB auth file; otherwise falls back to Python's gzip."""
    try:
        from isal import igzip
        return igzip.open(path, "rb")
    except ImportError:
        return gzip.open(path, "rb")


def decompressor_name():
    try:
        import isal  # noqa: F401
        return "isal (fast)"
    except ImportError:
        return "gzip (standard; pip install isal makes this faster)"


class RedTeam:
    """redteam.txt.gz: one line per labeled red-team authentication,
    'time,user@domain,source computer,destination computer'."""

    def __init__(self, path):
        self.events = []
        with open_lanl(path) as f:
            for line in f:
                parts = line.strip().split(b",")
                if len(parts) != 4:
                    continue
                try:
                    t = int(parts[0])
                except ValueError:
                    continue
                self.events.append((t, parts[1], parts[2], parts[3]))
        # Same matching key the paper's extract_lanl.py uses:
        # (timestamp, user, source computer, destination computer),
        # matched against the auth event's DESTINATION user.
        self.event_set = set(self.events)
        # Same scoping set the original scripts use (every computer that
        # appears in any red-team line).
        self.computers = {e[2] for e in self.events} | {e[3] for e in self.events}
        self.first_time = min((e[0] for e in self.events), default=None)

    def pairs_between(self, start, end):
        """Distinct (src, dst) pairs labeled in [start, end)."""
        return {(e[2], e[3]) for e in self.events if start <= e[0] < end}

    def pairs_for_test_day(self, day):
        start = max(day * DAY, TRAIN_END)
        return self.pairs_between(start, (day + 1) * DAY)


def eta_text(elapsed_s, fraction):
    if fraction <= 0.001:
        return "estimating..."
    remaining = elapsed_s * (1 - fraction) / fraction
    h, rem = divmod(int(remaining), 3600)
    m = rem // 60
    return f"~{h}h {m:02d}m left" if h else f"~{m}m left"
