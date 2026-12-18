"""
metrics.py - exact event-level AUC and average precision from counts.

APIS gives each event one of a few discrete scores (0 = no signal ...
4 = raw signal + quorum + cross-domain). With hundreds of millions of
test events it is wasteful to store a score per event, and with only a
handful of distinct scores it is unnecessary: the number of attacks and
benign events at each score is enough to compute the same values
scikit-learn's roc_auc_score and average_precision_score return
(ties included). test_fair_eval.py checks this against both.
"""


class LevelCounts:
    def __init__(self, levels):
        self.levels = list(levels)
        self.neg = {lvl: 0 for lvl in self.levels}
        self.pos = {lvl: 0 for lvl in self.levels}

    def add(self, level, label, n=1):
        if label:
            self.pos[level] += n
        else:
            self.neg[level] += n

    @property
    def positives(self):
        return sum(self.pos.values())

    @property
    def negatives(self):
        return sum(self.neg.values())

    def to_dict(self):
        return {str(lvl): {"benign": self.neg[lvl], "attack": self.pos[lvl]} for lvl in self.levels}

    @classmethod
    def from_dict(cls, data):
        levels = sorted(int(k) for k in data)
        obj = cls(levels)
        for lvl in levels:
            obj.neg[lvl] = data[str(lvl)]["benign"]
            obj.pos[lvl] = data[str(lvl)]["attack"]
        return obj


def roc_auc(counts):
    """Probability a random attack event scores above a random benign
    event, ties counting one half (what roc_auc_score computes)."""
    P, N = counts.positives, counts.negatives
    if P == 0 or N == 0:
        return None
    below = 0
    total = 0.0
    for lvl in sorted(counts.levels):
        total += counts.pos[lvl] * (below + 0.5 * counts.neg[lvl])
        below += counts.neg[lvl]
    return total / (P * N)


def average_precision(counts):
    """Step-wise AP exactly as scikit-learn defines it:
    sum over thresholds (highest first) of (R_k - R_k-1) * P_k."""
    P = counts.positives
    if P == 0:
        return None
    tp = fp = 0
    ap = 0.0
    prev_recall = 0.0
    for lvl in sorted(counts.levels, reverse=True):
        tp += counts.pos[lvl]
        fp += counts.neg[lvl]
        if tp + fp == 0:
            continue
        recall = tp / P
        ap += (recall - prev_recall) * (tp / (tp + fp))
        prev_recall = recall
    return ap


def operating_points(counts, names=None):
    """For each score level, what you get if you alert on every event
    scoring at least that level."""
    P = counts.positives
    rows = []
    tp = fp = 0
    for lvl in sorted(counts.levels, reverse=True):
        tp += counts.pos[lvl]
        fp += counts.neg[lvl]
        if lvl == min(counts.levels):
            continue      # "alert on everything" is not an operating point
        rows.append({
            "min_level": lvl,
            "name": (names or {}).get(lvl, str(lvl)),
            "alerts": tp + fp,
            "attacks_caught": tp,
            "false_alerts": fp,
            "precision": (tp / (tp + fp)) if tp + fp else None,
            "recall": (tp / P) if P else None,
        })
    return rows
