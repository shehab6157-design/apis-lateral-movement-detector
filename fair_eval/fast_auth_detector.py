"""
fast_auth_detector.py - the Layer 7 (Chemical-Mimicry) detector from
auth_detector.py, rewritten to run over all 58 days of LANL.

Same rules, same outputs, different bookkeeping. The original keeps
every authentication each user ever made in a list and rescans that
whole list on every Kerberos event. That is fine for one scoped day,
but over 58 days it needs tens of GB of memory and quadratic time.

The PTT rule only asks "did this user authenticate in the last hour?".
That is the same question as "is the user's latest authentication less
than an hour old?", so one number per user is enough. test_fair_eval.py
runs both detectors side by side and checks that every event gets the
exact same signals.

Fields are bytes (see lanl_io.py), the baseline is a dict of
user -> frozenset of destination computers.
"""

from collections import defaultdict

PTT_LOOKBACK_SECONDS = 3600
HIGH_PRIVILEGE_THRESHOLD = 13      # same default as ChemicalMimicryDetector

_LOGON = b"LogOn"
_SUCCESS = b"Success"
_NTLM = b"NTLM"
_KERBEROS = b"Kerberos"
_NETWORK = b"Network"
_QMARK = b"?"

PTH = "PTH_SUSPECTED"
PTT = "PTT_SUSPECTED"


def is_excluded_account(user):
    """Byte-for-byte port of auth_detector._is_excluded_account."""
    if user == _QMARK or user == b"":
        return True
    name = user.split(b"@")[0]
    return name == b"ANONYMOUS LOGON" or name.endswith(b"$")


class BaselineBuilder:
    """Byte port of auth_baseline.load_auth_events + build_auth_baseline:
    per user, the set of destination computers they had a successful
    LogOn to, ignoring excluded accounts."""

    def __init__(self):
        self._known = defaultdict(set)
        self._excluded = {}

    def observe(self, src_user, dst_computer, orientation, success):
        if orientation != _LOGON or success != _SUCCESS:
            return
        excluded = self._excluded.get(src_user)
        if excluded is None:
            excluded = self._excluded[src_user] = is_excluded_account(src_user)
        if excluded:
            return
        self._known[src_user].add(dst_computer)

    def freeze(self):
        return {user: frozenset(dsts) for user, dsts in self._known.items()}


class FastChemicalMimicryDetector:
    def __init__(self, baseline=None, high_privilege_threshold=HIGH_PRIVILEGE_THRESHOLD,
                 last_seen=None):
        self.baseline = baseline
        self.high_privilege_threshold = high_privilege_threshold
        # user -> latest time the original detector would have appended
        # to that user's history list.
        self.last_seen = last_seen if last_seen is not None else {}
        self._excluded = {}

    def _is_novel_destination(self, user, dst_computer):
        if self.baseline is None:
            return True
        known = self.baseline.get(user)
        if known is None:
            return True
        if len(known) > self.high_privilege_threshold:
            return True
        return dst_computer not in known

    def note_history(self, t, src_user, orientation, success):
        """Records what the original detector would append to its
        history for this event, without checking for signals. Used to
        replay the training period cheaply."""
        if orientation != _LOGON or success != _SUCCESS:
            return
        excluded = self._excluded.get(src_user)
        if excluded is None:
            excluded = self._excluded[src_user] = is_excluded_account(src_user)
        if excluded:
            return
        previous = self.last_seen.get(src_user)
        if previous is None or t > previous:
            self.last_seen[src_user] = t

    def process(self, t, src_user, src_computer, dst_computer, auth_type, logon_type,
                orientation, success):
        if orientation != _LOGON or success != _SUCCESS:
            return ()
        excluded = self._excluded.get(src_user)
        if excluded is None:
            excluded = self._excluded[src_user] = is_excluded_account(src_user)
        if excluded:
            return ()

        signals = []
        if (auth_type == _NTLM
                and logon_type == _NETWORK
                and src_computer != _QMARK
                and dst_computer != _QMARK
                and src_computer != dst_computer
                and self._is_novel_destination(src_user, dst_computer)):
            signals.append(PTH)

        previous = self.last_seen.get(src_user)
        if auth_type == _KERBEROS:
            # Original: no history entry with time >= t - 3600.
            if ((previous is None or previous < t - PTT_LOOKBACK_SECONDS)
                    and self._is_novel_destination(src_user, dst_computer)):
                signals.append(PTT)

        # Original appends (time, src_computer) for every event that got
        # this far (src_user is never "?" here: it is an excluded account).
        if previous is None or t > previous:
            self.last_seen[src_user] = t
        return signals
