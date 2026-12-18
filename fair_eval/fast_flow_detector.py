"""
fast_flow_detector.py - detector.detect(), rewritten to run over every
computer in LANL.

Same rules, same order of signals, same alert dictionaries. Two pieces
of bookkeeping change, because at full scale they made the original
grow much faster than the data:

1. Known peers and active hours. The baseline stores them as lists, so
   "is this destination a known peer?" scans the whole list. A busy
   server can have thousands of known peers, and that scan ran for
   every one of its flows. Here each device's lists become sets once.

2. The 24-hour SLOW_FANOUT window. On every new peer, the original
   rebuilt the set of recent new peers by rescanning the device's whole
   new-peer history for the day, so a busy device cost (new peers)^2.
   Here a queue plus a count per peer slides the 24-hour window forward.
   Rows are processed in time order, so the set of peers inside the
   window is exactly the one the original builds.

test_fair_eval.py checks that both give identical alerts, and the flow
pass runs both on the real day-8 data of the legacy control and records
whether they matched.

Rows must have .timestamp, .src_ip, .dst_ip, .bytes attributes and a
.get("ssh_banner", "") method (flow_pass.FlowRow).
"""

import os
import sys
from collections import defaultdict, deque
from datetime import timedelta
from operator import attrgetter

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import detector  # noqa: E402
from detector import zscore  # noqa: E402

_by_time = attrgetter("timestamp")


def detect_fast(rows, baseline):
    volume_threshold = detector.VOLUME_ZSCORE_THRESHOLD
    fanout_threshold = detector.FANOUT_ZSCORE_THRESHOLD
    window = timedelta(hours=detector.SLOW_FANOUT_WINDOW_HOURS)
    slow_base = detector.SLOW_FANOUT_BASE_THRESHOLD
    slow_mult = detector.SLOW_FANOUT_MULTIPLIER

    alerts = []

    # Distinct destinations per (device, date, hour): same grouping as
    # the original's (date.isoformat(), hour) buckets.
    hourly_peers = defaultdict(set)
    for row in rows:
        ts = row.timestamp
        hourly_peers[(row.src_ip, ts.date(), ts.hour)].add(row.dst_ip)

    fanout_alerted = set()
    slow_fanout_alerted = set()
    new_peer_queue = {}      # device -> deque of (timestamp, peer) inside the window
    new_peer_count = {}      # device -> {peer: occurrences inside the window}
    profiles = {}            # device -> prepared lookups, or None

    for row in sorted(rows, key=_by_time):
        device = row.src_ip
        prepared = profiles.get(device, 0)
        if prepared == 0:
            profile = baseline.get(device)
            if profile is None:
                prepared = None
            else:
                prepared = (
                    profile,
                    frozenset(profile["known_peers"]),
                    frozenset(profile["active_hours"]),
                    max(slow_base, round(profile.get("avg_fanout_per_hour", 1.0) * slow_mult)),
                    profile.get("known_ssh_banners", []),
                )
            profiles[device] = prepared
        if prepared is None:
            continue
        profile, known_peers, active_hours, slow_threshold, known_banners = prepared

        dst = row.dst_ip
        ts = row.timestamp
        hour = ts.hour
        signals = []

        is_new_peer = dst not in known_peers
        if is_new_peer:
            signals.append("NEW_PEER")

        if hour not in active_hours:
            signals.append("OFF_HOURS")

        z = zscore(row.bytes, profile["avg_bytes"], profile["std_bytes"])
        if z >= volume_threshold:
            signals.append("VOLUME_OUTLIER")

        day = ts.date()
        fanout_key = (device, day, hour)
        if fanout_key not in fanout_alerted:
            current_fanout = len(hourly_peers[fanout_key])
            fz = zscore(current_fanout, profile["avg_fanout_per_hour"], profile["std_fanout_per_hour"])
            if fz >= fanout_threshold:
                signals.append("FANOUT_SPIKE")
                fanout_alerted.add(fanout_key)

        if is_new_peer:
            queue = new_peer_queue.get(device)
            if queue is None:
                queue = new_peer_queue[device] = deque()
                counts = new_peer_count[device] = {}
            else:
                counts = new_peer_count[device]
            queue.append((ts, dst))
            counts[dst] = counts.get(dst, 0) + 1
            cutoff = ts - window
            while queue[0][0] < cutoff:          # the original keeps t >= cutoff
                _old_ts, old_peer = queue.popleft()
                left = counts[old_peer] - 1
                if left:
                    counts[old_peer] = left
                else:
                    del counts[old_peer]

            if len(counts) >= slow_threshold:
                if device not in slow_fanout_alerted:
                    signals.append("SLOW_FANOUT")
                    slow_fanout_alerted.add(device)
            else:
                slow_fanout_alerted.discard(device)

        banner = row.get("ssh_banner", "")
        if banner and known_banners and banner not in known_banners:
            signals.append("UNKNOWN_SSH_CLIENT")

        if signals:
            alerts.append({
                "timestamp": ts.isoformat(),
                "src_ip": device,
                "dst_ip": dst,
                "bytes": row.bytes,
                "signals": signals,
            })

    return alerts
