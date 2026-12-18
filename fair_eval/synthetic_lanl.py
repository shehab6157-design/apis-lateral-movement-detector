"""
synthetic_lanl.py - writes small files in the exact format of the LANL
"Comprehensive, Multi-Source Cyber-Security Events" dataset
(auth.txt.gz, flows.txt.gz, redteam.txt.gz), so the fair-evaluation
harness can be tested end to end without the real 8 GB download.

It does not try to look like LANL's statistics. It only has to exercise
every code path the real data will:
  - clean days 0, 3 and 4 (the legacy baseline days), red-team activity
    on other days, all of it after hour 41 (the fair training cut-off)
  - one red-team source host and one stolen user, like the real set
  - machine accounts, ANONYMOUS LOGON, failures, LogOffs, TGS/TGT,
    local logons (source == destination), "?" fields
  - privileged users (more than 13 usual destinations)
  - red-team lines with no matching authentication event, and
    repeated bursts on one pair (so the quorum's repetition path fires)

Usage:
    python fair_eval/synthetic_lanl.py OUT_DIR [--days 12] [--scale 1.0]
"""

import argparse
import gzip
import os
import random

DAY = 86400
TRAIN_END = 41 * 3600

# (day, number of red-team authentications). Days 0, 3, 4 stay clean.
RED_TEAM_PLAN = [(1, 12), (2, 20), (5, 15), (6, 15), (7, 25), (8, 120), (9, 20), (10, 10)]


def _weighted_users(rng, users):
    # A few very busy accounts and a long tail, roughly like real logs.
    weights = [1.0 / (i + 1) ** 0.8 for i in range(len(users))]
    order = users[:]
    rng.shuffle(order)
    return order, weights


def generate(out_dir, days=12, n_computers=400, n_users=500,
             auth_per_day=40000, flows_per_day=15000, seed=7):
    os.makedirs(out_dir, exist_ok=True)
    rng = random.Random(seed)

    computers = [f"C{i}" for i in range(1, n_computers + 1)]
    dc = computers[0]
    servers = computers[1:41]
    workstations = computers[41:-1]
    attacker = computers[-1]

    users = [f"U{i}@DOM1" for i in range(1, n_users + 1)]
    rt_user = users[65]
    home = {u: rng.choice(workstations) for u in users}
    # The red-team source host also does ordinary work (as on real LANL),
    # so it has a flow baseline and the flow detector can judge it.
    for u in rng.sample(users, 4):
        home[u] = attacker
    usual = {u: rng.sample(servers, rng.randint(1, 6)) for u in users}
    for admin in rng.sample(users, 15):
        usual[admin] = rng.sample(servers + workstations[:150], rng.randint(16, 40))
    targets = rng.sample(workstations + servers, 60)

    user_order, user_weights = _weighted_users(rng, users)

    auth_lines = []
    flow_lines = []
    redteam_lines = []

    kinds = ["kerb_net", "ntlm_net", "logoff", "tgs", "tgt", "local", "machine",
             "anon", "fail", "authmap", "qmark", "kerb_new"]
    kind_weights = [30, 12, 14, 8, 4, 8, 9, 3, 4, 3, 1, 4]

    def auth(t, su, du, sc, dc_, at, lt, orient, ok="Success"):
        auth_lines.append((t, f"{t},{su},{du},{sc},{dc_},{at},{lt},{orient},{ok}"))

    def flow(t, src, dst, dport, nbytes):
        dur = rng.randint(0, 30)
        pkts = max(1, nbytes // 700)
        proto = 6 if dport != "53" else 17
        flow_lines.append((t, f"{t},{dur},{src},N{rng.randint(1, 60000)},{dst},{dport},{proto},{pkts},{nbytes}"))

    for day in range(days):
        start = 1 if day == 0 else day * DAY
        end = (day + 1) * DAY

        users_today = rng.choices(user_order, weights=user_weights, k=auth_per_day)
        kinds_today = rng.choices(kinds, weights=kind_weights, k=auth_per_day)
        for u, kind in zip(users_today, kinds_today):
            t = rng.randint(start, end - 1)
            h = home[u]
            if kind == "kerb_net":
                dst = rng.choice(usual[u]) if rng.random() < 0.95 else rng.choice(servers)
                auth(t, u, u, h, dst, "Kerberos", "Network", "LogOn")
            elif kind == "kerb_new":
                auth(t, u, u, h, rng.choice(workstations), "Kerberos", "Network", "LogOn")
            elif kind == "ntlm_net":
                dst = rng.choice(usual[u]) if rng.random() < 0.97 else rng.choice(workstations)
                auth(t, u, u, h, dst, "NTLM", "Network", "LogOn")
            elif kind == "logoff":
                dst = rng.choice(usual[u])
                auth(t, u, u, dst, dst, "?", "Network", "LogOff")
            elif kind == "tgs":
                auth(t, u, u, h, dc, "Kerberos", "?", "TGS")
            elif kind == "tgt":
                auth(t, u, u, h, dc, "Kerberos", "?", "TGT")
            elif kind == "local":
                auth(t, u, u, h, h, "Negotiate", "Interactive", "LogOn")
            elif kind == "machine":
                c = rng.choice(workstations)
                acct = f"{c}$@DOM1"
                auth(t, acct, acct, c, rng.choice(servers), "Kerberos", "Network", "LogOn")
            elif kind == "anon":
                auth(t, "ANONYMOUS LOGON@C586", "ANONYMOUS LOGON@C586", rng.choice(workstations),
                     rng.choice(servers), "NTLM", "Network", "LogOn")
            elif kind == "fail":
                auth(t, u, u, h, rng.choice(servers), rng.choice(["NTLM", "Kerberos"]), "Network",
                     "LogOn", "Fail")
            elif kind == "authmap":
                auth(t, u, u, h, h, "?", "?", "AuthMap")
            elif kind == "qmark":
                auth(t, "?", u, h, rng.choice(servers + ["?"]), "?", "?", "LogOn")

        for _ in range(flows_per_day):
            t = rng.randint(start, end - 1)
            u = rng.choices(user_order, weights=user_weights, k=1)[0]
            if rng.random() < 0.8:
                src, dst = home[u], rng.choice(usual[u])
            else:
                src, dst = rng.choice(servers), rng.choice(servers)
            if src == dst:
                continue
            dport = rng.choice(["445", "443", "88", "53", f"N{rng.randint(1, 9000)}"])
            nbytes = int(rng.lognormvariate(7.0, 1.1))
            flow(t, src, dst, dport, nbytes)

    for day, count in RED_TEAM_PLAN:
        if day >= days:
            continue
        lo = max(day * DAY, TRAIN_END + 3000)
        hi = (day + 1) * DAY - 120
        for i in range(count):
            t = rng.randint(lo, hi)
            tgt = rng.choice(targets)
            proto = "NTLM" if rng.random() < 0.8 else "Kerberos"
            auth(t, rt_user, rt_user, attacker, tgt, proto, "Network", "LogOn")
            redteam_lines.append((t, f"{t},{rt_user},{attacker},{tgt}"))
            for j in range(rng.randint(1, 3)):
                flow(t + j, attacker, tgt, "445", rng.randint(800, 60000))
        if day == 8:
            # Bursts on a few pairs: 6 events inside 40 seconds each.
            for tgt in rng.sample(targets, 8):
                t0 = rng.randint(lo, hi - 60)
                for k in range(6):
                    t = t0 + k * 7
                    auth(t, rt_user, rt_user, attacker, tgt, "NTLM", "Network", "LogOn")
                    redteam_lines.append((t, f"{t},{rt_user},{attacker},{tgt}"))
                    flow(t, attacker, tgt, "445", rng.randint(800, 60000))
        # Red-team lines with no matching authentication event (real LANL
        # has 749 red-team lines but only 702 match an auth event).
        for _ in range(2):
            t = rng.randint(lo, hi)
            redteam_lines.append((t, f"{t},{rt_user},{attacker},{rng.choice(targets)}"))

    auth_lines.sort(key=lambda x: x[0])
    flow_lines.sort(key=lambda x: x[0])
    redteam_lines.sort(key=lambda x: x[0])

    for name, lines in (("auth.txt.gz", auth_lines), ("flows.txt.gz", flow_lines),
                        ("redteam.txt.gz", redteam_lines)):
        with gzip.open(os.path.join(out_dir, name), "wt", compresslevel=1, newline="\n") as f:
            for _, line in lines:
                f.write(line + "\n")

    return {"auth": len(auth_lines), "flows": len(flow_lines), "redteam": len(redteam_lines),
            "attacker": attacker, "red_team_user": rt_user}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out_dir")
    parser.add_argument("--days", type=int, default=12)
    parser.add_argument("--scale", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    info = generate(args.out_dir, days=args.days, seed=args.seed,
                    auth_per_day=int(40000 * args.scale), flows_per_day=int(15000 * args.scale))
    print(info)
