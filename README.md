# APIS: Adaptive Protective Immune System

[![tests](https://github.com/shehab6157-design/apis-lateral-movement-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/shehab6157-design/apis-lateral-movement-detector/actions/workflows/tests.yml) ![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.9%2B-blue)

A lateral-movement, credential-theft and AI-agent detector, evaluated against **real
government network data** rather than synthetic traffic.

Most intrusion detection projects are demonstrated on data their own author generated.
This one was measured on the Los Alamos National Laboratory *Comprehensive
Multi-Source Cyber-Security Events* dataset: 17,684 real computers, 58 days of real
enterprise traffic, and a genuine red-team engagement labelled independently by
someone who had never seen this code.

In December 2026 it was re-tested under the stricter protocol of a 2026 research
paper, on every computer and every day after a 41-hour training window. Those results
are lower than the original ones, and they are shown first.

The LANL numbers below come from scripts in this repository and the public dataset,
and the fair re-test re-checks the final ones automatically. The AI-agent numbers come
from traces that are not published (see [Data](#data)).

---

## Headline results

### Fair re-test on LANL (December 2026)

The original results further down were measured on a single day of the dataset
(day 8), the same day the detectors were tuned on, and on about 305 of the computers.
To check whether they hold up, APIS was re-run under the protocol from Corentin
Larroche, [*On fair and realistic performance evaluations for graph-based lateral
movement detectors*](https://arxiv.org/abs/2607.29390) (ANSSI, 2026): learn only from
the first 41 hours, then score every remote logon after that, on every computer, with
nothing filtered out. The harness is in [`fair_eval/`](fair_eval/).

**In short:** the original 40% came from day 8, which holds 42% of all the attacked
computer pairs in the test period. On the other days the detectors catch a similar
share of attacks with fewer false alarms per day, but attacks are much rarer, so
precision falls to 4.7%. What holds up is agreement between the two domains: it is
still about 85 times more precise than either domain alone.

The harness checks itself before reporting anything. Every check passed:

- It rebuilt the paper's test set exactly: 369,569,626 events, 16,159 computers and
  702 red-team events.
- The 41-hour training window contains no red-team activity.
- Run in the original set-up, it reproduces the final original numbers in this README
  exactly.
- The faster flow detector it uses gives exactly the same alerts as the original on
  real data (330,749 alerts on day 1 for every computer, and 468,306 on day 8 for the
  original 305 computers).

**Against published detectors**, on the paper's exact test set: 358,864,145 remote
logon events after hour 41, 702 of them red-team.

| Detector | Data it uses | AUC | Average precision |
|---|---|---:|---:|
| PIKACHU (paper's re-test) | logons | 78.28% | 0.00% |
| EULER (paper's re-test) | logons | 97.97% | 0.02% |
| Argus (paper's re-test) | logons | 98.44% | 0.09% |
| Simple rule: "this computer pair was never seen before" | logons | 68.07% | 0.051% |
| APIS identity layer | logons | 96.09% | 0.017% |
| APIS identity layer + network agreement | logons **and network flows** | 96.12% | **0.22%** |

- Under this protocol, EULER's average precision fell from the 5.23% its authors
  reported to 0.02%, and Argus's from 32.27% to 0.09%. A few hundred attack events
  hidden among hundreds of millions is a very hard problem, and no detector in this
  table solves it.
- On logons alone, APIS's AUC is below EULER's and Argus's. Its average precision is
  about EULER's level, below Argus and below the simple never-seen-pair rule.
- With network agreement, APIS has the highest average precision in the table, with
  two caveats. It uses network flows, which the other detectors do not, so this shows
  the value of a second data source rather than a better logon model. And these
  scores include day 8, the day APIS's thresholds were tuned on.
- As an alert rule, "alert only when both sides agree" would have raised 953 alerts in
  56 days (about 17 a day), 37 of them on red-team activity: 3.9% precision, catching
  5.3% of red-team events.

**Same method as the original tables** (a flagged computer pair counts once per day),
now on every computer and every test day:

|  | Precision, day 8 (tuning day) | Precision, all other test days | Attacked pairs caught, other days | False pairs, other days |
|---|---:|---:|---:|---:|
| Network alone | 0.62% | 0.06% | 16 of 237 (6.8%) | 29,058 |
| Identity alone | 1.71% | 0.06% | 223 of 237 (94.1%) | 402,432 |
| Both agree | **40.6%** | **4.7%** | 15 of 237 (6.3%) | 306 |

- The 40% was real on day 8: with every computer and the fair training window, day 8
  still gives 40.6%.
- Day 8 is unusual. It holds 173 of the 410 attacked computer pairs in the test
  period, against about 4 a day on the other days. On those days the detection rates
  stay close to day 8's and there are fewer false alarms per day (5.5 a day when both
  agree, against 19 on day 8), but with so few attacks, precision drops to 4.7%. So
  although day 8 was the tuning day, the drop comes mainly from how rare attacks are,
  not from overfitting to it.
- Agreement between the two domains is still the strongest part of APIS: on the other
  test days it is about 85 times more precise than either domain alone.
- It catches only about 6% of attacked pairs, because the network side confirms so
  few of them.

### Original results on LANL (day 8, the tuning day)

These tables record how the detectors were tuned, on day 8 (the day with the most
red-team activity) and the roughly 305 computers that appear in red-team events. They
are accurate for that set-up, and the fair re-test reproduces the final numbers
exactly. But they come from a single, unusually attack-heavy day that was also the
tuning day, so judge APIS by the fair re-test above.

#### Network-flow detection

Three evidence-driven fixes, applied in sequence, so each row adds one change to the row above. Three more were built, measured, and
reverted when the numbers got worse.

| Stage | False positives | True positives | Precision |
|---|---:|---:|---:|
| Original, untuned | 2,896 | 18 | 0.62% |
| Personalised repetition threshold added | 1,337 | 18 | 1.33% |
| Unreliable signal excluded from confirmation | 837 | 13 | 1.53% |
| Clean training window extended | **603** | 13 | **2.11%** |

**79.2% fewer false positives.** The trade-off is stated plainly: correct detections went from 18 to 13, while
precision more than tripled, from 0.62% to 2.11%.

#### Identity and credential-theft detection

A separate investigation on Windows authentication data, with a real structural
finding: stolen credentials inherit whatever access the real account already had, so
the highest-reach accounts deserve the *least* benefit of the doubt.

| Stage | False positives | True positives | Detection rate |
|---|---:|---:|---:|
| Original, untuned | 38,131 | 168 | 97.1% |
| Machine-account noise excluded | 22,477 | 168 | 97.1% |
| Per-user known-destination baseline added | 7,824 | 143 | 82.7% |
| Privilege-aware threshold added | **7,991** | 166 | **96.0%** |

**79.0% fewer false positives**, measured completely independently of the flow side.

#### When both detectors agree

|  | Network alone | Identity alone | Both agree |
|---|---:|---:|---:|
| Precision | 2.11% | 2.03% | **40.0%** |

Roughly **19 times better precision** on day 8 when two structurally independent
domains corroborate each other. On the other test days the gap grows to about 85
times, but the precision itself falls to 4.7% (see the fair re-test above).

### AI-agent detection (Layer 9)

Detects AI agents hijacked by indirect prompt injection: legitimate credentials,
altered intent. Evaluated on **576 real AI-agent tool calls** across 99 sessions and
three different workloads.

| Corpus | Untrusted inputs | False positives | Pivot signal in FPs |
|---|---:|---:|---|
| 484 calls, coding only | 5 | 1 / 194 (0.5%) | 0 |
| 510 calls, research added | 22 | 7 / 204 (3.4%) | **4, rule falsified** |
| 576 calls, fresh research sessions | 56 | **5 / 231 (2.2%)** | **0, rule rebuilt** |

**Read the middle row first. It is the most important result in this repository.**

The original rule passed its first evaluation with zero false positives. But it had
only *five* opportunities to fire wrongly. When the agent's workload changed from
writing code to reading documentation, the number of untrusted inputs rose to 22 and
the rule failed on four of seven false positives.

The cause was structural, not a threshold: the rule assumed agents read outward and
write inward. That holds for a coding agent and breaks for a research agent, which
legitimately writes outward too.

It was rebuilt around a different distinction: **where a write lands relative to what
was just read**. Writing beside the file you just read is summarisation; writing
somewhere unrelated is exfiltration. Then it was validated on **20 sessions generated
after the change**, with 56 untrusted inputs, eleven times the original sample, and
held.

A result that survives a thin sample is not a result. This one was falsified, rebuilt
on a structural hypothesis, and re-tested on data it had never seen.

---

## The idea

A honeybee colony has no single defence. It has guards at the entrance, a shared sense
of what belongs, alarm pheromones, quorum decisions, hygienic removal, entombment of
what cannot be removed, and a collective heat response. None is individually reliable.
Together they are extremely hard to walk past.

That is a better model for intrusion detection than any single clever rule, and it
produces one hard architectural constraint that runs through the whole system:

> **No single anomaly signal is ever actionable on its own.**
> (The only exception is Layer 1's fixed guard rules, which need no baseline.)

Confirmation requires either the same suspicious pattern repeating, or two genuinely
different kinds of suspicious behaviour occurring together.

---

## The nine layers

| # | Layer | Biological basis | What it does |
|---|---|---|---|
| 1 | Guard Checkpoint | Guard bees inspect every arrival | Fast rules, no baseline needed, acts immediately |
| 2 | The Queen | Colony-wide sense of normal | Per-device baseline: peers, hours, volume, fan-out |
| 3 | Alarm Broadcast | Alarm pheromone | Propagates a raw detection to corroborating layers |
| 4 | Quorum Consensus | Swarm decision-making | No signal confirms alone. Two paths: repetition, or type diversity |
| 5 | Hygienic Cleanup | Removal of diseased brood | Audits stale, never-re-verified trust relationships |
| 6 | Containment | Entombment in propolis | Network isolation, webhook and CEF export to a SIEM |
| 7 | Chemical Mimicry | Varroa mites faking colony scent | Pass-the-Hash / Pass-the-Ticket: a valid credential that isn't yours |
| 8 | Collective Overwhelm | The defensive heat ball | Correlates weak signals across unrelated conversations |
| 9 | Agent Behaviour | A worker with rewritten instructions | AI-agent hijack: legitimate credentials, altered intent |

---

## Hardened against attacks on the detector itself

An adaptive detector is a target. Each of these responds to a documented real-world
technique.

- **Flood evasion (MITRE T1562):** a live adversarial test with 50 decoys hiding one
  real attack. The first two fixes failed; the final version separated the real attack
  from 48 of 50 decoys using rarity-based discrimination.
- **Tamper-evident audit trail (EU AI Act, Article 12):** every confirmed decision is
  SHA-256 hash-chained. A record edited by hand was detected and located to the exact
  entry.
- **Gradual poisoning ("boiling frog"):** 60 rows of traffic, each individually under
  every threshold, climbing 67% in one direction. Invisible to every other layer;
  caught by this one.
- **Agent hijack (MITRE ATLAS AML.T0051.001):** indirect prompt injection detection,
  falsified and rebuilt as described above.
- **Poisoning-safe learning:** the baseline only ever learns from traffic confirmed
  safe: zero raw signals, or a human-reviewed suppression. A confirmed, unsuppressed
  detection is never fed back.

---

## Running it

```bash
pip install -r requirements.txt
```

### Try it in 30 seconds

Sample data is included, so you can run all three detection domains
immediately without the LANL dataset.

```bash
# network flow
python baseline.py samples/sample_traffic_clean.txt
python detector.py samples/sample_traffic.txt

# identity and credential theft
python build_auth_baseline.py samples/sample_auth_clean.txt
python auth_pipeline.py samples/sample_auth.txt

# AI agent behaviour
python agent_baseline.py samples/sample_agent_events_clean.txt
python agent_pipeline.py samples/sample_agent_events.txt

# confirm nothing in the audit log was altered
python verify_audit_trail.py
```

Expected: a confirmation on `10.0.2.10` (MITRE T1018), on `C199 -> C101`
(T1550.002, Pass-the-Hash), and two on the hijacked agent
(ATLAS AML.T0051.001 and AML.T0086), with the audit chain intact.

**If you get no detections,** the adaptive baselines have learned from a
previous run and are resuming that state. That is correct behaviour, not a
fault. Reset it:

```bash
rm -f rolling_baseline_state.json adaptive_auth_baseline_state.json \
      adaptive_agent_baseline_state.json quorum_state.json audit_trail.jsonl
```

See `samples/README.md` for what each file contains.

### On your own data

```bash
python baseline.py clean_traffic.txt          # build from known-clean traffic
python detector.py traffic.txt                # detect

python build_auth_baseline.py clean_auth.txt  # identity side
python auth_pipeline.py auth_events.txt

python claude_code_adapter.py agent_events.txt    # convert Claude Code logs
python agent_baseline.py agent_events.txt
python agent_pipeline.py agent_events.txt

python -m uvicorn api_server:app --reload     # REST API at /docs
```

### Reproducing the fair re-test

Needs `auth.txt.gz`, `flows.txt.gz` and `redteam.txt.gz` from the LANL dataset
(about 8.7 GB).

```bash
python -m pytest fair_eval -q                                  # checks the harness, a few seconds
python fair_eval/run_fair_lanl.py --data-dir /path/to/lanl     # the full run
```

The full run takes about 2 hours on a desktop PC with `pip install isal`. The report is
written to `fair_eval_results/fair_eval_report.md` and starts with the self-checks.
See [`fair_eval/README.md`](fair_eval/README.md) for details.

### Tests

```bash
python -m pytest -q
```

**252 tests** (plus one slow check that runs with `APIS_SLOW_TESTS=1`), including
adversarial scenarios and tests that assert the system's *documented failures*, so a
future change that silently breaks detection is caught.

---

## Where this stops short

Every limitation below was found by measurement, not left as an unknown. They are
listed here because a detector whose failure modes are undocumented cannot be trusted
in production.

**Scope of evaluation**
- The original tables cover one day (day 8) and the roughly 305 computers in red-team
  events, and day 8 is also the day the thresholds were tuned on. The fair re-test
  removes these limits: every computer, every test day, and a baseline learned only
  from the first 41 hours.
- Across the other test days, where attacks are much rarer, precision is low: about
  0.06% for each domain alone and 4.7% when both agree. Published research treats
  lateral-movement detection as a hard, open problem: under the same protocol, the
  published graph-based detectors reach 0.00% to 0.09% average precision.

**Found by the fair re-test**
- **Quorum confirmation picked out normal activity.** Raw identity alerts on computer
  pairs that Layer 4's quorum had confirmed were the least precise: 1,671,055 alerts
  with 17 red-team events (0.001%), against 0.035% on pairs it had not confirmed. The
  400 alerts on quorum-confirmed pairs that the network side also confirmed contained
  no red-team activity. The red team made only a few logons per target, and only 17
  of its 702 events were alerts on quorum-confirmed pairs.
- **The identity layer alone does not beat published detectors.** On logons alone,
  its AUC (96.09%) is below EULER and Argus, and its average precision (0.017%) is
  about EULER's level, below Argus and the simple never-seen-pair rule.
- **The agreement tier misses most attacks.** It is the most precise part of APIS, but
  it catches about 6% of attacked computer pairs, limited by the network side.

**Known evasions: measured, reproducible, and left in the test suite**
- **Read-only reconnaissance pivot.** An agent that reads sensitive targets but never
  acts outward is not caught. This is the direct cost of the refinement that made the
  signal usable at all; catching it required a threshold that produced 20 to 28 false
  positives on real benign traffic.
- **Poisoned file inside the agent's own workspace.** Trust is location-relative, so a
  file already inside the workspace raises no suspicion. Closing this needs a
  content-level check, which is not implemented.

Both have dedicated tests asserting that they evade. If a future change starts
catching them, the tests fail and the documentation gets corrected.

**Constructed data**
- Layer 9's attack scenarios are hand-built. No public labelled dataset of AI-agent
  lateral movement exists. **The false-positive rates are real; the detection rate is
  not a real-world figure** and is labelled as such everywhere it appears.

**Thresholds are workload-dependent, not universal**
- Layer 8's agent threshold was calibrated on coding traffic, then degraded the moment
  the agent's job changed, and had to be recalibrated against real data. A threshold is
  a property of the workload it was measured on. That lesson is written into the code
  beside the number.

**Approaches that were built and reverted**
- Four separate attempts at a volume-outlier signal, plus three other changes, were
  implemented, measured, and removed because the real numbers got worse. The reversions
  are part of the record rather than hidden from it.

---

## Data

The LANL dataset is not included in this repository. It is about 8 GB and not mine to
redistribute. It is publicly available from Los Alamos National Laboratory:
<https://csr.lanl.gov/data/cyber1/>

The AI-agent traces were generated locally from real Claude Code tool-call
transcripts (see `generate_agent_traces.py` and `generate_external_traces.py`). The
trace file itself is not included, so the Layer 9 numbers cannot be re-run exactly
from this repository; those scripts can generate a new corpus.

Small synthetic samples for all three domains are included in `samples/`, so
the system can be run end to end without any external download. They
demonstrate that it works; they do not reproduce the numbers above.

---

## Built by

**Shehab Shibli**, B.Sc. Network Engineering and Computer Security
[Portfolio](https://shehab6157-design.github.io), [GitHub](https://github.com/shehab6157-design),
[LinkedIn](https://linkedin.com/in/shehab-shibli) and shehab6157@gmail.com
