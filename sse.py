"""
LEO NETWORK RESILIENCE SIMULATOR (DoS)
MCC + 3 fixed gateway stations

Abstract, non-radiating test model. All RF values are illustrative assumptions,
not measurements. No outcome is scripted: unserved users follow from
link quality -> capacity -> scheduling -> each user's TRUE requirement.
Standard library only.

How to read the model (one pass through the chain):
  1. A threat degrades the radio link (jamming, bursts) and/or the network
     (gateway failure, falsified demand reports).
  2. The link quality decides how much data fits in the beam (capacity).
  3. The MCC (control centre) shares that capacity between users, using the
     demand it *believes*, which may be corrupted.
  4. Each user is then judged against their TRUE minimum need. A user who
     gets less than that minimum counts as "unserved".
"""

import math
import random
import statistics
from dataclasses import dataclass, replace

# ================= 1. CONFIGURATION =================

# Capacity each gateway can push through (illustrative units)
GATEWAYS = {"Gateway_A": 600, "Gateway_B": 500, "Gateway_C": 450}

# What the satellite beam itself can carry in clear sky at the reference MODCOD
BEAM_CAPACITY = 1200

# Total demand per geographic zone, and how many user terminals share it
DEMAND = {"Zone_North": 550, "Zone_Central": 700, "Zone_South": 500}
TERMINALS = 1000

# Each user needs at least this share of their demand to count as "served".
# It is drawn per user, so some people are more tolerant than others.
MIN_RATIO_RANGE = (0.35, 0.65)

# Signal-to-noise ratio with no interference at all
CLEAR_SNR_DB = 12.0

# Available transmission modes, from slow-and-robust to fast-and-fragile:
# (spectral efficiency, SNR in dB at which the block error rate is 50%)
MODCODS = [(0.5, -1.0), (1.0, 2.0), (1.5, 4.5), (2.0, 7.0), (3.0, 10.0)]
REFERENCE_EFF = 2.0                       # capacity figures are quoted at this efficiency
FIXED_MODCOD = MODCODS[3]                 # an unprotected system never changes mode
TARGET_BLER = 0.05                        # adaptive mode picks the fastest mode under this error rate
BLER_SLOPE = 2.5                          # how sharply errors rise as SNR drops below threshold


@dataclass(frozen=True)
class Threat:
    """Everything an attacker (or a failure) can do. All defaults mean 'nothing happens'."""
    jam_db: tuple = (0.0, 0.0, 0.0)       # interference-to-noise per zone, 0 = none
    burst_prob: float = 0.0               # chance a user is hit by corruption bursts
    burst_loss: float = 0.0               # extra block loss for those users
    report_corruption: float = 0.0        # share of demand reports falsified outright
    report_drift: float = 0.0             # gradual corruption, hidden inside normal variation
    deny_diversity: bool = False          # jam the second satellite link too
    failed_gateway: str = ""              # name of a gateway that is down, if any


@dataclass(frozen=True)
class Defence:
    """Countermeasures the operator can switch on. All off = unprotected system."""
    adaptive_modcod: bool = False         # lower the rate to survive interference
    interference_avoidance: bool = False  # hop/re-plan: less jamming, less spectrum
    arq: bool = False                     # retransmit lost blocks (costs airtime)
    report_validation: bool = False       # check reports against subscriber history
    admission_control: bool = False       # guarantee minimums before sharing the rest
    standby_gateway: bool = False         # MCC activates partial spare capacity
    robust_modcod: bool = False           # extra very-low-rate emergency mode
    satellite_diversity: bool = False     # use a second satellite when in view


# --- Defence parameters (the "optimistic" values; see PROFILES below) ---
ROBUST_MODE = (0.25, -4.0)                # emergency mode: very slow, survives heavy jamming
DIVERSITY_VISIBILITY = 0.80               # chance a second satellite is usable
DIVERSITY_GAIN_DB = 4.0                   # less jamming from another direction
DIVERSITY_BURST_ESCAPE = 0.50             # share of burst-hit users who get away
SECOND_SAT_CAPACITY = 400                 # extra beam capacity (still capped by the gateways)
HOP_GAIN_DB = 6.0                         # jamming removed by frequency hopping
HOP_SPECTRUM_COST = 0.10                  # share of capacity lost to hopping
ARQ_RETRIES = 2                           # how many times a lost block is resent
STANDBY_CAPACITY = 300                    # spare capacity the MCC can bring online
DETECTION_RATE = 0.90                     # share of false reports caught
FALSE_ALARM_RATE = 0.03                   # honest reports wrongly replaced
HISTORY_NOISE = 0.10                      # error of the historical estimate (±10%)
ADMIT_HEADROOM = 1.03                     # safety margin above each user's minimum
LOSS_ESTIMATE_ERROR = 0.0                 # std. dev. of the MCC's per-user loss estimate

# --- Attacker parameter (deliberately NOT in PROFILES) ---
# Size of the "drift" attack: reports shifted by up to ±12%, small enough to
# look like normal variation. It is its own constant so that switching profile
# changes only the defences, never the attack.
DRIFT_MAGNITUDE = 0.12

# Two assumption sets. Only the DEFENCES' performance differs between them,
# never the threats. "optimistic" = the values above, "conservative" = weaker.
PROFILES = {
    "optimistic": {},
    "conservative": dict(HOP_GAIN_DB=3.0, HOP_SPECTRUM_COST=0.15,
                         STANDBY_CAPACITY=150, DETECTION_RATE=0.70,
                         FALSE_ALARM_RATE=0.05, HISTORY_NOISE=0.25,
                         LOSS_ESTIMATE_ERROR=0.10),
}
ACTIVE_PROFILE = "conservative"

# ================= 2. USERS =================

@dataclass
class User:
    zone: int            # index of the zone (0 = North, 1 = Central, 2 = South)
    demand: float        # what the user truly needs
    min_ratio: float     # share of that demand below which the user counts as unserved


def build_users(rng):
    """Create TERMINALS users, split across zones in proportion to zone demand."""
    total = sum(DEMAND.values())
    exact = [TERMINALS * d / total for d in DEMAND.values()]
    # Round down, then hand the leftover users to the zones with the biggest
    # fractional parts, so the total is exactly TERMINALS.
    counts = [math.floor(x) for x in exact]
    order = sorted(range(len(exact)), key=lambda i: exact[i] - counts[i], reverse=True)
    for i in order[:TERMINALS - sum(counts)]:
        counts[i] += 1
    # Each user in a zone gets an equal slice of the zone demand
    return [User(z, d / counts[z], rng.uniform(*MIN_RATIO_RANGE))
            for z, d in enumerate(DEMAND.values()) for _ in range(counts[z])]

# ================= 3. LINK MODEL =================

def bler(snr_db, threshold_db):
    """Block error rate: ~0 well above the threshold, 50% at it, ~1 well below."""
    return 1 / (1 + math.exp(BLER_SLOPE * (snr_db - threshold_db)))


def link_state(jam_db, defence, second_sat=False):
    """Return (spectral efficiency, block error rate) for one zone."""
    # Defences that weaken the jamming are applied first (never below zero)
    if defence.interference_avoidance and jam_db > 0:
        jam_db = max(0.0, jam_db - HOP_GAIN_DB)
    if second_sat and jam_db > 0:
        jam_db = max(0.0, jam_db - DIVERSITY_GAIN_DB)

    # Jamming adds to the noise floor, which lowers the effective SNR
    jam_power = 10 ** (jam_db / 10) if jam_db > 0 else 0.0
    snr = CLEAR_SNR_DB - 10 * math.log10(1 + jam_power)

    if defence.adaptive_modcod:
        # Pick the fastest mode that still stays under the target error rate.
        # Modes faster than the reference are skipped (capacity is quoted at
        # the reference, so we never plan above it).
        modes = ([ROBUST_MODE] if defence.robust_modcod else []) + MODCODS
        usable = [m for m in modes if m[0] <= REFERENCE_EFF and bler(snr, m[1]) <= TARGET_BLER]
        # If nothing is safe, fall back to the slowest mode and accept the errors
        eff, threshold = usable[-1] if usable else modes[0]
    else:
        eff, threshold = FIXED_MODCOD
    return eff, bler(snr, threshold)

# ================= 4. SCHEDULER =================

def reported_values(users, threat, defence, rng):
    """What the MCC believes: (demand, minimum ratio) for every user."""
    reports = []
    for u in users:
        # Draw all five numbers for every user, always, so that different
        # scenarios share the same randomness and can be compared fairly.
        r_bad, r_dir, r_det, r_fa, r_h = (rng.random() for _ in range(5))
        demand, minimum = u.demand, u.min_ratio

        # A user is either falsified outright, slowly drifted, or honest
        corrupted = r_bad < threat.report_corruption
        drifted = (not corrupted) and r_bad < threat.report_corruption + threat.report_drift

        if corrupted:
            # Crude falsification: report is inflated 3x or cut to a quarter
            factor = 3.0 if r_dir < 0.5 else 0.25
            demand *= factor
            minimum = min(1.0, minimum * factor)
        if drifted:
            # Subtle falsification: a small shift in either direction
            demand *= 1.0 + DRIFT_MAGNITUDE * (2 * r_dir - 1)
            minimum = min(1.0, minimum * 1.1)

        # Validation: compare against history. It catches most falsified
        # reports, but also wrongly flags a few honest ones. Drifted reports
        # are never flagged, because they sit inside normal variation.
        if defence.report_validation and (
                (corrupted and r_det < DETECTION_RATE) or
                (not corrupted and not drifted and r_fa < FALSE_ALARM_RATE)):
            # A flagged report is replaced by a noisy historical estimate
            demand = u.demand * (1 + HISTORY_NOISE * (2 * r_h - 1))
            minimum = sum(MIN_RATIO_RANGE) / 2    # average minimum, since history can't know it
        reports.append((demand, minimum))
    return reports


def schedule(users, reports, links, loss, capacity, defence):
    """Return the payload rate granted to each user. Capacity is in airtime units."""
    cost, want, floor = [], [], []
    for u, (demand, minimum), p in zip(users, reports, loss):
        eff = links[u.zone][0]

        if defence.arq:
            # With retransmission a block only fails if every attempt fails,
            # but the extra attempts use more airtime.
            residual = p ** (ARQ_RETRIES + 1)
            attempts = (1 - residual) / (1 - p) if p < 1 else ARQ_RETRIES + 1
            success = 1 - residual
        else:
            attempts, success = 1.0, 1 - p

        # Slower modes and retransmissions both make each payload unit costlier
        airtime = attempts * REFERENCE_EFF / eff
        success = max(success, 1e-6)          # avoid dividing by zero below
        cost.append(airtime)
        want.append(demand)
        # The least we must send so that, after losses, the user still
        # receives their (reported) minimum plus a small safety margin.
        floor.append(min(demand, demand * minimum * ADMIT_HEADROOM / success))

    grant = [0.0] * len(users)
    if defence.admission_control:
        # Guarantee minimums first, cheapest users first, so the available
        # capacity covers as many people as possible. Anyone we can't afford
        # simply gets nothing from this step.
        for i in sorted(range(len(users)), key=lambda i: floor[i] * cost[i]):
            need = floor[i] * cost[i]
            if need <= capacity:
                grant[i] = floor[i]
                capacity -= need

    # Share whatever is left in proportion to each user's unmet demand
    remaining = sum((w - g) * c for w, g, c in zip(want, grant, cost))
    if remaining > 0 and capacity > 0:
        scale = min(1.0, capacity / remaining)    # never give more than asked
        grant = [g + (w - g) * scale for g, w in zip(grant, want)]
    return grant

# ================= 5. SIMULATION =================

def simulate(threat, defence, seed):
    """Run one scenario once. The seed makes the run repeatable."""
    rng = random.Random(seed)
    users = build_users(rng)

    # Is a second satellite usable? Needs the defence, an attacker who isn't
    # also jamming it, and a bit of luck (it may not be in view).
    second_sat = (defence.satellite_diversity and not threat.deny_diversity and
                  random.Random(seed + 4).random() < DIVERSITY_VISIBILITY)
    links = [link_state(j, defence, second_sat) for j in threat.jam_db]

    # Capacity is limited by whichever is smaller: gateways or the beam
    gateway_cap = sum(c for n, c in GATEWAYS.items() if n != threat.failed_gateway)
    if defence.standby_gateway and threat.failed_gateway:
        gateway_cap += STANDBY_CAPACITY
    beam_cap = BEAM_CAPACITY + (SECOND_SAT_CAPACITY if second_sat else 0)
    capacity = min(gateway_cap, beam_cap)
    if defence.interference_avoidance and any(threat.jam_db):
        capacity *= 1 - HOP_SPECTRUM_COST     # hopping only costs spectrum when there is jamming

    # What the MCC thinks users need (separate random stream per purpose)
    reports = reported_values(users, threat, defence, random.Random(seed + 1))

    burst_rng = random.Random(seed + 2)
    error_rng = random.Random(seed + 3)
    actual, expected = [], []                 # real loss vs. loss the MCC plans for
    for u in users:
        p = links[u.zone][1]                  # normal loss from the zone's link quality
        escape = DIVERSITY_BURST_ESCAPE if second_sat else 0.0
        hit = burst_rng.random() < threat.burst_prob * (1 - escape)
        # A burst adds extra loss on top: survive only if both layers let it through
        q = 1 - (1 - p) * (1 - threat.burst_loss) if hit else p
        actual.append(q)
        # ARQ feedback (ACK/NACK) reveals each user's real loss to the MCC;
        # without it the MCC only knows the zone average link quality.
        estimate = min(0.99, max(0.0, q + error_rng.gauss(0, LOSS_ESTIMATE_ERROR)))
        expected.append(estimate if defence.arq else p)

    grants = schedule(users, reports, links, expected, capacity, defence)

    # Judge the outcome against the TRUE demand and TRUE minimum, not the reports
    delivered, unserved, ratios = 0.0, 0, []
    zone_unserved, zone_total = [0, 0, 0], [0, 0, 0]
    for u, grant, p in zip(users, grants, actual):
        success = 1 - p ** (ARQ_RETRIES + 1) if defence.arq else 1 - p
        got = min(u.demand, grant * success)  # can't receive more than you need
        ratio = got / u.demand
        delivered += got
        ratios.append(ratio)
        zone_total[u.zone] += 1
        if ratio < u.min_ratio:
            unserved += 1
            zone_unserved[u.zone] += 1

    # Jain's fairness index: 1.0 = everyone treated equally, lower = more uneven
    fairness = (sum(ratios) ** 2 / (len(ratios) * sum(r * r for r in ratios))
                if any(ratios) else 0.0)
    return {"unserved": unserved, "delivered": delivered, "fairness": fairness,
            "zones": [100 * a / b for a, b in zip(zone_unserved, zone_total)]}


def monte_carlo(threat, defence, runs=100):
    """Repeat the simulation with different seeds and summarise the results."""
    res = [simulate(threat, defence, 42 + 10 * i) for i in range(runs)]
    un = sorted(r["unserved"] for r in res)
    return {
        "unserved": statistics.mean(un),
        "p95": un[int(0.95 * (runs - 1))],    # 95% of runs were this good or better
        "delivered": statistics.mean(r["delivered"] for r in res),
        "fairness": statistics.mean(r["fairness"] for r in res),
        "zones": [statistics.mean(r["zones"][z] for r in res) for z in range(3)],
    }

# ================= 6. SCENARIOS =================

RF = Threat(jam_db=(3.0, 6.0, 3.0))                        # jamming only
GATEWAY = Threat(failed_gateway="Gateway_A")               # one gateway down
BAD_DATA = Threat(report_corruption=0.25)                  # falsified demand reports only
CORRUPTION_JAM = Threat(jam_db=(6.0, 9.0, 6.0), burst_prob=0.25,
                        burst_loss=0.50, report_corruption=0.25)
COMBINED = replace(CORRUPTION_JAM, failed_gateway="Gateway_A")

# An informed attacker: strong jamming, hits the second satellite too, mixes
# obvious and subtle data corruption, and takes out the biggest gateway.
TARGETED = Threat(jam_db=(9.0, 12.0, 9.0), burst_prob=0.35, burst_loss=0.60,
                  report_corruption=0.15, report_drift=0.20,
                  deny_diversity=True, failed_gateway="Gateway_A")

# The targeted attack scaled from 60% to 140% strength
SCALES = (0.6, 0.8, 1.0, 1.2, 1.4)
ESCALATION = [
    replace(TARGETED, jam_db=tuple(j * s for j in TARGETED.jam_db),
            burst_prob=min(0.9, TARGETED.burst_prob * s))
    for s in SCALES
]

SCENARIOS = {
    "Baseline": Threat(),
    "RF jamming & interference": RF,
    "Gateway disruption": GATEWAY,
    "Demand data corruption": BAD_DATA,
    "Data corruption jamming": CORRUPTION_JAM,
    "Combined": COMBINED,
    "Targeted (recon-informed)": TARGETED,
}

# Every defence switched on
FULL = Defence(True, True, True, True, True, True, True, True)


def main():
    # Overwrite the module constants with the chosen assumption profile
    globals().update(PROFILES[ACTIVE_PROFILE])
    print(f"\nASSUMPTION PROFILE: {ACTIVE_PROFILE}")

    # --- Table 1: every scenario, without and with protection ---
    print("\nSCENARIOS: unprotected vs protected (mean of 100 runs)")
    print("=" * 92)
    print(f"{'Scenario':<28}{'Unserved':>10}{'-> Prot.':>10}{'P95 prot.':>11}"
          f"{'Delivered':>11}{'-> Prot.':>10}{'Fair prot.':>12}{'Avail. prot.':>14}")
    for name, threat in SCENARIOS.items():
        a, b = monte_carlo(threat, Defence()), monte_carlo(threat, FULL)
        print(f"{name:<28}{a['unserved']:>10.0f}{b['unserved']:>10.0f}{b['p95']:>11}"
              f"{a['delivered']:>11.0f}{b['delivered']:>10.0f}{b['fairness']:>12.3f}"
              f"{100 * (1 - b['unserved'] / TERMINALS):>13.1f}%")

    # --- Table 2: build up the defences one by one (Combined threat) ---
    print("\nCOMBINED: defences added one at a time")
    print("=" * 60)
    steps = [("None", None), ("Adaptive MODCOD", "adaptive_modcod"),
             ("Interference avoidance", "interference_avoidance"),
             ("Retransmission (ARQ)", "arq"),
             ("Report validation", "report_validation"),
             ("Admission control", "admission_control"),
             ("Standby gateway", "standby_gateway"),
             ("Robust emergency mode", "robust_modcod"),
             ("Satellite diversity", "satellite_diversity")]
    defence = Defence()
    for label, field in steps:
        if field:
            defence = replace(defence, **{field: True})
        print(f"{label:<28}{monte_carlo(COMBINED, defence)['unserved']:>8.0f} unserved")

    # --- Table 3: how much worse does it get if one defence is missing? ---
    print("\nCOMBINED: cost of removing one defence from the full set")
    print("=" * 60)
    best = monte_carlo(COMBINED, FULL)
    for label, field in steps[1:]:
        r = monte_carlo(COMBINED, replace(FULL, **{field: False}))
        print(f"{label:<28}{r['unserved'] - best['unserved']:>+8.0f} unserved")

    # --- Table 4: how far can the attacker push before protection breaks? ---
    print("\nESCALATING TARGETED ATTACK (full protection active)")
    print("=" * 60)
    print(f"{'Jam scale':<12}{'Unserved':>10}{'P95':>8}{'Availability':>14}")
    for threat, scale in zip(ESCALATION, SCALES):
        r = monte_carlo(threat, FULL)
        avail = 100 * (1 - r['unserved'] / TERMINALS)
        print(f"{scale:<12.1f}{r['unserved']:>10.0f}{r['p95']:>8}{avail:>13.1f}%")

    # --- Table 5: which zones suffer most (unprotected -> protected) ---
    print("\nCOMBINED: % unserved by zone")
    print("=" * 60)
    a = monte_carlo(COMBINED, Defence())
    for z, name in enumerate(DEMAND):
        print(f"{name:<20}{a['zones'][z]:>8.1f}%  ->{best['zones'][z]:>7.1f}%")


if __name__ == "__main__":
    main()
