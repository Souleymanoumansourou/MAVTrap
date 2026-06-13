#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Campagne de capture de la classe SPOOFING (tous les runs).

Produit la classe 'spoofing' complete en enchainant automatiquement :
    honeypot (scenario spoofing)  +  generateur d'usurpation d'identites

Chaque run a une COMBINAISON DISTINCTE (nombre d'identites, rotation,
rate, duree). Le nombre d'identites usurpees varie de 2 a 10, ce qui
etale la signature et empeche la classe d'etre reduite a un cas unique.

PREALABLE : SITL doit deja tourner dans un terminal dedie.

Lancement type :
    python3 scripts/run_spoof_campaign.py

Options : --only N, --start K, --force, --scale F, --gap S
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402

# 10 runs spoofing : nombres d'identites et formes varies.
SPOOF_RUNS = [
    {"n": 2,  "rotation": "fast", "rate": 15, "duration": 150},
    {"n": 3,  "rotation": "slow", "rate": 20, "duration": 160},
    {"n": 5,  "rotation": "fast", "rate": 25, "duration": 150},
    {"n": 5,  "rotation": "slow", "rate": 15, "duration": 170},
    {"n": 8,  "rotation": "fast", "rate": 30, "duration": 150},
    {"n": 10, "rotation": "fast", "rate": 30, "duration": 140},
    {"n": 4,  "rotation": "slow", "rate": 18, "duration": 160},
    {"n": 6,  "rotation": "fast", "rate": 22, "duration": 150},
    {"n": 3,  "rotation": "fast", "rate": 12, "duration": 165},
    {"n": 10, "rotation": "slow", "rate": 25, "duration": 145},
    {"n": 2,  "rotation": "slow", "rate": 20, "duration": 155},
    {"n": 4,  "rotation": "fast", "rate": 28, "duration": 150},
    {"n": 6,  "rotation": "slow", "rate": 16, "duration": 165},
    {"n": 7,  "rotation": "fast", "rate": 24, "duration": 150},
    {"n": 8,  "rotation": "slow", "rate": 20, "duration": 160},
    {"n": 9,  "rotation": "fast", "rate": 26, "duration": 145},
    {"n": 3,  "rotation": "slow", "rate": 14, "duration": 170},
    {"n": 5,  "rotation": "fast", "rate": 18, "duration": 150},
    {"n": 10, "rotation": "fast", "rate": 22, "duration": 155},
    {"n": 6,  "rotation": "slow", "rate": 28, "duration": 150},
]
# Runs 21 a 50 : balayage du nombre d'identites, rotation et cadence.
_SP_N = [2, 3, 4, 5, 6, 7, 8, 9, 10]
_SP_ROT = ["fast", "slow"]
_SP_RATE = [14, 18, 22, 26, 30]
for _i in range(30):
    SPOOF_RUNS.append({"n": _SP_N[_i % len(_SP_N)], "rotation": _SP_ROT[_i % 2],
                      "rate": _SP_RATE[_i % len(_SP_RATE)], "duration": 145 + (_i % 6) * 5})


HONEYPOT = PROJECT_ROOT / "honeypot" / "honeypot.py"
GENERATOR = PROJECT_ROOT / "attacks" / "spoof_identity.py"
CAMPAIGN_LOG_DIR = config.REPORTS_DIR / "campaign_logs"


def sitl_reachable() -> bool:
    try:
        from pymavlink import mavutil
        m = mavutil.mavlink_connection(config.SITL_CONNECTION)
        hb = m.wait_heartbeat(timeout=10)
        m.close()
        return hb is not None
    except Exception:
        return False


def summarize_csv(path: Path) -> str:
    if not path.exists():
        return "fichier absent"
    directions = Counter()
    a2d_src = set()
    n = 0
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) == 7:
                n += 1
                directions[row[6]] += 1
                if row[6] == "a2d":
                    a2d_src.add(row[3])
    return (f"{n} messages (a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}, "
            f"sources distinctes={len(a2d_src)})")


def run_one(index: int, spec: dict, force: bool, gap: int, scale: float) -> bool:
    run_id = f"spoofing_run{index:02d}"
    out_rel = f"data/logs/{run_id}.csv"
    out_abs = PROJECT_ROOT / out_rel
    duration = max(8, int(spec["duration"] * scale))

    print("=" * 64)
    print(f"RUN {index:02d}/{len(SPOOF_RUNS)}  |  identites={spec['n']} "
          f"rotation={spec['rotation']} rate={spec['rate']} duree={duration}s  -> {run_id}.csv")
    print("-" * 64)

    if out_abs.exists() and not force:
        print(f"  [skip] {run_id}.csv existe deja (--force pour refaire).")
        return True

    hp_duration = duration + 30
    hp_log = CAMPAIGN_LOG_DIR / f"{run_id}_honeypot.log"
    gen_log = CAMPAIGN_LOG_DIR / f"{run_id}_attaque.log"

    hp_cmd = [sys.executable, str(HONEYPOT),
              "--scenario", "spoofing", "--duration", str(hp_duration), "--output", out_rel]
    if force:
        hp_cmd.append("--force")

    gen_cmd = [sys.executable, str(GENERATOR),
               "--conn", config.HONEYPOT_CONNECTION,
               "--n-identities", str(spec["n"]),
               "--rotation", spec["rotation"],
               "--rate", str(spec["rate"]),
               "--duration", str(duration)]

    with open(hp_log, "w") as hlog, open(gen_log, "w") as glog:
        print("  [honeypot] demarrage...")
        hp = subprocess.Popen(hp_cmd, stdout=hlog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        time.sleep(4)
        print("  [attaque] debut de l'usurpation...")
        gen = subprocess.Popen(gen_cmd, stdout=glog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        gen.wait()
        try:
            hp.wait(timeout=45)
        except subprocess.TimeoutExpired:
            hp.terminate()
            hp.wait(timeout=10)

    ok = out_abs.exists()
    print(f"  [{'ok' if ok else 'ECHEC'}] {summarize_csv(out_abs) if ok else 'aucun fichier'}")
    if index < len(SPOOF_RUNS):
        print(f"  [pause] {gap}s avant le run suivant.")
        time.sleep(gap)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — campagne spoofing")
    ap.add_argument("--only", type=int, default=None)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--gap", type=int, default=12)
    args = ap.parse_args()

    CAMPAIGN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 64)
    print("MAVTrap — Campagne de capture de la classe SPOOFING")
    print(f"  runs prevus : {len(SPOOF_RUNS)}")
    print("=" * 64)
    print("Verification de SITL...")
    if not sitl_reachable():
        print("ECHEC : SITL ne repond pas. Lance-le d'abord :")
        print("  cd ~/ardupilot/ArduCopter && sim_vehicle.py -v ArduCopter --console")
        return 1
    print("SITL operationnel.\n")

    runs = [r for r in enumerate(SPOOF_RUNS, start=1) if r[0] >= args.start]
    if args.only is not None:
        runs = runs[: args.only]

    results = []
    for index, spec in runs:
        results.append((index, run_one(index, spec, args.force, args.gap, args.scale)))

    print("=" * 64)
    n_ok = sum(1 for _, ok in results if ok)
    print(f"CAMPAGNE SPOOFING TERMINEE : {n_ok}/{len(results)} run(s) produit(s).")
    print("Controle conseille :")
    print("  python3 scripts/check_step5_spoofing_logs.py data/logs/spoofing_run*.csv")
    print("=" * 64)
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
