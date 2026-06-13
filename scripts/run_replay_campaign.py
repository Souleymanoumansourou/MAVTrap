#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Campagne de capture de la classe REJEU (replay), tous les runs.

Produit la classe 'replay' complete en enchainant automatiquement :
    honeypot (scenario replay)  +  generateur de rejeu (capture puis renvoi)

Chaque run a une COMBINAISON DISTINCTE (duree de capture, vitesse de rejeu,
duree totale). Les vitesses 'original' et 'fast' diversifient la cadence
du rejeu.

PREALABLE : SITL doit deja tourner dans un terminal dedie.

Lancement type :
    python3 scripts/run_replay_campaign.py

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

# 10 runs rejeu : capture et vitesse variees.
REPLAY_RUNS = [
    {"capture": 8,  "speed": "original", "duration": 150},
    {"capture": 10, "speed": "fast",     "duration": 160},
    {"capture": 6,  "speed": "original", "duration": 150},
    {"capture": 12, "speed": "fast",     "duration": 170},
    {"capture": 8,  "speed": "original", "duration": 155},
    {"capture": 10, "speed": "fast",     "duration": 150},
    {"capture": 7,  "speed": "original", "duration": 160},
    {"capture": 9,  "speed": "fast",     "duration": 150},
    {"capture": 6,  "speed": "original", "duration": 165},
    {"capture": 11, "speed": "fast",     "duration": 145},
    {"capture": 7,  "speed": "fast",     "duration": 155},
    {"capture": 9,  "speed": "original", "duration": 165},
    {"capture": 5,  "speed": "fast",     "duration": 150},
    {"capture": 11, "speed": "original", "duration": 170},
    {"capture": 8,  "speed": "fast",     "duration": 145},
    {"capture": 6,  "speed": "original", "duration": 160},
    {"capture": 10, "speed": "original", "duration": 150},
    {"capture": 12, "speed": "fast",     "duration": 165},
    {"capture": 7,  "speed": "original", "duration": 158},
    {"capture": 9,  "speed": "fast",     "duration": 150},
]
# Runs 21 a 50 : balayage de la duree de capture et de la vitesse.
_RP_CAP = [5, 6, 7, 8, 9, 10, 11, 12]
_RP_SPD = ["original", "fast"]
for _i in range(30):
    REPLAY_RUNS.append({"capture": _RP_CAP[_i % len(_RP_CAP)], "speed": _RP_SPD[_i % 2],
                       "duration": 145 + (_i % 7) * 5})


HONEYPOT = PROJECT_ROOT / "honeypot" / "honeypot.py"
GENERATOR = PROJECT_ROOT / "attacks" / "replay_attack.py"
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
    a2d_types = Counter()
    n = 0
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) == 7:
                n += 1
                directions[row[6]] += 1
                if row[6] == "a2d":
                    a2d_types[row[1]] += 1
    tele = sum(c for t, c in a2d_types.items()
               if t in {"ATTITUDE", "GLOBAL_POSITION_INT", "VFR_HUD", "SYS_STATUS",
                        "RAW_IMU", "GPS_RAW_INT", "AHRS", "AHRS2"})
    return (f"{n} messages (a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}, "
            f"telemetrie_a2d={tele})")


def run_one(index: int, spec: dict, force: bool, gap: int, scale: float) -> bool:
    run_id = f"replay_run{index:02d}"
    out_rel = f"data/logs/{run_id}.csv"
    out_abs = PROJECT_ROOT / out_rel
    duration = max(20, int(spec["duration"] * scale))
    capture = max(4, int(spec["capture"] * scale)) if scale < 1 else spec["capture"]

    print("=" * 64)
    print(f"RUN {index:02d}/{len(REPLAY_RUNS)}  |  capture={capture}s "
          f"speed={spec['speed']} duree={duration}s  -> {run_id}.csv")
    print("-" * 64)

    if out_abs.exists() and not force:
        print(f"  [skip] {run_id}.csv existe deja (--force pour refaire).")
        return True

    hp_duration = duration + 30
    hp_log = CAMPAIGN_LOG_DIR / f"{run_id}_honeypot.log"
    gen_log = CAMPAIGN_LOG_DIR / f"{run_id}_attaque.log"

    hp_cmd = [sys.executable, str(HONEYPOT),
              "--scenario", "replay", "--duration", str(hp_duration), "--output", out_rel]
    if force:
        hp_cmd.append("--force")

    gen_cmd = [sys.executable, str(GENERATOR),
               "--conn", config.HONEYPOT_CONNECTION,
               "--capture-seconds", str(capture),
               "--speed", spec["speed"],
               "--duration", str(duration)]

    with open(hp_log, "w") as hlog, open(gen_log, "w") as glog:
        print("  [honeypot] demarrage...")
        hp = subprocess.Popen(hp_cmd, stdout=hlog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        time.sleep(4)
        print("  [attaque] capture puis rejeu...")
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
    if index < len(REPLAY_RUNS):
        print(f"  [pause] {gap}s avant le run suivant.")
        time.sleep(gap)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — campagne rejeu")
    ap.add_argument("--only", type=int, default=None)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--gap", type=int, default=12)
    args = ap.parse_args()

    CAMPAIGN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 64)
    print("MAVTrap — Campagne de capture de la classe REJEU")
    print(f"  runs prevus : {len(REPLAY_RUNS)}")
    print("=" * 64)
    print("Verification de SITL...")
    if not sitl_reachable():
        print("ECHEC : SITL ne repond pas. Lance-le d'abord :")
        print("  cd ~/ardupilot/ArduCopter && sim_vehicle.py -v ArduCopter --console")
        return 1
    print("SITL operationnel.\n")

    runs = [r for r in enumerate(REPLAY_RUNS, start=1) if r[0] >= args.start]
    if args.only is not None:
        runs = runs[: args.only]

    results = []
    for index, spec in runs:
        results.append((index, run_one(index, spec, args.force, args.gap, args.scale)))

    print("=" * 64)
    n_ok = sum(1 for _, ok in results if ok)
    print(f"CAMPAGNE REJEU TERMINEE : {n_ok}/{len(results)} run(s) produit(s).")
    print("Controle conseille :")
    print("  python3 scripts/check_step6_replay_logs.py data/logs/replay_run*.csv")
    print("=" * 64)
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
