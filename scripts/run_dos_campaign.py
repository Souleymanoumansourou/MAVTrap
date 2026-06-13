#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Campagne de capture de la classe DoS (tous les runs).

Produit la classe 'dos' complete en enchainant automatiquement :
    honeypot (scenario dos)  +  generateur de flood (intensite donnee)

Chaque run a une COMBINAISON DISTINCTE (rate, pattern, msg, duree). Les
intensites vont de tres basse (proche du trafic normal) a haute, ce qui
empeche la classe d'etre trivialement separable par le seul volume et
renforce la portee scientifique de la comparaison H2.

PREALABLE : SITL doit deja tourner dans un terminal dedie.

Lancement type :
    python3 scripts/run_dos_campaign.py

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

# 10 runs DoS : intensites et formes variees, toutes distinctes.
DOS_RUNS = [
    {"rate": 60,   "pattern": "continuous", "msg": "heartbeat", "duration": 150},  # tres bas
    {"rate": 100,  "pattern": "continuous", "msg": "heartbeat", "duration": 160},
    {"rate": 200,  "pattern": "continuous", "msg": "ping",      "duration": 150},
    {"rate": 400,  "pattern": "continuous", "msg": "heartbeat", "duration": 150},
    {"rate": 800,  "pattern": "continuous", "msg": "heartbeat", "duration": 140},
    {"rate": 1500, "pattern": "continuous", "msg": "heartbeat", "duration": 130},  # haut
    {"rate": 300,  "pattern": "burst",      "msg": "heartbeat", "duration": 160},
    {"rate": 600,  "pattern": "burst",      "msg": "ping",      "duration": 150},
    {"rate": 90,   "pattern": "continuous", "msg": "ping",      "duration": 170},  # bas
    {"rate": 1000, "pattern": "burst",      "msg": "heartbeat", "duration": 140},
    {"rate": 75,   "pattern": "continuous", "msg": "ping",      "duration": 155},
    {"rate": 150,  "pattern": "continuous", "msg": "heartbeat", "duration": 165},
    {"rate": 250,  "pattern": "burst",      "msg": "heartbeat", "duration": 150},
    {"rate": 500,  "pattern": "continuous", "msg": "ping",      "duration": 145},
    {"rate": 700,  "pattern": "burst",      "msg": "heartbeat", "duration": 150},
    {"rate": 1200, "pattern": "continuous", "msg": "ping",      "duration": 135},
    {"rate": 350,  "pattern": "continuous", "msg": "heartbeat", "duration": 160},
    {"rate": 900,  "pattern": "burst",      "msg": "ping",      "duration": 140},
    {"rate": 120,  "pattern": "burst",      "msg": "heartbeat", "duration": 170},
    {"rate": 2000, "pattern": "continuous", "msg": "heartbeat", "duration": 120},
]
# Runs 21 a 50 : balayage deterministe des debits, motifs et messages.
_DOS_RATES = [50, 80, 120, 170, 240, 320, 450, 600, 850, 1150, 1600, 2000]
_DOS_PM = [("continuous", "heartbeat"), ("burst", "ping"),
           ("continuous", "ping"), ("burst", "heartbeat")]
for _i in range(30):
    _pat, _msg = _DOS_PM[_i % len(_DOS_PM)]
    DOS_RUNS.append({"rate": _DOS_RATES[_i % len(_DOS_RATES)], "pattern": _pat,
                     "msg": _msg, "duration": 135 + (_i % 8) * 7})


HONEYPOT = PROJECT_ROOT / "honeypot" / "honeypot.py"
GENERATOR = PROJECT_ROOT / "attacks" / "dos_flood.py"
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
    n = 0
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) == 7:
                n += 1
                directions[row[6]] += 1
    return f"{n} messages (a2d={directions.get('a2d', 0)}, d2a={directions.get('d2a', 0)})"


def run_one(index: int, spec: dict, force: bool, gap: int, scale: float) -> bool:
    run_id = f"dos_run{index:02d}"
    out_rel = f"data/logs/{run_id}.csv"
    out_abs = PROJECT_ROOT / out_rel
    duration = max(8, int(spec["duration"] * scale))

    print("=" * 64)
    print(f"RUN {index:02d}/{len(DOS_RUNS)}  |  rate={spec['rate']} "
          f"pattern={spec['pattern']} msg={spec['msg']} duree={duration}s  -> {run_id}.csv")
    print("-" * 64)

    if out_abs.exists() and not force:
        print(f"  [skip] {run_id}.csv existe deja (--force pour refaire).")
        return True

    hp_duration = duration + 30
    hp_log = CAMPAIGN_LOG_DIR / f"{run_id}_honeypot.log"
    gen_log = CAMPAIGN_LOG_DIR / f"{run_id}_attaque.log"

    hp_cmd = [sys.executable, str(HONEYPOT),
              "--scenario", "dos", "--duration", str(hp_duration), "--output", out_rel]
    if force:
        hp_cmd.append("--force")

    gen_cmd = [sys.executable, str(GENERATOR),
               "--conn", config.HONEYPOT_CONNECTION,
               "--rate", str(spec["rate"]),
               "--pattern", spec["pattern"],
               "--msg", spec["msg"],
               "--duration", str(duration)]

    with open(hp_log, "w") as hlog, open(gen_log, "w") as glog:
        print("  [honeypot] demarrage...")
        hp = subprocess.Popen(hp_cmd, stdout=hlog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        time.sleep(4)
        print("  [attaque] debut du flood...")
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
    if index < len(DOS_RUNS):
        print(f"  [pause] {gap}s avant le run suivant.")
        time.sleep(gap)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — campagne DoS")
    ap.add_argument("--only", type=int, default=None)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--gap", type=int, default=12)
    args = ap.parse_args()

    CAMPAIGN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 64)
    print("MAVTrap — Campagne de capture de la classe DoS")
    print(f"  runs prevus : {len(DOS_RUNS)}")
    print("=" * 64)
    print("Verification de SITL...")
    if not sitl_reachable():
        print("ECHEC : SITL ne repond pas. Lance-le d'abord :")
        print("  cd ~/ardupilot/ArduCopter && sim_vehicle.py -v ArduCopter --console")
        return 1
    print("SITL operationnel.\n")

    runs = [r for r in enumerate(DOS_RUNS, start=1) if r[0] >= args.start]
    if args.only is not None:
        runs = runs[: args.only]

    results = []
    for index, spec in runs:
        results.append((index, run_one(index, spec, args.force, args.gap, args.scale)))

    print("=" * 64)
    n_ok = sum(1 for _, ok in results if ok)
    print(f"CAMPAGNE DoS TERMINEE : {n_ok}/{len(results)} run(s) produit(s).")
    print("Controle conseille :")
    print("  python3 scripts/check_step3_dos_logs.py data/logs/dos_run*.csv")
    print("=" * 64)
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
