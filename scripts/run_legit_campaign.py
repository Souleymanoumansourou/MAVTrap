#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Campagne de capture du trafic LEGITIME (tous les runs).

Ce script automatise la production de la classe 'legitimate' complete.
Pour chaque run, il enchaine :
    honeypot (scenario legitimate)  +  generateur de vol (plan donne)
et attend la fin avant de passer au suivant.

Chaque run a une COMBINAISON DISTINCTE (plan, duree), ce qui garantit la
variete de la classe de reference et evite le biais "tous les runs
identiques". Les fichiers sont nommes proprement et jamais ecrases.

PREALABLE : SITL doit deja tourner dans un terminal dedie.

Lancement type :
    python3 scripts/run_legit_campaign.py

Options utiles :
    --only N      ne produire que les N premiers runs
    --start K     commencer au run K (pour reprendre une campagne)
    --force       autoriser l'ecrasement de fichiers existants
    --scale F     multiplier les durees (test rapide : --scale 0.1)
    --gap S       pause en secondes entre deux runs (defaut 18)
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

# Plan de campagne : 10 runs, combinaisons (plan, duree) toutes distinctes.
LEGIT_RUNS = [
    {"plan": "hover",     "duration": 150},
    {"plan": "waypoints", "duration": 165},
    {"plan": "updown",    "duration": 175},
    {"plan": "hover",     "duration": 185},
    {"plan": "waypoints", "duration": 155},
    {"plan": "updown",    "duration": 195},
    {"plan": "hover",     "duration": 170},
    {"plan": "waypoints", "duration": 180},
    {"plan": "updown",    "duration": 160},
    {"plan": "hover",     "duration": 200},
    {"plan": "waypoints", "duration": 145},
    {"plan": "updown",    "duration": 190},
    {"plan": "hover",     "duration": 210},
    {"plan": "waypoints", "duration": 200},
    {"plan": "updown",    "duration": 150},
    {"plan": "hover",     "duration": 165},
    {"plan": "waypoints", "duration": 175},
    {"plan": "updown",    "duration": 205},
    {"plan": "hover",     "duration": 158},
    {"plan": "waypoints", "duration": 185},
]
# Runs 21 a 50 : extension deterministe (plans cycliques, durees balayees).
_LEGIT_PLANS = ["hover", "waypoints", "updown"]
for _i in range(30):
    LEGIT_RUNS.append({"plan": _LEGIT_PLANS[_i % 3], "duration": 145 + (_i % 13) * 5})


HONEYPOT = PROJECT_ROOT / "honeypot" / "honeypot.py"
GENERATOR = PROJECT_ROOT / "traffic" / "legit_flight.py"
CAMPAIGN_LOG_DIR = config.REPORTS_DIR / "campaign_logs"


def sitl_reachable() -> bool:
    """Verifie rapidement que SITL repond avant de lancer la campagne."""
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


def run_one(index: int, plan: str, duration: int, force: bool, gap: int) -> bool:
    run_id = f"legitimate_run{index:02d}"
    out_rel = f"data/logs/{run_id}.csv"
    out_abs = PROJECT_ROOT / out_rel

    print("=" * 64)
    print(f"RUN {index:02d}/{len(LEGIT_RUNS)}  |  plan={plan}  duree={duration}s  -> {run_id}.csv")
    print("-" * 64)

    if out_abs.exists() and not force:
        print(f"  [skip] {run_id}.csv existe deja (utilise --force pour refaire).")
        return True

    hp_duration = duration + 30  # borne haute ; le honeypot s'arrete au depart du client
    hp_log = CAMPAIGN_LOG_DIR / f"{run_id}_honeypot.log"
    gen_log = CAMPAIGN_LOG_DIR / f"{run_id}_generateur.log"

    hp_cmd = [
        sys.executable, str(HONEYPOT),
        "--scenario", "legitimate",
        "--duration", str(hp_duration),
        "--output", out_rel,
    ]
    if force:
        hp_cmd.append("--force")

    gen_cmd = [
        sys.executable, str(GENERATOR),
        "--conn", config.HONEYPOT_CONNECTION,
        "--plan", plan,
        "--duration", str(duration),
    ]

    with open(hp_log, "w") as hlog, open(gen_log, "w") as glog:
        print("  [honeypot] demarrage...")
        hp = subprocess.Popen(hp_cmd, stdout=hlog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        time.sleep(4)  # laisser le honeypot ouvrir son port

        print("  [generateur] demarrage du vol...")
        gen = subprocess.Popen(gen_cmd, stdout=glog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))

        gen.wait()
        try:
            hp.wait(timeout=45)
        except subprocess.TimeoutExpired:
            hp.terminate()
            hp.wait(timeout=10)

    ok = out_abs.exists()
    if ok:
        print(f"  [ok] {summarize_csv(out_abs)}")
    else:
        print("  [ECHEC] aucun fichier produit. Voir les logs :")
        print(f"          {hp_log}")
        print(f"          {gen_log}")

    if index < len(LEGIT_RUNS):
        print(f"  [pause] {gap}s pour laisser le drone se poser avant le run suivant.")
        time.sleep(gap)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — campagne legitime")
    ap.add_argument("--only", type=int, default=None, help="ne produire que les N premiers runs")
    ap.add_argument("--start", type=int, default=1, help="commencer au run K")
    ap.add_argument("--force", action="store_true", help="autoriser l'ecrasement")
    ap.add_argument("--scale", type=float, default=1.0, help="multiplier les durees (test)")
    ap.add_argument("--gap", type=int, default=18, help="pause entre runs (s)")
    args = ap.parse_args()

    CAMPAIGN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 64)
    print("MAVTrap — Campagne de capture du trafic LEGITIME")
    print(f"  runs prevus : {len(LEGIT_RUNS)}")
    print("=" * 64)

    print("Verification de SITL...")
    if not sitl_reachable():
        print("ECHEC : SITL ne repond pas. Lance-le d'abord dans un terminal :")
        print("  cd ~/ardupilot/ArduCopter && sim_vehicle.py -v ArduCopter --console")
        return 1
    print("SITL operationnel.\n")

    runs = list(enumerate(LEGIT_RUNS, start=1))
    runs = [r for r in runs if r[0] >= args.start]
    if args.only is not None:
        runs = runs[: args.only]

    results = []
    for index, spec in runs:
        duration = max(8, int(spec["duration"] * args.scale))
        ok = run_one(index, spec["plan"], duration, args.force, args.gap)
        results.append((index, ok))

    print("=" * 64)
    n_ok = sum(1 for _, ok in results if ok)
    print(f"CAMPAGNE TERMINEE : {n_ok}/{len(results)} run(s) produit(s).")
    print("Controle conseille :")
    print("  python3 scripts/check_step2_legit_logs.py data/logs/legitimate_run*.csv")
    print("=" * 64)
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
