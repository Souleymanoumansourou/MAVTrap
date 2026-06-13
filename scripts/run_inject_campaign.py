#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Campagne de capture de la classe INJECTION (tous les runs).

Produit la classe 'injection' complete en enchainant automatiquement :
    honeypot (scenario injection)  +  generateur de commandes forgees

Chaque run a une COMBINAISON DISTINCTE (sysid, interval, jeu de commandes,
duree). Les sysid varient : certains imitent la station legitime (255),
d'autres sont etrangers. Cela rend la classe robuste : le detecteur doit
apprendre que la signature est le FLUX de commandes, pas seulement un
systeme source etranger.

PREALABLE : SITL doit deja tourner dans un terminal dedie.

Lancement type :
    python3 scripts/run_inject_campaign.py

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

# 10 runs injection : combinaisons distinctes.
INJECT_RUNS = [
    {"sysid": 255, "interval": 1.0, "cmd": "mixed", "duration": 150},  # imite la GCS
    {"sysid": 255, "interval": 0.5, "cmd": "mode",  "duration": 160},
    {"sysid": 200, "interval": 1.0, "cmd": "mixed", "duration": 150},  # source etrangere
    {"sysid": 200, "interval": 2.0, "cmd": "arm",   "duration": 170},
    {"sysid": 100, "interval": 0.8, "cmd": "mixed", "duration": 155},
    {"sysid": 255, "interval": 1.5, "cmd": "servo", "duration": 150},
    {"sysid": 10,  "interval": 1.0, "cmd": "mixed", "duration": 160},
    {"sysid": 255, "interval": 0.7, "cmd": "speed", "duration": 150},
    {"sysid": 200, "interval": 1.2, "cmd": "mode",  "duration": 165},
    {"sysid": 50,  "interval": 0.6, "cmd": "mixed", "duration": 145},
    {"sysid": 100, "interval": 1.5, "cmd": "mode",  "duration": 150},
    {"sysid": 10,  "interval": 0.5, "cmd": "arm",   "duration": 160},
    {"sysid": 255, "interval": 2.0, "cmd": "mixed", "duration": 150},
    {"sysid": 50,  "interval": 1.0, "cmd": "servo", "duration": 170},
    {"sysid": 200, "interval": 0.9, "cmd": "speed", "duration": 155},
    {"sysid": 100, "interval": 1.3, "cmd": "arm",   "duration": 150},
    {"sysid": 255, "interval": 0.4, "cmd": "mixed", "duration": 145},
    {"sysid": 10,  "interval": 1.8, "cmd": "mode",  "duration": 165},
    {"sysid": 50,  "interval": 1.1, "cmd": "mixed", "duration": 150},
    {"sysid": 200, "interval": 0.6, "cmd": "servo", "duration": 160},
]
# Runs 21 a 50 : combinaisons deterministes systeme/intervalle/commande.
_INJ_SYS = [255, 200, 100, 50, 10]
_INJ_CMD = ["mixed", "mode", "arm", "servo", "speed"]
_INJ_IV = [0.4, 0.6, 0.8, 1.0, 1.3, 1.6, 2.0]
for _i in range(30):
    INJECT_RUNS.append({"sysid": _INJ_SYS[_i % 5], "interval": _INJ_IV[_i % len(_INJ_IV)],
                        "cmd": _INJ_CMD[_i % 5], "duration": 145 + (_i % 6) * 6})


HONEYPOT = PROJECT_ROOT / "honeypot" / "honeypot.py"
GENERATOR = PROJECT_ROOT / "attacks" / "cmd_inject.py"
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
    types = Counter()
    n = 0
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) == 7:
                n += 1
                directions[row[6]] += 1
                if row[6] == "a2d":
                    types[row[1]] += 1
    return (f"{n} messages (a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}, "
            f"COMMAND_LONG={types.get('COMMAND_LONG',0)})")


def run_one(index: int, spec: dict, force: bool, gap: int, scale: float) -> bool:
    run_id = f"injection_run{index:02d}"
    out_rel = f"data/logs/{run_id}.csv"
    out_abs = PROJECT_ROOT / out_rel
    duration = max(8, int(spec["duration"] * scale))

    print("=" * 64)
    print(f"RUN {index:02d}/{len(INJECT_RUNS)}  |  sysid={spec['sysid']} "
          f"interval={spec['interval']}s cmd={spec['cmd']} duree={duration}s  -> {run_id}.csv")
    print("-" * 64)

    if out_abs.exists() and not force:
        print(f"  [skip] {run_id}.csv existe deja (--force pour refaire).")
        return True

    hp_duration = duration + 30
    hp_log = CAMPAIGN_LOG_DIR / f"{run_id}_honeypot.log"
    gen_log = CAMPAIGN_LOG_DIR / f"{run_id}_attaque.log"

    hp_cmd = [sys.executable, str(HONEYPOT),
              "--scenario", "injection", "--duration", str(hp_duration), "--output", out_rel]
    if force:
        hp_cmd.append("--force")

    gen_cmd = [sys.executable, str(GENERATOR),
               "--conn", config.HONEYPOT_CONNECTION,
               "--sysid", str(spec["sysid"]),
               "--interval", str(spec["interval"]),
               "--cmd", spec["cmd"],
               "--duration", str(duration)]

    with open(hp_log, "w") as hlog, open(gen_log, "w") as glog:
        print("  [honeypot] demarrage...")
        hp = subprocess.Popen(hp_cmd, stdout=hlog, stderr=subprocess.STDOUT,
                              cwd=str(PROJECT_ROOT))
        time.sleep(4)
        print("  [attaque] debut de l'injection...")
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
    if index < len(INJECT_RUNS):
        print(f"  [pause] {gap}s avant le run suivant.")
        time.sleep(gap)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — campagne injection")
    ap.add_argument("--only", type=int, default=None)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--gap", type=int, default=12)
    args = ap.parse_args()

    CAMPAIGN_LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 64)
    print("MAVTrap — Campagne de capture de la classe INJECTION")
    print(f"  runs prevus : {len(INJECT_RUNS)}")
    print("=" * 64)
    print("Verification de SITL...")
    if not sitl_reachable():
        print("ECHEC : SITL ne repond pas. Lance-le d'abord :")
        print("  cd ~/ardupilot/ArduCopter && sim_vehicle.py -v ArduCopter --console")
        return 1
    print("SITL operationnel.\n")

    runs = [r for r in enumerate(INJECT_RUNS, start=1) if r[0] >= args.start]
    if args.only is not None:
        runs = runs[: args.only]

    results = []
    for index, spec in runs:
        results.append((index, run_one(index, spec, args.force, args.gap, args.scale)))

    print("=" * 64)
    n_ok = sum(1 for _, ok in results if ok)
    print(f"CAMPAGNE INJECTION TERMINEE : {n_ok}/{len(results)} run(s) produit(s).")
    print("Controle conseille :")
    print("  python3 scripts/check_step4_injection_logs.py data/logs/injection_run*.csv")
    print("=" * 64)
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
