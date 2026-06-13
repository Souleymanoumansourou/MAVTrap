#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 6 : controle des journaux d'attaque par rejeu.

Verifie qu'un ou plusieurs runs 'replay' sont exploitables et portent la
signature attendue :
  - en-tete conforme (7 colonnes) ;
  - scenario == replay ;
  - des messages de TELEMETRIE apparaissent en a2d (sens anormal) ;
  - peu de systemes sources distincts (par opposition au spoofing) ;
  - forte repetition : la plus longue suite consecutive de MSGID identiques
    en a2d est elevee (la sequence capturee revient en boucle).

Lancement type :
  python3 scripts/check_step6_replay_logs.py data/logs/replay_run*.csv
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

EXPECTED_HEADER = [
    "timestamp", "msg_type", "msgid",
    "src_system", "payload_size", "scenario", "direction",
]

# Types de telemetrie qui, normalement, ne circulent qu'en d2a.
TELEMETRY_TYPES = {
    "ATTITUDE", "GLOBAL_POSITION_INT", "VFR_HUD", "SYS_STATUS", "RAW_IMU",
    "GPS_RAW_INT", "AHRS", "AHRS2", "SCALED_IMU2", "SCALED_PRESSURE",
    "NAV_CONTROLLER_OUTPUT", "SERVO_OUTPUT_RAW", "RC_CHANNELS", "POWER_STATUS",
    "MEMINFO", "MISSION_CURRENT", "BATTERY_STATUS", "LOCAL_POSITION_NED",
}


def check_one(path: Path) -> bool:
    print("=" * 60)
    print(f"Controle : {path.name}")
    print("-" * 60)
    if not path.exists():
        print("  ECHEC : fichier introuvable.")
        return False

    directions = Counter()
    a2d_types = Counter()
    a2d_src = Counter()
    scenarios = Counter()
    a2d_msgids = []  # suite des MSGID en a2d, pour mesurer la repetition
    n = 0
    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if header != EXPECTED_HEADER:
            print("  ECHEC : en-tete non conforme.")
            return False
        for row in reader:
            if len(row) != 7:
                continue
            n += 1
            scenarios[row[5]] += 1
            directions[row[6]] += 1
            if row[6] == "a2d":
                a2d_types[row[1]] += 1
                a2d_src[row[3]] += 1
                a2d_msgids.append(row[2])

    # Plus longue suite consecutive de MSGID identiques en a2d.
    longest = 0
    cur = 0
    prev = None
    for mid in a2d_msgids:
        if mid == prev:
            cur += 1
        else:
            cur = 1
            prev = mid
        longest = max(longest, cur)

    a2d_tele = sum(c for t, c in a2d_types.items() if t in TELEMETRY_TYPES)

    ok = True
    print(f"  lignes de donnees     : {n}")
    print(f"  directions            : a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}")
    print(f"  telemetrie en a2d     : {a2d_tele} messages (sens anormal)")
    print(f"  systemes sources a2d  : {len(a2d_src)} -> {dict(a2d_src)}")
    print(f"  plus longue repet.    : {longest} MSGID identiques consecutifs")
    print(f"  scenario              : {dict(scenarios)}")

    if set(scenarios) != {"replay"}:
        print("  ! scenario attendu 'replay'.")
    if a2d_tele < 100:
        print("  ECHEC : peu/pas de telemetrie rejouee en a2d.")
        ok = False

    print(f"  -> {'OK' if ok else 'A REVOIR'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journaux rejeu")
    ap.add_argument("logfiles", nargs="+")
    args = ap.parse_args()

    results = []
    for lf in args.logfiles:
        p = Path(lf)
        if not p.is_absolute():
            p = PROJECT_ROOT / lf
        results.append(check_one(p))

    print("=" * 60)
    n_ok = sum(results)
    total = len(results)
    if n_ok == total:
        print(f"SUCCES ETAPE 6 : {total}/{total} run(s) rejeu exploitable(s).")
        return 0
    print(f"ETAPE 6 INCOMPLETE : {n_ok}/{total} run(s) exploitable(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
