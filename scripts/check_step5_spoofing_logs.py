#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 5 : controle des journaux d'attaque par spoofing.

Verifie qu'un ou plusieurs runs 'spoofing' sont exploitables et portent
la signature attendue :
  - en-tete conforme (7 colonnes) ;
  - scenario == spoofing ;
  - PLUSIEURS systemes sources distincts en a2d (>= 2), idealement proche
    du nombre d'identites usurpees ;
  - rapport du detail des systemes sources et de leur frequence.

C'est le nombre de systemes sources distincts qui distingue le spoofing
de l'injection (un seul) et du trafic legitime (un seul cote a2d).

Lancement type :
  python3 scripts/check_step5_spoofing_logs.py data/logs/spoofing_run*.csv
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


def check_one(path: Path) -> bool:
    print("=" * 60)
    print(f"Controle : {path.name}")
    print("-" * 60)
    if not path.exists():
        print("  ECHEC : fichier introuvable.")
        return False

    directions = Counter()
    a2d_src = Counter()
    scenarios = Counter()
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
                a2d_src[row[3]] += 1

    ok = True
    distinct = len(a2d_src)
    print(f"  lignes de donnees     : {n}")
    print(f"  directions            : a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}")
    print(f"  systemes sources a2d  : {distinct} distincts")
    print(f"  detail (sysid:nb)     : {dict(a2d_src)}")
    print(f"  scenario              : {dict(scenarios)}")

    if set(scenarios) != {"spoofing"}:
        print("  ! scenario attendu 'spoofing'.")
    if distinct < 2:
        print("  ECHEC : un seul systeme source ; signature de spoofing absente.")
        ok = False
    if directions.get("a2d", 0) < 100:
        print("  ECHEC : trop peu de messages usurpes.")
        ok = False

    print(f"  -> {'OK' if ok else 'A REVOIR'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journaux spoofing")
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
        print(f"SUCCES ETAPE 5 : {total}/{total} run(s) spoofing exploitable(s).")
        return 0
    print(f"ETAPE 5 INCOMPLETE : {n_ok}/{total} run(s) exploitable(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
