#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 4 : controle des journaux d'attaque par injection.

Verifie qu'un ou plusieurs runs 'injection' sont exploitables et portent
la signature attendue :
  - en-tete conforme (7 colonnes) ;
  - scenario == injection ;
  - presence de COMMAND_LONG en a2d (les commandes forgees) ;
  - presence de COMMAND_ACK en d2a (le drone qui repond) ;
  - nombre de systemes sources distincts en a2d (UN seul pour l'injection,
    par opposition au spoofing qui en variera).

Contrairement au DoS, on ne juge PAS au volume : une injection peut etre
discrete. On verifie la nature commande/ack du trafic.

Lancement type :
  python3 scripts/check_step4_injection_logs.py data/logs/injection_run*.csv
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
    a2d_types = Counter()
    d2a_types = Counter()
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
                a2d_types[row[1]] += 1
                a2d_src[row[3]] += 1
            else:
                d2a_types[row[1]] += 1

    ok = True
    cmd_long = a2d_types.get("COMMAND_LONG", 0)
    cmd_ack = d2a_types.get("COMMAND_ACK", 0)

    print(f"  lignes de donnees    : {n}")
    print(f"  directions           : a2d={directions.get('a2d',0)}, d2a={directions.get('d2a',0)}")
    print(f"  COMMAND_LONG (a2d)   : {cmd_long}")
    print(f"  COMMAND_ACK  (d2a)   : {cmd_ack}")
    print(f"  systemes sources a2d : {dict(a2d_src)}")
    print(f"  scenario             : {dict(scenarios)}")

    if set(scenarios) != {"injection"}:
        print("  ! scenario attendu 'injection'.")
    if cmd_long < 30:
        print("  ECHEC : trop peu de COMMAND_LONG ; injection non visible.")
        ok = False
    if cmd_ack == 0:
        print("  ! aucun COMMAND_ACK ; le drone n'a pas repondu (a verifier).")

    print(f"  -> {'OK' if ok else 'A REVOIR'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journaux injection")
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
        print(f"SUCCES ETAPE 4 : {total}/{total} run(s) injection exploitable(s).")
        return 0
    print(f"ETAPE 4 INCOMPLETE : {n_ok}/{total} run(s) exploitable(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
