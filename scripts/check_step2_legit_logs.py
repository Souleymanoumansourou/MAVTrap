#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 2 : controle des journaux de trafic legitime.

Verifie qu'un ou plusieurs runs 'legitimate' sont exploitables :
  - en-tete conforme (7 colonnes) ;
  - scenario == legitimate ;
  - les deux directions presentes, avec d2a dominant (telemetrie normale) ;
  - flux de telemetrie riche (plusieurs types distincts) ;
  - presence d'un trafic a2d normal (commandes/heartbeats GCS).

Lancement type :
  python3 scripts/check_step2_legit_logs.py data/logs/legitimate_run01.csv
  python3 scripts/check_step2_legit_logs.py data/logs/legitimate_run*.csv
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
        print(f"  ECHEC : fichier introuvable : {path}")
        return False

    with open(path, newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            print("  ECHEC : fichier vide.")
            return False
        if header != EXPECTED_HEADER:
            print("  ECHEC : en-tete non conforme.")
            return False

        directions = Counter()
        scenarios = Counter()
        types = Counter()
        src = Counter()
        n = 0
        for row in reader:
            if len(row) != 7:
                continue
            n += 1
            types[row[1]] += 1
            src[row[3]] += 1
            scenarios[row[5]] += 1
            directions[row[6]] += 1

    ok = True
    print(f"  lignes de donnees : {n}")
    if n < 100:
        print("  ! peu de lignes ; run tres court ou capture interrompue.")

    a2d = directions.get("a2d", 0)
    d2a = directions.get("d2a", 0)
    print(f"  directions        : a2d={a2d}, d2a={d2a}")
    if a2d == 0 or d2a == 0:
        print("  ECHEC : une direction est absente.")
        ok = False
    elif d2a <= a2d:
        print("  ! d2a ne domine pas ; inhabituel pour du trafic legitime.")

    print(f"  scenario          : {dict(scenarios)}")
    if set(scenarios) != {"legitimate"}:
        print("  ! scenario attendu 'legitimate'.")

    print(f"  types distincts   : {len(types)}")
    if len(types) < 5:
        print("  ! telemetrie pauvre (< 5 types).")
        ok = False

    print(f"  systemes sources  : {dict(src)}")
    print("  principaux types  :")
    for t, c in types.most_common(8):
        print(f"    {t:<24}: {c}")

    print(f"  -> {'OK' if ok else 'A REVOIR'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journaux legitimes")
    ap.add_argument("logfiles", nargs="+", help="un ou plusieurs journaux CSV")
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
        print(f"SUCCES ETAPE 2 : {total}/{total} run(s) legitime(s) exploitable(s).")
        return 0
    print(f"ETAPE 2 INCOMPLETE : {n_ok}/{total} run(s) exploitable(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
