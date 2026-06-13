#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 1 : controle du journal produit par le honeypot.

Verifie qu'un journal CSV est exploitable :
  - en-tete conforme aux 7 colonnes attendues ;
  - au moins une ligne de donnees ;
  - colonne scenario coherente avec --scenario ;
  - les deux directions a2d et d2a presentes ;
  - apercu des types de messages MAVLink observes.

Lancement type :
  python3 scripts/check_step1_log.py data/logs/test_honeypot_run01.csv \
          --scenario test_honeypot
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


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journal etape 1")
    ap.add_argument("logfile", help="chemin du journal CSV a controler")
    ap.add_argument("--scenario", default=None,
                    help="scenario attendu (optionnel, pour verification)")
    args = ap.parse_args()

    path = Path(args.logfile)
    if not path.is_absolute():
        path = PROJECT_ROOT / args.logfile

    print("=" * 60)
    print("MAVTrap — Etape 1 / controle du journal")
    print(f"  fichier : {path}")
    print("=" * 60)

    if not path.exists():
        print(f"ECHEC : fichier introuvable : {path}")
        return 1

    with open(path, newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            print("ECHEC : fichier vide (pas meme d'en-tete).")
            return 1

        if header != EXPECTED_HEADER:
            print("ECHEC : en-tete non conforme.")
            print(f"  attendu : {EXPECTED_HEADER}")
            print(f"  trouve  : {header}")
            return 1
        print("En-tete : OK (7 colonnes conformes)")

        directions = Counter()
        scenarios = Counter()
        types = Counter()
        n_rows = 0
        for row in reader:
            if len(row) != 7:
                continue
            n_rows += 1
            types[row[1]] += 1
            scenarios[row[5]] += 1
            directions[row[6]] += 1

    print(f"Lignes de donnees : {n_rows}")
    if n_rows == 0:
        print("ECHEC : aucune ligne de donnees.")
        return 1

    print("-" * 60)
    print("Distribution des scenarios :")
    for k, v in scenarios.items():
        print(f"  {k:<16}: {v}")
    if args.scenario and set(scenarios) != {args.scenario}:
        print(f"  ! Attention : scenario attendu '{args.scenario}', "
              f"trouve {list(scenarios)}")

    print("-" * 60)
    print("Distribution des directions :")
    for k in ("a2d", "d2a"):
        print(f"  {k} : {directions.get(k, 0)}")
    both = directions.get("a2d", 0) > 0 and directions.get("d2a", 0) > 0
    if not both:
        print("ECHEC : les deux directions a2d et d2a ne sont pas toutes presentes.")
        return 1
    print("  -> les deux directions sont presentes.")

    print("-" * 60)
    print("Principaux types de messages observes :")
    for t, c in types.most_common(12):
        print(f"  {t:<24}: {c}")

    print("=" * 60)
    print("SUCCES ETAPE 1 : le honeypot produit un journal exploitable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
