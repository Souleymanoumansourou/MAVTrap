#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 3 : controle des journaux d'attaque DoS.

Verifie qu'un ou plusieurs runs 'dos' sont exploitables et porte la
signature attendue d'une saturation :
  - en-tete conforme (7 colonnes) ;
  - scenario == dos ;
  - direction a2d presente et significative (le flot de l'attaquant) ;
  - debit (msgs/seconde) rapporte, pour visualiser l'intensite.

Note : on n'impose PAS un seuil de debit unique, car la classe DoS
couvre volontairement plusieurs intensites, de basse a haute.

Lancement type :
  python3 scripts/check_step3_dos_logs.py data/logs/dos_run*.csv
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
        print(f"  ECHEC : fichier introuvable.")
        return False

    directions = Counter()
    a2d_types = Counter()
    scenarios = Counter()
    ts_min = None
    ts_max = None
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
            try:
                t = float(row[0])
                ts_min = t if ts_min is None else min(ts_min, t)
                ts_max = t if ts_max is None else max(ts_max, t)
            except ValueError:
                pass

    ok = True
    a2d = directions.get("a2d", 0)
    d2a = directions.get("d2a", 0)
    span = (ts_max - ts_min) if (ts_min is not None and ts_max is not None) else 0
    rate = (n / span) if span > 0 else 0
    a2d_rate = (a2d / span) if span > 0 else 0

    print(f"  lignes de donnees : {n}")
    print(f"  directions        : a2d={a2d}, d2a={d2a}")
    print(f"  debit global      : ~{rate:.0f} msg/s")
    print(f"  debit a2d (flood) : ~{a2d_rate:.0f} msg/s")
    print(f"  scenario          : {dict(scenarios)}")
    if a2d_types:
        top = a2d_types.most_common(3)
        print(f"  types floodes     : {', '.join(f'{k}({v})' for k, v in top)}")

    if set(scenarios) != {"dos"}:
        print("  ! scenario attendu 'dos'.")
    if a2d < 100:
        print("  ECHEC : flood a2d trop faible ou absent.")
        ok = False
    if n < 100:
        print("  ECHEC : trop peu de messages.")
        ok = False

    print(f"  -> {'OK' if ok else 'A REVOIR'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — controle journaux DoS")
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
        print(f"SUCCES ETAPE 3 : {total}/{total} run(s) DoS exploitable(s).")
        return 0
    print(f"ETAPE 3 INCOMPLETE : {n_ok}/{total} run(s) exploitable(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
