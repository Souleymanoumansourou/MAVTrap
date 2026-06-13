#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 7 : controle du dataset de caracteristiques.

Verifie que data/datasets/features.csv est sain :
  - colonnes de tracabilite presentes ;
  - les 5 classes presentes (fenetres + runs) ;
  - aucune valeur manquante ou infinie dans les caracteristiques ;
  - caracteristiques numeriques ;
  - aucune colonne de fuite parmi les features.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402
from features import config_features as cf  # noqa: E402

try:
    import pandas as pd
    import numpy as np
except Exception as exc:
    print(f"ECHEC : pandas/numpy requis ({exc}). pip install pandas numpy")
    raise SystemExit(1)


def main() -> int:
    path = cf.FEATURES_CSV
    print("=" * 64)
    print("MAVTrap — Etape 7 / controle du dataset de caracteristiques")
    print(f"  fichier : {path}")
    print("=" * 64)

    if not path.exists():
        print("ECHEC : dataset introuvable. Lance d'abord features/extract.py.")
        return 1

    df = pd.read_csv(path)
    print(f"Dimensions : {df.shape[0]} fenetres x {df.shape[1]} colonnes")
    ok = True

    missing_trace = [c for c in cf.TRACEABILITY_COLUMNS if c not in df.columns]
    if missing_trace:
        print(f"ECHEC : colonnes de tracabilite manquantes : {missing_trace}")
        ok = False
    else:
        print("Colonnes de tracabilite : OK")

    print("-" * 64)
    print("Fenetres et runs par classe :")
    counts = df["label"].value_counts()
    for c in cf.CLASS_PREFIXES:
        n_win = int(counts.get(c, 0))
        n_run = df[df["label"] == c]["run_id"].nunique()
        flag = "" if n_win > 0 else "  <-- ABSENTE"
        print(f"  {c:<12}: {n_win:>6} fenetres, {n_run:>2} runs{flag}")
        if n_win == 0:
            ok = False

    feat_cols = [c for c in df.columns if c not in cf.TRACEABILITY_COLUMNS]
    print("-" * 64)
    print(f"Caracteristiques : {len(feat_cols)}")

    nan_cols, inf_cols, non_numeric = [], [], []
    for c in feat_cols:
        col = pd.to_numeric(df[c], errors="coerce")
        if col.isna().any():
            non_numeric.append(c)
        if np.isinf(col.fillna(0).values).any():
            inf_cols.append(c)
    if non_numeric:
        print(f"ECHEC : colonnes non numeriques ou avec NaN : {non_numeric[:5]}")
        ok = False
    if inf_cols:
        print(f"ECHEC : valeurs infinies dans : {inf_cols[:5]}")
        ok = False
    if not (non_numeric or inf_cols):
        print("Valeurs : OK (numeriques, sans NaN ni infini)")

    leak = [c for c in cf.TRACEABILITY_COLUMNS if c in feat_cols]
    if leak:
        print(f"ECHEC : colonnes de fuite parmi les features : {leak}")
        ok = False

    print("=" * 64)
    if ok:
        print("SUCCES ETAPE 7 : dataset de caracteristiques sain et exploitable.")
        return 0
    print("ETAPE 7 A REVOIR : voir les points ECHEC ci-dessus.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
