#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 8 : audit anti-fuite.

Avant tout entrainement, on prouve qu'aucune information ne peut passer
indument entre l'entrainement et le test. L'audit verifie :

  1. aucune colonne de tracabilite (label, run_id, sample_id...) ne figure
     parmi les caracteristiques du modele ;
  2. chaque run porte une seule etiquette (pas de run a cheval sur 2 classes) ;
  3. un decoupage par groupe (run_id) produit des ensembles d'entrainement
     et de test aux runs DISJOINTS ;
  4. aucune caracteristique n'est constante (signe de bug) ;
  5. DEMONSTRATION : un decoupage aleatoire (avec fuite) gonfle la
     performance par rapport a un decoupage par run (honnete). C'est
     pourquoi MAVTrap utilisera toujours le decoupage par run.

Lancement :
  python3 scripts/check_step8_leakage.py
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
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import StratifiedKFold, GroupKFold, GroupShuffleSplit
    from sklearn.metrics import f1_score
    from sklearn.feature_selection import mutual_info_classif
except Exception as exc:
    print(f"ECHEC : dependances requises ({exc}). "
          "pip install scikit-learn pandas numpy")
    raise SystemExit(1)

SEED = config.RANDOM_SEED


def main() -> int:
    path = cf.FEATURES_CSV
    print("=" * 64)
    print("MAVTrap — Etape 8 / audit anti-fuite")
    print(f"  fichier : {path}")
    print("=" * 64)
    if not path.exists():
        print("ECHEC : dataset introuvable. Lance d'abord features/extract.py.")
        return 1

    df = pd.read_csv(path)
    feat_cols = [c for c in df.columns if c not in cf.TRACEABILITY_COLUMNS]
    X = df[feat_cols].to_numpy(dtype=float)
    y = df["label"].to_numpy()
    groups = df["run_id"].to_numpy()
    ok = True

    # --- 1. tracabilite hors des features ---
    leak = [c for c in cf.TRACEABILITY_COLUMNS if c in feat_cols]
    print(f"[1] Tracabilite hors des features : {'OK' if not leak else 'FUITE ' + str(leak)}")
    if leak:
        ok = False

    # --- 2. une seule etiquette par run ---
    multi = df.groupby("run_id")["label"].nunique()
    bad = multi[multi > 1]
    print(f"[2] Une etiquette par run        : {'OK' if bad.empty else 'INCOHERENT ' + str(list(bad.index))}")
    if not bad.empty:
        ok = False

    # --- 3. decoupage par groupe disjoint ---
    gss = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=SEED)
    tr, te = next(gss.split(X, y, groups))
    shared = set(groups[tr]) & set(groups[te])
    n_runs = len(set(groups))
    print(f"[3] Decoupage par run disjoint   : {'OK' if not shared else 'FUITE ' + str(shared)}"
          f"  ({n_runs} runs, {len(set(groups[tr]))} train / {len(set(groups[te]))} test)")
    if shared:
        ok = False

    # --- 4. pas de caracteristique constante ---
    const = [feat_cols[i] for i in range(X.shape[1]) if np.std(X[:, i]) == 0]
    print(f"[4] Aucune caracteristique constante : {'OK' if not const else 'A REVOIR ' + str(const)}")

    # --- 5. demonstration : aleatoire (fuite) vs par run (honnete) ---
    print("-" * 64)
    print("[5] DEMONSTRATION de l'effet de fuite (F1-macro moyen, 5 plis) :")
    rf_params = dict(n_estimators=120, random_state=SEED, n_jobs=-1)

    # (a) decoupage ALEATOIRE stratifie : des fenetres d'un meme run peuvent
    #     se retrouver des deux cotes -> fuite -> performance gonflee.
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    f1_rand = []
    for tr_i, te_i in skf.split(X, y):
        clf = RandomForestClassifier(**rf_params).fit(X[tr_i], y[tr_i])
        f1_rand.append(f1_score(y[te_i], clf.predict(X[te_i]), average="macro"))

    # (b) decoupage PAR RUN : aucun run partage -> evaluation honnete.
    gkf = GroupKFold(n_splits=5)
    f1_grp = []
    for tr_i, te_i in gkf.split(X, y, groups):
        clf = RandomForestClassifier(**rf_params).fit(X[tr_i], y[tr_i])
        f1_grp.append(f1_score(y[te_i], clf.predict(X[te_i]), average="macro"))

    import statistics as st
    print(f"    decoupage ALEATOIRE (avec fuite) : {st.mean(f1_rand):.4f}")
    print(f"    decoupage PAR RUN  (honnete)     : {st.mean(f1_grp):.4f}")
    gap = st.mean(f1_rand) - st.mean(f1_grp)
    print(f"    ecart (gonflement du a la fuite) : {gap:+.4f}")
    print("    -> MAVTrap utilise TOUJOURS le decoupage par run.")

    # --- transparence : importance informative des caracteristiques ---
    print("-" * 64)
    print("[i] Information mutuelle caracteristique / classe (top 8, informatif) :")
    mi = mutual_info_classif(X, y, random_state=SEED)
    order = np.argsort(mi)[::-1]
    for i in order[:8]:
        print(f"    {feat_cols[i]:<28}: {mi[i]:.3f}")
    print("    (ces caracteristiques sont des discriminants legitimes, non des fuites ;")
    print("     leur poids sera mis a l'epreuve par l'ablation a l'etape suivante.)")

    print("=" * 64)
    if ok:
        print("SUCCES ETAPE 8 : aucune fuite structurelle. Protocole par run valide.")
        return 0
    print("ETAPE 8 A REVOIR : voir les points de fuite ci-dessus.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
