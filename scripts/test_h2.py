#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 10 : entrainement final et test de l'hypothese H2.

H2 : un detecteur enrichi par les signatures du honeypot SURPASSE un IDS
passif de reference en taux de detection et en taux de faux positifs.
La latence est mesuree et rapportee, sans etre un critere de superiorite.

Detecteurs compares, tous evalues par decoupage PAR RUN (sans fuite) :
  1. MAVTrap (enrichi)   : les 29 caracteristiques (capture bidirectionnelle).
  2. IDS PASSIF downlink : caracteristiques sur la SEULE voie descendante
     (d2a). Vrai baseline passif : il manque le trafic montant de l'attaquant.
  + Ablation (robustesse): MAVTrap sans les 3 indices de direction.

Metriques rapportees :
  - cadre IDS : taux de detection (attaque vs legitime), taux de faux positifs ;
  - standard  : exactitude, exactitude equilibree, precision/rappel/F1 macro ;
  - detail par classe (precision, rappel, F1) ;
  - latence de prediction.

H2 confirmee si MAVTrap surpasse l'IDS passif (downlink) en detection ET en
faux positifs (gain strict sur au moins l'un, sans regression sur l'autre).

Lancement :
  python3 scripts/test_h2.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402
from features import config_features as cf  # noqa: E402
from features.extract import (read_log, iter_windows, slice_indices,  # noqa: E402
                              window_features, list_run_files)

try:
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupKFold, cross_val_predict
    from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                                 precision_score, recall_score, f1_score,
                                 precision_recall_fscore_support, confusion_matrix)
except Exception as exc:
    print(f"ECHEC : dependances requises ({exc}).")
    raise SystemExit(1)

SEED = config.RANDOM_SEED
LEGIT = config.LEGITIMATE_CLASS
DIRECTIONAL = ["a2d_ratio", "distinct_src_systems_a2d", "a2d_telemetry_ratio"]

STD_METRICS = ["accuracy", "balanced_accuracy", "macro_precision",
               "macro_recall", "macro_f1"]
STD_LABELS = {"accuracy": "Exactitude", "balanced_accuracy": "Exactitude equilibree",
              "macro_precision": "Precision macro", "macro_recall": "Rappel macro",
              "macro_f1": "F1 macro"}


def detector_scores(X, y, groups, feat_idx, classes):
    clf = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1)
    gkf = GroupKFold(n_splits=5)
    pred = cross_val_predict(clf, X[:, feat_idx], y, groups=groups, cv=gkf)

    # cadre IDS (binaire attaque vs legitime)
    is_attack = (y != LEGIT)
    pred_attack = (pred != LEGIT)
    tp = int(np.sum(is_attack & pred_attack)); fn = int(np.sum(is_attack & ~pred_attack))
    fp = int(np.sum(~is_attack & pred_attack)); tn = int(np.sum(~is_attack & ~pred_attack))
    det = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # metriques standard
    s = {
        "detection": det, "fpr": fpr,
        "accuracy": accuracy_score(y, pred),
        "balanced_accuracy": balanced_accuracy_score(y, pred),
        "macro_precision": precision_score(y, pred, average="macro", zero_division=0),
        "macro_recall": recall_score(y, pred, average="macro", zero_division=0),
        "macro_f1": f1_score(y, pred, average="macro"),
        "pred": pred,
    }
    # detail par classe
    p, r, f, _ = precision_recall_fscore_support(y, pred, labels=classes,
                                                 average=None, zero_division=0)
    s["per_class"] = {c: {"precision": float(p[i]), "recall": float(r[i]),
                          "f1": float(f[i])} for i, c in enumerate(classes)}
    return s


def build_downlink_dataset(feat_cols, top_types):
    rows, ys, gs = [], [], []
    for path, label in list_run_files():
        ts, types, msgids, srcs, sizes, dirs = read_log(path)
        for start, end in iter_windows(ts):
            lo, hi = slice_indices(ts, start, end)
            idx = [i for i in range(lo, hi) if dirs[i] == "d2a"]
            if len(idx) < cf.MIN_MSGS_PER_WINDOW:
                continue
            feat = window_features(
                [ts[i] for i in idx], [types[i] for i in idx],
                [msgids[i] for i in idx], [srcs[i] for i in idx],
                [sizes[i] for i in idx], [dirs[i] for i in idx], top_types)
            rows.append([float(feat[c]) for c in feat_cols])
            ys.append(label); gs.append(path.stem)
    return np.array(rows), np.array(ys), np.array(gs)


def main() -> int:
    path = cf.FEATURES_CSV
    print("=" * 64)
    print("MAVTrap — Etape 10 / test de l'hypothese H2")
    print("=" * 64)
    if not path.exists():
        print("ECHEC : dataset introuvable. Lance d'abord features/extract.py.")
        return 1

    df = pd.read_csv(path)
    feat_cols = [c for c in df.columns if c not in cf.TRACEABILITY_COLUMNS]
    X = df[feat_cols].to_numpy(dtype=float)
    y = df["label"].to_numpy()
    groups = df["run_id"].to_numpy()
    classes = sorted(set(y))
    top_types = [c[len("freq_"):] for c in feat_cols
                 if c.startswith("freq_") and c != f"freq_{cf.OTHER_BUCKET}"]

    all_idx = list(range(len(feat_cols)))
    cons_idx = [i for i, c in enumerate(feat_cols) if c not in DIRECTIONAL]

    print("\nEvaluation par decoupage par run (5 plis)...")
    mav = detector_scores(X, y, groups, all_idx, classes)
    abla = detector_scores(X, y, groups, cons_idx, classes)
    print("Construction de la vue downlink (d2a seul)...")
    Xdl, ydl, gdl = build_downlink_dataset(feat_cols, top_types)
    pas = detector_scores(Xdl, ydl, gdl, all_idx, classes)

    # --- tableau cadre IDS ---
    print("\n" + "-" * 70)
    print("CADRE IDS (attaque vs legitime)")
    print(f"  {'detecteur':<32}{'detection':>11}{'faux_pos':>11}")
    print(f"  {'MAVTrap (enrichi)':<32}{mav['detection']:>11.4f}{mav['fpr']:>11.4f}")
    print(f"  {'IDS PASSIF downlink':<32}{pas['detection']:>11.4f}{pas['fpr']:>11.4f}")
    print(f"  {'Ablation (sans direction)':<32}{abla['detection']:>11.4f}{abla['fpr']:>11.4f}")

    # --- tableau 5 metriques standard ---
    print("\n" + "-" * 70)
    print("METRIQUES STANDARD (multi-classes)")
    print(f"  {'metrique':<24}{'MAVTrap':>12}{'passif':>12}{'ecart':>12}")
    for m in STD_METRICS:
        d = mav[m] - pas[m]
        print(f"  {STD_LABELS[m]:<24}{mav[m]:>12.4f}{pas[m]:>12.4f}{d:>+12.4f}")

    # --- detail par classe (MAVTrap) ---
    print("\n" + "-" * 70)
    print("DETAIL PAR CLASSE — MAVTrap (precision / rappel / F1)")
    for c in classes:
        pc = mav["per_class"][c]
        print(f"  {c:<14} P={pc['precision']:.3f}  R={pc['recall']:.3f}  F1={pc['f1']:.3f}")

    # --- analyse des confusions spoofing <-> rejeu (frontiere reconnue fragile) ---
    print("\n" + "-" * 70)
    print("CONFUSION SPOOFING <-> REJEU (la frontiere la plus delicate)")
    cm_full = confusion_matrix(y, mav["pred"], labels=classes)
    ci = {c: i for i, c in enumerate(classes)}
    if "spoofing" in ci and "replay" in ci:
        s_i, r_i = ci["spoofing"], ci["replay"]
        n_spoof = cm_full[s_i].sum(); n_replay = cm_full[r_i].sum()
        s_as_r = int(cm_full[s_i, r_i]); r_as_s = int(cm_full[r_i, s_i])
        print(f"  spoofing pris pour rejeu : {s_as_r} / {n_spoof} "
              f"({100*s_as_r/n_spoof:.2f} %)")
        print(f"  rejeu pris pour spoofing : {r_as_s} / {n_replay} "
              f"({100*r_as_s/n_replay:.2f} %)")
        total_cross = s_as_r + r_as_s
        print(f"  confusion mutuelle totale : {total_cross} fenetres sur "
              f"{int(n_spoof + n_replay)} ({100*total_cross/(n_spoof+n_replay):.2f} %)")
        if total_cross <= 0.02 * (n_spoof + n_replay):
            print("  -> Malgre leur trait commun (telemetrie en a2d), les deux classes")
            print("     restent nettement separees : la multiplicite des sources et la")
            print("     duplication suffisent a les distinguer.")

    # --- distribution du F1-macro par pli pour MAVTrap (10 plis) ---
    print("\n" + "-" * 70)
    print("DISTRIBUTION PAR PLI — MAVTrap (10 plis, detection et F1-macro)")
    gkf10 = GroupKFold(n_splits=10)
    det_folds, f1_folds = [], []
    for tr_i, te_i in gkf10.split(X, y, groups):
        clf_f = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1)
        clf_f.fit(X[tr_i], y[tr_i])
        pf = clf_f.predict(X[te_i])
        ia = (y[te_i] != LEGIT); pa = (pf != LEGIT)
        tpf = int(np.sum(ia & pa)); fnf = int(np.sum(ia & ~pa))
        det_folds.append(tpf/(tpf+fnf) if (tpf+fnf) else 0.0)
        f1_folds.append(f1_score(y[te_i], pf, average="macro"))
    print("  detection par pli : " + "  ".join(f"{v:.3f}" for v in sorted(det_folds)))
    print("  F1-macro par pli  : " + "  ".join(f"{v:.3f}" for v in sorted(f1_folds)))
    import statistics as _st
    print(f"  F1-macro : min={min(f1_folds):.3f}  median={_st.median(f1_folds):.3f}  "
          f"max={max(f1_folds):.3f}  ecart-type={_st.pstdev(f1_folds):.3f}")

    # --- latence ---
    clf = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1).fit(X, y)
    sample = X[: min(2000, len(X))]
    t0 = time.perf_counter()
    for _ in range(3):
        clf.predict(sample)
    elapsed = (time.perf_counter() - t0) / (3 * len(sample))
    print("\n" + "-" * 70)
    print(f"[latence] prediction MAVTrap : ~{elapsed*1e6:.1f} us/fenetre "
          f"(mesuree, non revendiquee comme critere)")

    # --- verdict ---
    beats = (mav["detection"] >= pas["detection"] and mav["fpr"] <= pas["fpr"]
             and (mav["detection"] > pas["detection"] or mav["fpr"] < pas["fpr"]))
    redondance = (abs(mav["detection"] - abla["detection"]) < 0.02
                  and abs(mav["fpr"] - abla["fpr"]) < 0.02)
    print("\n" + "=" * 70)
    print("VERDICT H2")
    print(f"  detection : MAVTrap {mav['detection']:.4f}  vs  passif {pas['detection']:.4f}")
    print(f"  faux pos. : MAVTrap {mav['fpr']:.4f}  vs  passif {pas['fpr']:.4f}")
    print("-" * 70)
    if beats:
        print("H2 CONFIRMEE : MAVTrap surpasse l'IDS passif (downlink) en detection")
        print("ET en faux positifs. Valeur du honeypot = capture du trafic montant.")
    else:
        print("H2 NON CONFIRMEE : MAVTrap ne domine pas l'IDS passif. A rapporter.")
    if redondance:
        print("[robustesse] L'ablation des indices de direction ne change quasi rien.")
    print("=" * 70)

    # --- figures ---
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        # 1) comparaison des 5 metriques standard
        x = np.arange(len(STD_METRICS)); width = 0.38
        mav_v = [mav[m] for m in STD_METRICS]; pas_v = [pas[m] for m in STD_METRICS]
        fig, ax = plt.subplots(figsize=(9, 5))
        b1 = ax.bar(x - width/2, mav_v, width, label="MAVTrap (enrichi)", color="#1f77b4")
        ax.bar(x + width/2, pas_v, width, label="IDS passif (downlink)", color="#ff7f0e")
        for i in range(len(STD_METRICS)):
            ax.text(x[i]-width/2, mav_v[i]+0.01, f"+{mav_v[i]-pas_v[i]:.3f}",
                    ha="center", fontsize=8)
        ax.set_xticks(x); ax.set_xticklabels([STD_LABELS[m] for m in STD_METRICS],
                                             rotation=20, ha="right")
        ax.set_ylim(0, 1.08); ax.set_ylabel("Score")
        ax.set_title("H2 — MAVTrap vs IDS passif (downlink), decoupage par run")
        ax.legend(); fig.tight_layout()
        f1p = config.FIGURES_DIR / "h2_metrics_comparison.png"
        fig.savefig(f1p, dpi=140); plt.close(fig)
        print(f"[fig] comparaison metriques : {f1p}")

        # 2) matrice de confusion MAVTrap
        cm = confusion_matrix(y, mav["pred"], labels=classes)
        fig, ax = plt.subplots(figsize=(6, 5))
        im = ax.imshow(cm, cmap="Blues")
        ax.set_xticks(range(len(classes))); ax.set_xticklabels(classes, rotation=45, ha="right")
        ax.set_yticks(range(len(classes))); ax.set_yticklabels(classes)
        ax.set_xlabel("predit"); ax.set_ylabel("reel"); ax.set_title("MAVTrap — matrice de confusion")
        for i in range(len(classes)):
            for j in range(len(classes)):
                ax.text(j, i, cm[i, j], ha="center", va="center",
                        color="white" if cm[i, j] > cm.max()/2 else "black", fontsize=8)
        fig.colorbar(im); fig.tight_layout()
        f2p = config.FIGURES_DIR / "h2_confusion_mavtrap.png"
        fig.savefig(f2p, dpi=140); plt.close(fig)
        print(f"[fig] matrice de confusion : {f2p}")
    except Exception as exc:
        print(f"[fig] figures non generees ({exc}).")

    # --- sauvegardes ---
    pc_rows = [{"classe": c, **mav["per_class"][c]} for c in classes]
    pd.DataFrame(pc_rows).to_csv(config.REPORTS_DIR / "h2_per_class.csv", index=False)
    json.dump({
        "mavtrap": {m: mav[m] for m in ["detection", "fpr"] + STD_METRICS},
        "passif_downlink": {m: pas[m] for m in ["detection", "fpr"] + STD_METRICS},
        "ablation_sans_direction": {m: abla[m] for m in ["detection", "fpr"] + STD_METRICS},
        "latence_us_par_fenetre": elapsed * 1e6,
        "verdict_h2": bool(beats),
    }, open(config.REPORTS_DIR / "h2_summary.json", "w"), indent=2)
    return 0 if beats else 2


if __name__ == "__main__":
    raise SystemExit(main())
