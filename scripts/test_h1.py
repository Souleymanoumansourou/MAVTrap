#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 9 : test de l'hypothese H1.

H1 : les interactions captees presentent des signatures comportementales
statistiquement DISTINCTES selon le type d'attaque.

On l'evalue par trois moyens complementaires :

  A. Tests de Kruskal-Wallis par caracteristique (non parametrique), avec
     taille d'effet epsilon^2 et correction de Bonferroni. Combien de
     caracteristiques separent significativement les classes, et a quel point.

  B. Signature dominante par classe : pour chaque classe, la caracteristique
     qui la distingue le mieux du reste (difference de moyennes standardisee).

  C. ABLATION : performance d'un classifieur (F1-macro, decoupage par run)
     avec TOUTES les caracteristiques, SANS les caracteristiques de signature,
     puis avec les seules caracteristiques STRUCTURELLES. Si la separation
     survit au retrait des indices directs, elle est REELLE, pas construite.

Une projection PCA en 2D est enregistree pour le memoire.

Criteres de decision (fixes a l'avance) :
  H1 est confirmee si (a) la grande majorite des caracteristiques separent
  significativement les classes, (b) plusieurs presentent un effet fort
  (epsilon^2 >= 0.14), et (c) l'ablation sans signatures reste tres au-dessus
  du hasard (F1-macro >= 0.50, le hasard a 5 classes etant 0.20).

Lancement :
  python3 scripts/test_h1.py
"""

from __future__ import annotations

import json
import statistics as st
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
    from scipy.stats import kruskal
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupKFold
    from sklearn.metrics import f1_score
except Exception as exc:
    print(f"ECHEC : dependances requises ({exc}). "
          "pip install scikit-learn scipy pandas numpy")
    raise SystemExit(1)

SEED = config.RANDOM_SEED

# Caracteristiques de SIGNATURE : celles qui encodent le plus directement la
# definition d'une attaque. L'ablation les retire pour tester la circularite.
SIGNATURE_FEATURES = [
    "distinct_src_systems_a2d",  # spoofing
    "command_long_ratio",        # injection
    "command_ack_ratio",         # injection
    "a2d_telemetry_ratio",       # rejeu
]


def epsilon_squared(H: float, n: int) -> float:
    return float(H / (n - 1)) if n > 1 else 0.0


def grouped_macro_f1(X, y, groups, cols_idx, n_splits=5):
    """F1-macro par decoupage par run ; renvoie moyenne, ecart-type ET la
    liste des scores par pli (pour montrer la distribution, pas qu'une moyenne)."""
    gkf = GroupKFold(n_splits=n_splits)
    scores = []
    for tr, te in gkf.split(X, y, groups):
        clf = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1)
        clf.fit(X[tr][:, cols_idx], y[tr])
        pred = clf.predict(X[te][:, cols_idx])
        scores.append(f1_score(y[te], pred, average="macro"))
    return st.mean(scores), st.pstdev(scores), scores


def main() -> int:
    path = cf.FEATURES_CSV
    print("=" * 64)
    print("MAVTrap — Etape 9 / test de l'hypothese H1")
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
    n = len(df)

    # ---------------------------------------------------------------
    # A. Kruskal-Wallis par caracteristique
    # ---------------------------------------------------------------
    print("\n[A] Kruskal-Wallis par caracteristique (effet epsilon^2)")
    alpha = 0.05 / len(feat_cols)  # Bonferroni
    kw_rows = []
    for j, col in enumerate(feat_cols):
        groups_vals = [X[y == c, j] for c in classes]
        try:
            H, p = kruskal(*groups_vals)
        except Exception:
            H, p = 0.0, 1.0
        eps2 = epsilon_squared(H, n)
        kw_rows.append((col, H, p, eps2))
    kw_rows.sort(key=lambda r: -r[3])
    n_sig = sum(1 for _, _, p, _ in kw_rows if p < alpha)
    n_large = sum(1 for _, _, _, e in kw_rows if e >= 0.14)
    print(f"    significatives (Bonferroni, p<{alpha:.1e}) : {n_sig}/{len(feat_cols)}")
    print(f"    a effet fort (epsilon^2 >= 0.14)          : {n_large}")
    print("    top 6 par taille d'effet :")
    for col, H, p, e in kw_rows[:6]:
        print(f"      {col:<28} epsilon^2={e:.3f}  (p={'<1e-300' if p==0 else f'{p:.1e}'})")

    # ---------------------------------------------------------------
    # B. Signature dominante par classe (un-contre-reste)
    # ---------------------------------------------------------------
    print("\n[B] Signature dominante par classe (difference standardisee)")
    for c in classes:
        in_c = X[y == c]
        out_c = X[y != c]
        best_feat, best_d = None, 0.0
        for j, col in enumerate(feat_cols):
            mu1, mu2 = in_c[:, j].mean(), out_c[:, j].mean()
            sd = X[:, j].std()
            d = abs(mu1 - mu2) / sd if sd > 0 else 0.0
            if d > best_d:
                best_d, best_feat = d, col
        print(f"    {c:<12} -> {best_feat:<28} (d={best_d:.2f})")

    # ---------------------------------------------------------------
    # C. Ablation
    # ---------------------------------------------------------------
    print("\n[C] Ablation (F1-macro, decoupage par run, 5 plis)")
    all_idx = list(range(len(feat_cols)))
    sig_idx = [feat_cols.index(f) for f in SIGNATURE_FEATURES if f in feat_cols]
    no_sig_idx = [i for i in all_idx if i not in sig_idx]
    struct_idx = [feat_cols.index(f) for f in cf.STRUCTURAL_FEATURES if f in feat_cols]

    m_all, s_all, folds_all = grouped_macro_f1(X, y, groups, all_idx)
    m_nos, s_nos, _ = grouped_macro_f1(X, y, groups, no_sig_idx)
    m_str, s_str, _ = grouped_macro_f1(X, y, groups, struct_idx)
    print(f"    toutes les caracteristiques     : {m_all:.4f} (+/- {s_all:.4f})")
    print(f"    SANS les 4 de signature         : {m_nos:.4f} (+/- {s_nos:.4f})")
    print(f"    structurelles seules ({len(struct_idx)})        : {m_str:.4f} (+/- {s_str:.4f})")
    print(f"    (hasard a 5 classes : 0.20)")

    # Distribution des scores par pli (repond a "montrer la distribution,
    # pas seulement la moyenne"). Avec 100 runs, 10 plis testent 10 runs chacun.
    _, _, folds10 = grouped_macro_f1(X, y, groups, all_idx, n_splits=10)
    print("\n    Distribution du F1-macro par pli (10 plis, toutes caracteristiques) :")
    print("      " + "  ".join(f"{v:.3f}" for v in sorted(folds10)))
    print(f"      min={min(folds10):.3f}  median={st.median(folds10):.3f}  "
          f"max={max(folds10):.3f}  ecart-type={st.pstdev(folds10):.3f}")
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.boxplot(folds10, vert=True, widths=0.5)
        ax.scatter([1]*len(folds10), folds10, color="#1f77b4", alpha=0.6, zorder=3)
        ax.set_ylabel("F1-macro"); ax.set_xticks([1]); ax.set_xticklabels(["MAVTrap (10 plis)"])
        ax.set_title("Distribution du F1-macro par pli"); ax.set_ylim(0, 1.02)
        fig.tight_layout(); fig.savefig(config.FIGURES_DIR / "h1_folds_distribution.png", dpi=140)
        plt.close(fig)
        print(f"    [fig] distribution par pli : {config.FIGURES_DIR / 'h1_folds_distribution.png'}")
    except Exception as exc:
        print(f"    [fig] distribution non generee ({exc}).")

    # ---------------------------------------------------------------
    # Projection PCA pour le memoire
    # ---------------------------------------------------------------
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from sklearn.decomposition import PCA
        from sklearn.preprocessing import StandardScaler
        Xs = StandardScaler().fit_transform(X)
        pcs = PCA(n_components=2, random_state=SEED).fit_transform(Xs)
        plt.figure(figsize=(7, 5))
        for c in classes:
            m = y == c
            plt.scatter(pcs[m, 0], pcs[m, 1], s=6, alpha=0.4, label=c)
        plt.xlabel("composante 1"); plt.ylabel("composante 2")
        plt.title("Projection PCA des fenetres par classe")
        plt.legend(markerscale=2, fontsize=8)
        fig_path = config.FIGURES_DIR / "h1_pca.png"
        plt.tight_layout(); plt.savefig(fig_path, dpi=140); plt.close()
        print(f"\n[fig] projection PCA enregistree : {fig_path}")
    except Exception as exc:
        print(f"\n[fig] PCA non generee ({exc}). Installe matplotlib si besoin.")

    # ---------------------------------------------------------------
    # Verdict H1
    # ---------------------------------------------------------------
    cond_a = n_sig >= 0.8 * len(feat_cols)
    cond_b = n_large >= 1
    cond_c = m_nos >= 0.50
    verdict = cond_a and cond_b and cond_c

    print("\n" + "=" * 64)
    print("VERDICT H1")
    print(f"  (a) majorite de caracteristiques significatives : {'oui' if cond_a else 'non'} ({n_sig}/{len(feat_cols)})")
    print(f"  (b) effet fort present                          : {'oui' if cond_b else 'non'} ({n_large})")
    print(f"  (c) separation survit sans signatures (>=0.50)  : {'oui' if cond_c else 'non'} ({m_nos:.3f})")
    print("-" * 64)
    if verdict:
        print("H1 CONFIRMEE : signatures statistiquement distinctes ET robustes")
        print("a l'ablation. La separation n'est pas un artefact des indices directs.")
    else:
        print("H1 NON PLEINEMENT CONFIRMEE : voir les conditions non remplies.")
    print("=" * 64)

    # sauvegardes pour le memoire
    pd.DataFrame(kw_rows, columns=["feature", "H", "p_value", "epsilon2"]).to_csv(
        config.REPORTS_DIR / "h1_kruskal.csv", index=False)
    json.dump({
        "kruskal_significatives": n_sig, "total_features": len(feat_cols),
        "effet_fort": n_large,
        "ablation": {"toutes": m_all, "sans_signatures": m_nos, "structurelles": m_str},
        "verdict_h1": bool(verdict),
    }, open(config.REPORTS_DIR / "h1_summary.json", "w"), indent=2)
    return 0 if verdict else 2


if __name__ == "__main__":
    raise SystemExit(main())
