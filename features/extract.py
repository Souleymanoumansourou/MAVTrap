#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Extraction des caracteristiques (Couche 2).

Transforme les journaux bruts (data/logs/*.csv) en un jeu de donnees de
fenetres etiquetees (data/datasets/features.csv), pret pour le classifieur.

Chaine DETERMINISTE :
  - lecture des fichiers dans un ordre trie ;
  - classement des types de messages trie (pour TOP_N) ;
  - fenetres de 2 s, pas de 1 s (recouvrement 50 %) ;
  - une etiquette par fenetre, deduite du prefixe du nom de fichier ;
  - un capture_id (run_id) par fenetre, pour un split par groupe sans fuite.

Deux executions successives produisent un fichier identique octet pour octet.

Lancement :
  python3 features/extract.py
"""

from __future__ import annotations

import csv
import math
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402
from features import config_features as cf  # noqa: E402


# ---------------------------------------------------------------------------
# Lecture et selection des journaux
# ---------------------------------------------------------------------------
def label_from_filename(name: str):
    """Deduit la classe du prefixe du nom de fichier (avant '_run')."""
    base = name.split("_run")[0]
    return base if base in cf.CLASS_PREFIXES else None


def list_run_files():
    """Liste triee des journaux de classes connues (exclut diagnostics)."""
    files = []
    for p in sorted(config.LOGS_DIR.glob("*.csv")):
        lbl = label_from_filename(p.stem)
        if lbl is not None:
            files.append((p, lbl))
    return files


def read_log(path: Path):
    """Charge un journal en colonnes paralleles, trie par timestamp."""
    ts, types, msgids, srcs, sizes, dirs = [], [], [], [], [], []
    with open(path, newline="") as f:
        reader = csv.reader(f)
        next(reader, None)  # en-tete
        for row in reader:
            if len(row) != 7:
                continue
            try:
                ts.append(float(row[0]))
            except ValueError:
                continue
            types.append(row[1])
            msgids.append(row[2])
            srcs.append(row[3])
            try:
                sizes.append(int(row[4]))
            except ValueError:
                sizes.append(0)
            dirs.append(row[6])
    order = sorted(range(len(ts)), key=lambda i: ts[i])
    return (
        [ts[i] for i in order], [types[i] for i in order],
        [msgids[i] for i in order], [srcs[i] for i in order],
        [sizes[i] for i in order], [dirs[i] for i in order],
    )


# ---------------------------------------------------------------------------
# Determination deterministe des TOP_N types
# ---------------------------------------------------------------------------
def compute_top_types(files):
    counter = Counter()
    for path, _ in files:
        _, types, _, _, _, _ = read_log(path)
        counter.update(types)
    # Tri deterministe : par frequence decroissante, puis nom croissant.
    ordered = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    top = [t for t, _ in ordered[: cf.TOP_N_MSG_TYPES]]
    return top


# ---------------------------------------------------------------------------
# Calcul des caracteristiques d'une fenetre
# ---------------------------------------------------------------------------
def shannon_entropy(counts):
    total = sum(counts)
    if total <= 0:
        return 0.0
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            ent -= p * math.log2(p)
    return ent


def longest_consecutive_repeat(seq):
    longest = 0
    cur = 0
    prev = None
    for x in seq:
        if x == prev:
            cur += 1
        else:
            cur = 1
            prev = x
        if cur > longest:
            longest = cur
    return longest


def window_features(sl_ts, sl_types, sl_msgids, sl_srcs, sl_sizes, sl_dirs, top_types):
    n = len(sl_types)
    feat = {}

    # --- statistiques de volume et direction ---
    a2d = sum(1 for d in sl_dirs if d == "a2d")
    feat["msg_count"] = n
    feat["msg_rate"] = n / cf.WINDOW_SECONDS
    feat["a2d_ratio"] = a2d / n if n else 0.0

    type_counter = Counter(sl_types)
    feat["distinct_msg_types"] = len(type_counter)
    feat["distinct_src_systems"] = len(set(sl_srcs))
    feat["distinct_src_systems_a2d"] = len(
        {s for s, d in zip(sl_srcs, sl_dirs) if d == "a2d"}
    )

    feat["heartbeat_ratio"] = type_counter.get("HEARTBEAT", 0) / n if n else 0.0
    feat["command_long_ratio"] = type_counter.get("COMMAND_LONG", 0) / n if n else 0.0
    feat["command_ack_ratio"] = type_counter.get("COMMAND_ACK", 0) / n if n else 0.0

    a2d_tele = sum(1 for t, d in zip(sl_types, sl_dirs)
                   if d == "a2d" and t in cf.TELEMETRY_TYPES)
    feat["a2d_telemetry_ratio"] = a2d_tele / n if n else 0.0

    # --- intervalles inter-messages ---
    if n >= 2:
        iats = [sl_ts[i + 1] - sl_ts[i] for i in range(n - 1)]
        mean = sum(iats) / len(iats)
        var = sum((x - mean) ** 2 for x in iats) / len(iats)
        feat["iat_mean"] = mean
        feat["iat_std"] = math.sqrt(var)
    else:
        feat["iat_mean"] = 0.0
        feat["iat_std"] = 0.0

    # --- taille de charge utile ---
    if n:
        pmean = sum(sl_sizes) / n
        pvar = sum((s - pmean) ** 2 for s in sl_sizes) / n
        feat["payload_mean"] = pmean
        feat["payload_std"] = math.sqrt(pvar)
    else:
        feat["payload_mean"] = 0.0
        feat["payload_std"] = 0.0

    # --- caracteristiques structurelles ---
    feat["type_entropy"] = shannon_entropy(list(type_counter.values()))
    feat["msgid_entropy"] = shannon_entropy(list(Counter(sl_msgids).values()))
    feat["longest_msgid_repeat"] = longest_consecutive_repeat(sl_msgids)

    # duplication : fraction de messages identiques (type,msgid,src,taille)
    sig_counter = Counter(zip(sl_types, sl_msgids, sl_srcs, sl_sizes))
    duplicates = sum(c - 1 for c in sig_counter.values() if c > 1)
    feat["duplicate_ratio"] = duplicates / n if n else 0.0

    # --- frequences des TOP_N types + autres ---
    for t in top_types:
        feat[f"freq_{t}"] = type_counter.get(t, 0) / n if n else 0.0
    other = sum(c for t, c in type_counter.items() if t not in top_types)
    feat[f"freq_{cf.OTHER_BUCKET}"] = other / n if n else 0.0

    return feat


# ---------------------------------------------------------------------------
# Fenetrage d'un run
# ---------------------------------------------------------------------------
def iter_windows(ts):
    """Genere les bornes (start, end) des fenetres glissantes."""
    if not ts:
        return
    t0 = ts[0]
    t_last = ts[-1]
    start = t0
    while start <= t_last:
        yield start, start + cf.WINDOW_SECONDS
        start += cf.WINDOW_STEP_SECONDS


def slice_indices(ts, start, end):
    """Indices des messages dans [start, end). ts est trie croissant."""
    import bisect
    lo = bisect.bisect_left(ts, start)
    hi = bisect.bisect_left(ts, end)
    return lo, hi


# ---------------------------------------------------------------------------
# Pipeline principal
# ---------------------------------------------------------------------------
def main() -> int:
    files = list_run_files()
    print("=" * 64)
    print("MAVTrap — Extraction des caracteristiques")
    print(f"  journaux trouves : {len(files)}")
    by_class = Counter(lbl for _, lbl in files)
    for c in cf.CLASS_PREFIXES:
        print(f"    {c:<12}: {by_class.get(c, 0)} run(s)")
    print("=" * 64)
    if not files:
        print("ECHEC : aucun journal de classe connue dans data/logs/.")
        return 1

    print("Passe 1/2 : classement deterministe des types (TOP_N)...")
    top_types = compute_top_types(files)
    print(f"  TOP {cf.TOP_N_MSG_TYPES} : {', '.join(top_types)}")
    cf.TOPTYPES_TXT.write_text("\n".join(top_types) + "\n")

    feature_cols = (cf.STATISTICAL_FEATURES + cf.STRUCTURAL_FEATURES
                    + [f"freq_{t}" for t in top_types]
                    + [f"freq_{cf.OTHER_BUCKET}"])
    header = cf.TRACEABILITY_COLUMNS + feature_cols

    print("Passe 2/2 : fenetrage et calcul des caracteristiques...")
    rows = []
    sample_id = 0
    for path, label in files:
        run_id = path.stem
        ts, types, msgids, srcs, sizes, dirs = read_log(path)
        win_id = 0
        for (start, end) in iter_windows(ts):
            lo, hi = slice_indices(ts, start, end)
            if hi - lo < cf.MIN_MSGS_PER_WINDOW:
                continue
            feat = window_features(
                ts[lo:hi], types[lo:hi], msgids[lo:hi],
                srcs[lo:hi], sizes[lo:hi], dirs[lo:hi], top_types,
            )
            trace = {
                "sample_id": sample_id,
                "label": label,
                "run_id": run_id,
                "window_id": win_id,
                "source_file": path.name,
                "window_start_s": f"{start - ts[0]:.3f}",
                "window_end_s": f"{end - ts[0]:.3f}",
            }
            row = []
            for col in header:
                if col in trace:
                    row.append(trace[col])
                else:
                    v = feat[col]
                    row.append(f"{v:.6f}" if isinstance(v, float) else v)
            rows.append(row)
            sample_id += 1
            win_id += 1

    with open(cf.FEATURES_CSV, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)

    print("-" * 64)
    print(f"  fenetres produites : {len(rows)}")
    win_by_class = Counter(r[header.index("label")] for r in rows)
    for c in cf.CLASS_PREFIXES:
        print(f"    {c:<12}: {win_by_class.get(c, 0)} fenetres")
    print(f"  caracteristiques   : {len(feature_cols)}")
    print(f"  dataset ecrit      : {cf.FEATURES_CSV}")
    print("=" * 64)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
