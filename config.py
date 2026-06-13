#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Configuration centrale du projet.

Ce fichier est l'unique source de verite pour les chemins, les ports,
les classes et les parametres du protocole experimental. Aucun autre
script ne doit redefinir ces constantes : ils les importent d'ici.

Protocole gele (decisions actees, voir Chapitre 3 du memoire) :
  - fenetre de 2 secondes, recouvrement 50 % (pas de 1 seconde) ;
  - vecteur de caracteristiques cible (familles statistique + structurelle) ;
  - TOP_N types de messages les plus frequents + un compartiment "autres" ;
  - validation par separation stricte des runs (leave-one-run-out) ;
  - 5 classes : legitimate, dos, injection, spoofing, replay.

Lancer `python3 config.py` affiche un resume lisible de la configuration.
"""

from __future__ import annotations

from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Racine du projet et arborescence
# ---------------------------------------------------------------------------
# La racine est le dossier qui contient ce fichier config.py.
PROJECT_ROOT: Path = Path(__file__).resolve().parent

HONEYPOT_DIR: Path = PROJECT_ROOT / "honeypot"
ATTACKS_DIR: Path = PROJECT_ROOT / "attacks"
TRAFFIC_DIR: Path = PROJECT_ROOT / "traffic"
FEATURES_DIR: Path = PROJECT_ROOT / "features"
SCRIPTS_DIR: Path = PROJECT_ROOT / "scripts"
MODELS_DIR: Path = PROJECT_ROOT / "models"

DATA_DIR: Path = PROJECT_ROOT / "data"
LOGS_DIR: Path = DATA_DIR / "logs"
CLEAN_LOGS_DIR: Path = LOGS_DIR / "clean"
DATASETS_DIR: Path = DATA_DIR / "datasets"

RESULTS_DIR: Path = PROJECT_ROOT / "results"
REPORTS_DIR: Path = RESULTS_DIR / "reports"
FIGURES_DIR: Path = PROJECT_ROOT / "figures"

# Dossiers crees automatiquement a l'import s'ils n'existent pas.
_REQUIRED_DIRS = [
    HONEYPOT_DIR, ATTACKS_DIR, TRAFFIC_DIR, FEATURES_DIR, SCRIPTS_DIR,
    MODELS_DIR, DATA_DIR, LOGS_DIR, CLEAN_LOGS_DIR, DATASETS_DIR,
    RESULTS_DIR, REPORTS_DIR, FIGURES_DIR,
]
for _d in _REQUIRED_DIRS:
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# 2. Architecture reseau : SITL -> honeypot -> client
# ---------------------------------------------------------------------------
# SITL (le vrai drone simule) expose un flux MAVLink en TCP brut.
# Le honeypot s'y connecte en coulisses comme "moteur de realisme".
SITL_CONNECTION: str = "tcp:127.0.0.1:5762"

# Le honeypot expose un faux drone aux clients (legitimes ou offensifs)
# sur ce port. C'est CE port que voient les scripts d'attaque.
HONEYPOT_HOST: str = "127.0.0.1"
HONEYPOT_PORT: int = 14560
HONEYPOT_CONNECTION: str = f"tcp:{HONEYPOT_HOST}:{HONEYPOT_PORT}"

# ---------------------------------------------------------------------------
# 3. Classes et cible de capture
# ---------------------------------------------------------------------------
LEGITIMATE_CLASS: str = "legitimate"
ATTACK_CLASSES = ["dos", "injection", "spoofing", "replay"]
CLASSES = [LEGITIMATE_CLASS] + ATTACK_CLASSES  # 5 classes au total

# Nombre vise de runs par classe lors de la campagne de capture (etape 6).
# Chaque run aura une combinaison de parametres DIFFERENTE (variation).
RUNS_PER_CLASS_TARGET: int = 10

# ---------------------------------------------------------------------------
# 4. Protocole de fenetrage (gele)
# ---------------------------------------------------------------------------
WINDOW_SECONDS: float = 2.0          # duree d'une fenetre
WINDOW_OVERLAP: float = 0.5          # recouvrement 50 %
WINDOW_STEP_SECONDS: float = WINDOW_SECONDS * (1.0 - WINDOW_OVERLAP)  # = 1.0 s
MIN_MSGS_PER_WINDOW: int = 5         # on jette les fenetres quasi vides

# ---------------------------------------------------------------------------
# 5. Protocole d'extraction de caracteristiques (gele)
# ---------------------------------------------------------------------------
# On suit les N types de messages les plus frequents, le reste va dans
# un compartiment "autres" pour eviter le surapprentissage sur du sparse.
TOP_N_MSG_TYPES: int = 10
OTHER_BUCKET_NAME: str = "autres"

# Colonnes de tracabilite : presentes dans le fichier "full", JAMAIS
# utilisees comme variables d'entree du modele (anti-fuite).
TRACEABILITY_COLUMNS = [
    "sample_id", "label", "run_id", "window_id",
    "source_file", "window_start_s", "window_end_s",
]

# ---------------------------------------------------------------------------
# 6. Protocole d'apprentissage et d'evaluation (gele)
# ---------------------------------------------------------------------------
RANDOM_SEED: int = 42
RF_N_ESTIMATORS: int = 300
# Validation : leave-one-run-out (chaque run sert une fois de test).
VALIDATION_SCHEME: str = "leave-one-run-out"
USE_SMOTE_ON_TRAIN: bool = True       # SMOTE applique au train uniquement


def summary() -> str:
    """Retourne un resume lisible de la configuration."""
    lines = [
        "=" * 64,
        "MAVTrap — Resume de configuration",
        "=" * 64,
        f"Racine projet      : {PROJECT_ROOT}",
        f"SITL (drone reel)  : {SITL_CONNECTION}",
        f"Honeypot (leurre)  : {HONEYPOT_CONNECTION}",
        f"Classes ({len(CLASSES)})       : {', '.join(CLASSES)}",
        f"Runs/classe (cible): {RUNS_PER_CLASS_TARGET}",
        "-" * 64,
        f"Fenetre            : {WINDOW_SECONDS} s, recouvrement {int(WINDOW_OVERLAP*100)} %"
        f" (pas = {WINDOW_STEP_SECONDS} s)",
        f"Min msgs/fenetre   : {MIN_MSGS_PER_WINDOW}",
        f"TOP types suivis   : {TOP_N_MSG_TYPES} (+ compartiment '{OTHER_BUCKET_NAME}')",
        f"Validation         : {VALIDATION_SCHEME}",
        f"SMOTE sur le train : {USE_SMOTE_ON_TRAIN}",
        f"Seed aleatoire     : {RANDOM_SEED}",
        "=" * 64,
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    print(summary())
