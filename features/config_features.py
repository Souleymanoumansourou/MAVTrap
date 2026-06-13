#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Constantes figees du pipeline de caracteristiques (Couche 2).

Ce fichier ne contient AUCUNE logique : uniquement des constantes. Il fixe
le protocole d'extraction pour qu'il soit reproductible et identique entre
le code et le memoire. Les parametres de fenetre viennent de config.py.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402

WINDOW_SECONDS = config.WINDOW_SECONDS
WINDOW_STEP_SECONDS = config.WINDOW_STEP_SECONDS
MIN_MSGS_PER_WINDOW = config.MIN_MSGS_PER_WINDOW
TOP_N_MSG_TYPES = config.TOP_N_MSG_TYPES
OTHER_BUCKET = config.OTHER_BUCKET_NAME

CLASS_PREFIXES = list(config.CLASSES)

# Types de telemetrie : en trafic normal ils ne circulent qu'en d2a.
TELEMETRY_TYPES = {
    "ATTITUDE", "GLOBAL_POSITION_INT", "VFR_HUD", "SYS_STATUS", "RAW_IMU",
    "GPS_RAW_INT", "AHRS", "AHRS2", "SCALED_IMU2", "SCALED_IMU3",
    "SCALED_PRESSURE", "SCALED_PRESSURE2", "NAV_CONTROLLER_OUTPUT",
    "SERVO_OUTPUT_RAW", "RC_CHANNELS", "RC_CHANNELS_RAW", "POWER_STATUS",
    "MEMINFO", "MISSION_CURRENT", "BATTERY_STATUS", "LOCAL_POSITION_NED",
    "EKF_STATUS_REPORT", "VIBRATION", "TERRAIN_REPORT", "WIND",
}

# Colonnes de tracabilite : JAMAIS utilisees comme variables du modele.
TRACEABILITY_COLUMNS = [
    "sample_id", "label", "run_id", "window_id",
    "source_file", "window_start_s", "window_end_s",
]

STATISTICAL_FEATURES = [
    "msg_count", "msg_rate", "a2d_ratio",
    "distinct_msg_types", "distinct_src_systems", "distinct_src_systems_a2d",
    "heartbeat_ratio", "command_long_ratio", "command_ack_ratio",
    "a2d_telemetry_ratio",
    "iat_mean", "iat_std",
    "payload_mean", "payload_std",
]

STRUCTURAL_FEATURES = [
    "type_entropy", "msgid_entropy",
    "longest_msgid_repeat", "duplicate_ratio",
]

FEATURES_CSV = config.DATASETS_DIR / "features.csv"
TOPTYPES_TXT = config.DATASETS_DIR / "top_types.txt"
