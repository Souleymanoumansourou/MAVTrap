#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Etape 0 : verification de l'environnement et de l'acces a SITL.

Ce script ne MODIFIE rien et n'installe rien. Il se contente de verifier
que le socle experimental est pret :

  1. la configuration du projet se charge correctement ;
  2. Python et pymavlink sont disponibles dans les bonnes versions ;
  3. sim_vehicle.py (lanceur officiel de SITL) est present ;
  4. les dossiers de donnees existent ;
  5. SITL est joignable : on s'y connecte, on attend un HEARTBEAT,
     puis on lit quelques messages pour confirmer un flux vivant.

PREALABLE : SITL doit tourner dans un autre terminal AVANT de lancer
ce script. Commande type, dans un terminal dedie :

    cd ~/ardupilot/ArduCopter
    sim_vehicle.py -v ArduCopter --console

Puis, dans le dossier du projet :

    python3 scripts/check_step0.py
"""

from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path

# On rend importable le config.py situe a la racine du projet,
# que ce script soit lance depuis la racine ou depuis scripts/.
HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    import config  # noqa: E402
except Exception as exc:  # pragma: no cover
    print("ECHEC : impossible de charger config.py.")
    print(f"Detail : {exc}")
    print("Verifie que ce script est bien dans <projet>/scripts/ "
          "et que config.py est a la racine du projet.")
    sys.exit(1)


def line(char: str = "-", n: int = 64) -> None:
    print(char * n)


def check_python() -> bool:
    v = sys.version_info
    print(f"Python             : {v.major}.{v.minor}.{v.micro}")
    ok = (v.major, v.minor) >= (3, 8)
    if not ok:
        print("  ! Python >= 3.8 recommande.")
    return ok


def check_pymavlink() -> bool:
    try:
        import pymavlink  # type: ignore
        ver = getattr(pymavlink, "__version__", "inconnue")
        print(f"pymavlink          : {ver}")
        return True
    except Exception as exc:
        print(f"pymavlink          : ABSENT ({exc})")
        print("  ! Installe-le dans ton environnement habituel "
              "avant de continuer.")
        return False


def check_sim_vehicle() -> bool:
    # 1) dans le PATH ? 2) sinon, chemin classique ~/ardupilot/Tools/autotest
    found = shutil.which("sim_vehicle.py")
    if not found:
        candidate = Path.home() / "ardupilot" / "Tools" / "autotest" / "sim_vehicle.py"
        if candidate.exists():
            found = str(candidate)
    if found:
        print(f"sim_vehicle.py     : {found}")
        return True
    print("sim_vehicle.py     : INTROUVABLE")
    print("  ! Non bloquant si SITL tourne deja, mais verifie ton "
          "installation ArduPilot.")
    return False


def check_dirs() -> bool:
    ok = True
    for label, path in [
        ("data/logs", config.LOGS_DIR),
        ("data/logs/clean", config.CLEAN_LOGS_DIR),
        ("data/datasets", config.DATASETS_DIR),
        ("results/reports", config.REPORTS_DIR),
        ("figures", config.FIGURES_DIR),
    ]:
        exists = path.exists()
        print(f"dossier {label:<16}: {'OK' if exists else 'MANQUANT'}")
        ok = ok and exists
    return ok


def check_sitl_stream(timeout_s: float = 15.0) -> bool:
    print(f"Connexion SITL     : {config.SITL_CONNECTION}")
    try:
        from pymavlink import mavutil  # type: ignore
    except Exception as exc:
        print(f"  ! pymavlink indisponible : {exc}")
        return False

    try:
        master = mavutil.mavlink_connection(config.SITL_CONNECTION)
    except Exception as exc:
        print(f"  ! Connexion impossible : {exc}")
        print("  ! SITL est-il bien lance dans un autre terminal ?")
        return False

    print("  Attente d'un HEARTBEAT...")
    hb = master.wait_heartbeat(timeout=timeout_s)
    if hb is None:
        print("  ! Aucun HEARTBEAT recu dans le delai imparti.")
        print("  ! Verifie que SITL tourne et que le port est correct.")
        return False
    print(f"  HEARTBEAT recu : systeme {master.target_system}, "
          f"composant {master.target_component}")

    # Sur un port TCP brut, SITL n'emet souvent que HEARTBEAT par defaut.
    # On demande explicitement tous les flux pour confirmer un trafic riche.
    try:
        master.mav.request_data_stream_send(
            master.target_system,
            master.target_component,
            mavutil.mavlink.MAV_DATA_STREAM_ALL,
            4,   # frequence (Hz)
            1,   # 1 = demarrer
        )
    except Exception as exc:
        print(f"  ! request_data_stream a echoue : {exc}")

    seen = []
    deadline = time.time() + 5.0
    while time.time() < deadline and len(seen) < 20:
        msg = master.recv_match(blocking=True, timeout=2.0)
        if msg is None:
            continue
        mtype = msg.get_type()
        if mtype != "BAD_DATA":
            seen.append(mtype)

    distinct = sorted(set(seen))
    print(f"  Messages lus apres HEARTBEAT : {len(seen)}")
    print(f"  Types distincts observes     : {', '.join(distinct) if distinct else 'aucun'}")
    # Un flux vivant produit plusieurs types, pas seulement HEARTBEAT.
    rich = len(distinct) >= 2
    if not rich:
        print("  ! Flux pauvre : seul HEARTBEAT vu. Le honeypot devra "
              "demander les flux (on gere ca a l'etape suivante).")
    return True  # joignable = succes ; la richesse est juste informative


def main() -> int:
    print(config.summary())
    print()
    print("ETAPE 0 — Verification de l'environnement")
    line("=")

    results = {}
    results["python"] = check_python()
    results["pymavlink"] = check_pymavlink()
    results["sim_vehicle"] = check_sim_vehicle()
    line()
    results["dirs"] = check_dirs()
    line()
    results["sitl"] = check_sitl_stream()
    line("=")

    # Le seul critere BLOQUANT est l'acces a SITL (avec pymavlink).
    # Le reste est informatif.
    blocking_ok = results["pymavlink"] and results["sitl"]
    if blocking_ok:
        print("SUCCES ETAPE 0 : SITL est accessible et le projet est pret.")
        print(f"Port a utiliser pour le honeypot : {config.SITL_CONNECTION}")
        return 0
    else:
        print("ECHEC ETAPE 0 : le socle n'est pas encore pret.")
        print("Corrige les points marques d'un '!' ci-dessus, puis relance.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
