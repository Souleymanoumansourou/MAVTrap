#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Client MAVLink de test (smoke client).

Ce petit client se connecte au FAUX drone expose par le honeypot
(et non directement a SITL). Il sert uniquement a verifier, a l'etape 1,
que le honeypot relaie bien un flux MAVLink exploitable.

Il fait trois choses :
  1. se connecte au port du honeypot ;
  2. attend un HEARTBEAT (preuve qu'un drone repond) ;
  3. demande la telemetrie puis lit les messages pendant --duration,
     en comptant les types distincts recus.

Lancement type :
  python3 traffic/smoke_client.py --conn tcp:127.0.0.1:14560 --duration 20
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402
from pymavlink import mavutil  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — smoke client de test")
    ap.add_argument("--conn", default=config.HONEYPOT_CONNECTION,
                    help="connexion au honeypot (ex: tcp:127.0.0.1:14560)")
    ap.add_argument("--duration", type=float, default=20.0,
                    help="duree d'ecoute en secondes")
    args = ap.parse_args()

    print("=" * 60)
    print("MAVTrap — smoke client")
    print(f"  cible  : {args.conn}  (le honeypot, PAS SITL directement)")
    print(f"  duree  : {args.duration} s")
    print("=" * 60)

    try:
        master = mavutil.mavlink_connection(args.conn)
    except Exception as exc:
        print(f"ECHEC CLIENT : connexion impossible ({exc})")
        print("Le honeypot est-il bien lance et en attente sur ce port ?")
        return 1

    print("[client] attente d'un HEARTBEAT...")
    hb = master.wait_heartbeat(timeout=15)
    if hb is None:
        print("ECHEC CLIENT : aucun HEARTBEAT recu via le honeypot.")
        return 1
    print(f"[client] HEARTBEAT recu : systeme {master.target_system}, "
          f"composant {master.target_component}")

    # On demande la telemetrie (le honeypot l'a deja fait, mais un vrai
    # client le ferait aussi ; cela genere du trafic a2d a journaliser).
    master.mav.request_data_stream_send(
        master.target_system, master.target_component,
        mavutil.mavlink.MAV_DATA_STREAM_ALL, 4, 1,
    )

    seen = []
    deadline = time.time() + args.duration
    next_hb = time.time()
    while time.time() < deadline:
        # Comme une vraie station de controle, on emet un battement ~1 Hz.
        if time.time() >= next_hb:
            master.mav.heartbeat_send(
                mavutil.mavlink.MAV_TYPE_GCS,
                mavutil.mavlink.MAV_AUTOPILOT_INVALID, 0, 0, 0,
            )
            next_hb = time.time() + 1.0
        msg = master.recv_match(blocking=True, timeout=1.0)
        if msg is None:
            continue
        t = msg.get_type()
        if t != "BAD_DATA":
            seen.append(t)

    distinct = sorted(set(seen))
    print("-" * 60)
    print(f"[client] messages recus : {len(seen)}")
    print(f"[client] types distincts : {len(distinct)}")
    print(f"[client] apercu : {', '.join(distinct[:12])}")

    # Un flux exploitable contient plusieurs types, pas seulement HEARTBEAT.
    if len(distinct) >= 3 and len(seen) >= 20:
        print("SUCCES CLIENT : le honeypot relaie un flux MAVLink exploitable.")
        return 0
    print("ECHEC CLIENT : flux trop pauvre. Verifie SITL et le honeypot.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
