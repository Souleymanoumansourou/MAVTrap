#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Generateur de trafic LEGITIME (classe 'legitimate').

Ce script joue le role d'une station de controle (GCS) normale qui pilote
le drone simule a travers le honeypot. Il produit du trafic legitime varie,
selon un plan de vol choisi. C'est la classe de reference contre laquelle
toutes les attaques seront comparees.

Il se connecte au FAUX drone expose par le honeypot (port 14560), JAMAIS
directement a SITL. Tout le trafic passe donc par le honeypot, qui le
journalise.

Plans de vol disponibles (--plan) :
  - hover      : decollage puis vol stationnaire a altitude fixe ;
  - waypoints  : decollage puis navigation entre plusieurs points ;
  - updown     : decollage puis variations d'altitude (montees/descentes).

Chaque plan est DETERMINISTE : memes consignes a chaque execution.

Robustesse : si l'armement ou le decollage echoue (drone pas pret),
le script n'echoue pas. Il continue a produire un trafic GCS legitime
(battements de coeur, demandes de flux, telemetrie) pendant toute la duree.

Lancement type :
  python3 traffic/legit_flight.py --conn tcp:127.0.0.1:14560 \
          --plan hover --duration 120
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

TARGET_ALT = 10.0  # metres
POS_TYPE_MASK = 0b0000110111111000  # position seule (ignore vitesse/accel/yaw)

# Plans deterministes : suite d'offsets Nord/Est (m) et d'altitudes (m).
WAYPOINTS_PLAN = [(10, 0), (10, 10), (0, 10), (0, 0)]   # carre de 10 m
UPDOWN_PLAN = [10.0, 15.0, 8.0, 12.0, 6.0, 10.0]        # altitudes successives


class GCS:
    def __init__(self, conn: str):
        self.master = mavutil.mavlink_connection(conn)
        self.tsys = 1
        self.tcomp = 1
        self.armed = False
        self.rel_alt = 0.0
        self._next_hb = 0.0

    def wait_heartbeat(self, timeout=15) -> bool:
        hb = self.master.wait_heartbeat(timeout=timeout)
        if hb is None:
            return False
        self.tsys = self.master.target_system
        self.tcomp = self.master.target_component
        return True

    def request_streams(self, rate=4):
        self.master.mav.request_data_stream_send(
            self.tsys, self.tcomp,
            mavutil.mavlink.MAV_DATA_STREAM_ALL, rate, 1,
        )

    def send_heartbeat_if_due(self):
        now = time.time()
        if now >= self._next_hb:
            self.master.mav.heartbeat_send(
                mavutil.mavlink.MAV_TYPE_GCS,
                mavutil.mavlink.MAV_AUTOPILOT_INVALID, 0, 0, 0,
            )
            self._next_hb = now + 1.0

    def pump(self, seconds: float):
        """Lit la telemetrie pendant 'seconds', en emettant un heartbeat ~1 Hz."""
        end = time.time() + seconds
        while time.time() < end:
            self.send_heartbeat_if_due()
            msg = self.master.recv_match(blocking=True, timeout=0.5)
            if msg is None:
                continue
            t = msg.get_type()
            if t == "HEARTBEAT":
                self.armed = bool(msg.base_mode &
                                  mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
            elif t == "GLOBAL_POSITION_INT":
                self.rel_alt = msg.relative_alt / 1000.0

    def set_mode(self, mode_name: str) -> bool:
        mapping = self.master.mode_mapping() or {}
        mode_id = mapping.get(mode_name)
        if mode_id is None:
            return False
        self.master.mav.set_mode_send(
            self.tsys,
            mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED,
            mode_id,
        )
        return True

    def arm(self, timeout=15) -> bool:
        self.master.mav.command_long_send(
            self.tsys, self.tcomp,
            mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM,
            0, 1, 0, 0, 0, 0, 0, 0,
        )
        end = time.time() + timeout
        while time.time() < end:
            self.pump(0.5)
            if self.armed:
                return True
        return False

    def takeoff(self, alt=TARGET_ALT, timeout=25) -> bool:
        self.master.mav.command_long_send(
            self.tsys, self.tcomp,
            mavutil.mavlink.MAV_CMD_NAV_TAKEOFF,
            0, 0, 0, 0, 0, 0, 0, alt,
        )
        end = time.time() + timeout
        while time.time() < end:
            self.pump(0.5)
            if self.rel_alt >= alt * 0.9:
                return True
        return False

    def goto_ned(self, north: float, east: float, alt: float, hold: float):
        self.master.mav.set_position_target_local_ned_send(
            0, self.tsys, self.tcomp,
            mavutil.mavlink.MAV_FRAME_LOCAL_NED,
            POS_TYPE_MASK,
            north, east, -alt,   # z vers le bas : -alt = monter
            0, 0, 0, 0, 0, 0, 0, 0,
        )
        self.pump(hold)

    def rtl(self):
        # Retour au point de depart : atterrissage propre pour le run suivant.
        self.set_mode("RTL")


def run_plan(gcs: GCS, plan: str, duration: float):
    t0 = time.time()

    def remaining():
        return max(0.0, duration - (time.time() - t0))

    gcs.request_streams()
    gcs.pump(2.0)

    flying = False
    if gcs.set_mode("GUIDED"):
        gcs.pump(1.0)
        if gcs.arm():
            print("[legit] arme.")
            if gcs.takeoff():
                print(f"[legit] decollage atteint (~{gcs.rel_alt:.1f} m).")
                flying = True
            else:
                print("[legit] decollage non confirme, on continue le trafic GCS.")
        else:
            print("[legit] armement non confirme, on continue le trafic GCS.")
    else:
        print("[legit] mode GUIDED indisponible, on continue le trafic GCS.")

    if flying:
        if plan == "hover":
            print("[legit] plan hover : vol stationnaire.")
            gcs.pump(remaining() - 5.0 if remaining() > 5.0 else remaining())
        elif plan == "waypoints":
            print("[legit] plan waypoints : navigation.")
            legs = WAYPOINTS_PLAN
            i = 0
            while remaining() > 8.0:
                n, e = legs[i % len(legs)]
                gcs.goto_ned(n, e, TARGET_ALT, hold=6.0)
                i += 1
        elif plan == "updown":
            print("[legit] plan updown : variations d'altitude.")
            alts = UPDOWN_PLAN
            i = 0
            while remaining() > 8.0:
                a = alts[i % len(alts)]
                gcs.goto_ned(0, 0, a, hold=5.0)
                i += 1
        else:
            gcs.pump(remaining())
        # Atterrissage propre pour laisser un etat sain au run suivant.
        gcs.rtl()
        gcs.pump(min(remaining(), 5.0))
    else:
        # Degradation : trafic GCS normal pour le reste de la duree.
        gcs.pump(remaining())


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — generateur de trafic legitime")
    ap.add_argument("--conn", default=config.HONEYPOT_CONNECTION,
                    help="connexion au honeypot (ex: tcp:127.0.0.1:14560)")
    ap.add_argument("--plan", default="hover",
                    choices=["hover", "waypoints", "updown"],
                    help="plan de vol legitime")
    ap.add_argument("--duration", type=float, default=120.0,
                    help="duree totale en secondes")
    args = ap.parse_args()

    print("=" * 60)
    print("MAVTrap — generateur de trafic LEGITIME")
    print(f"  cible : {args.conn}  (le honeypot)")
    print(f"  plan  : {args.plan}")
    print(f"  duree : {args.duration} s")
    print("=" * 60)

    gcs = GCS(args.conn)
    print("[legit] attente d'un HEARTBEAT...")
    if not gcs.wait_heartbeat():
        print("ECHEC : aucun HEARTBEAT via le honeypot. Honeypot lance ?")
        return 1
    print(f"[legit] HEARTBEAT recu : systeme {gcs.tsys}, composant {gcs.tcomp}")

    run_plan(gcs, args.plan, args.duration)

    print("-" * 60)
    print("[legit] generation de trafic legitime terminee.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
