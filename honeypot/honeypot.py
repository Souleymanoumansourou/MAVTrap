#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAVTrap — Honeypot MAVLink instrumente (Couche 1).

Principe :
  - le honeypot se connecte en COULISSES a SITL (le vrai drone simule) ;
  - il EXPOSE un faux drone sur un port local que voit le client/attaquant ;
  - il relaie les octets BRUTS dans les deux sens, sans les re-encoder,
    pour ne pas alterer le trafic observe ;
  - en parallele, il DECODE une copie des octets pour journaliser chaque
    message MAVLink, avec sa direction.

Architecture :        SITL  <-->  honeypot  <-->  client / attaquant
Directions journalisees :
  - a2d : "attacker to drone"  (client -> drone), octets recus du client
  - d2a : "drone to attacker"  (drone -> client), octets recus de SITL

Journal CSV a 7 colonnes :
  timestamp, msg_type, msgid, src_system, payload_size, scenario, direction

Lancement type :
  python3 honeypot/honeypot.py --scenario test_honeypot \
          --duration 30 --output data/logs/test_honeypot_run01.csv
"""

from __future__ import annotations

import argparse
import csv
import socket
import select
import sys
import time
from pathlib import Path

# Rendre config.py importable depuis la racine du projet.
HERE = Path(__file__).resolve()
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config  # noqa: E402

from pymavlink.dialects.v20 import ardupilotmega as mavlink  # noqa: E402
from pymavlink import mavutil  # noqa: E402

CSV_HEADER = [
    "timestamp", "msg_type", "msgid",
    "src_system", "payload_size", "scenario", "direction",
]


def parse_host_port(conn: str) -> tuple[str, int]:
    """Transforme 'tcp:127.0.0.1:5762' en ('127.0.0.1', 5762)."""
    parts = conn.split(":")
    return parts[1], int(parts[2])


def payload_len(msg) -> int:
    """Taille de la charge utile, robuste selon la version de pymavlink."""
    try:
        return len(msg.get_payload())
    except Exception:
        try:
            return max(0, len(msg.get_msgbuf()) - 12)  # approx (entete+crc)
        except Exception:
            return 0


def connect_sitl(conn: str, timeout: float = 15.0) -> socket.socket:
    host, port = parse_host_port(conn)
    print(f"[honeypot] connexion a SITL en coulisses : {host}:{port}")
    s = socket.create_connection((host, port), timeout=timeout)
    s.setblocking(False)
    return s


def request_streams_from_sitl(sitl: socket.socket, rate_hz: int = 4) -> None:
    """
    Demande explicitement a SITL d'emettre toute sa telemetrie.
    Sur un port TCP brut, SITL n'envoie que HEARTBEAT par defaut.
    Ce message est genere par le honeypot (pas par le client) : il n'est
    donc jamais journalise comme trafic a2d.
    """
    enc = mavlink.MAVLink(None, srcSystem=255, srcComponent=0)
    msg = enc.request_data_stream_encode(
        1, 1, mavlink.MAV_DATA_STREAM_ALL, rate_hz, 1
    )
    try:
        sitl.send(msg.pack(enc))
        print("[honeypot] flux telemetrie demande a SITL (MAV_DATA_STREAM_ALL)")
    except Exception as exc:
        print(f"[honeypot] avertissement : request_data_stream a echoue ({exc})")


def open_listen_socket(host: str, port: int) -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    print(f"[honeypot] faux drone expose sur {host}:{port}, attente d'un client...")
    return srv


def log_messages(writer, parser, data: bytes, scenario: str, direction: str) -> int:
    """Decode les octets recus et ecrit une ligne par message valide."""
    n = 0
    try:
        msgs = parser.parse_buffer(data)
    except Exception:
        msgs = None
    if not msgs:
        return 0
    now = time.time()
    for m in msgs:
        mtype = m.get_type()
        if mtype == "BAD_DATA":
            continue
        writer.writerow([
            f"{now:.6f}",
            mtype,
            m.get_msgId(),
            m.get_srcSystem(),
            payload_len(m),
            scenario,
            direction,
        ])
        n += 1
    return n


def run_honeypot(scenario: str, duration: float, output: str,
                 sitl_conn: str, host: str, port: int) -> int:
    out_path = (PROJECT_ROOT / output) if not Path(output).is_absolute() else Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    sitl = connect_sitl(sitl_conn)
    request_streams_from_sitl(sitl)

    srv = open_listen_socket(host, port)
    srv.settimeout(duration)

    # Deux parseurs independants : chaque direction a son propre tampon.
    parser_a2d = mavlink.MAVLink(None)
    parser_d2a = mavlink.MAVLink(None)

    deadline = time.time() + duration
    count_a2d = 0
    count_d2a = 0

    f = open(out_path, "w", newline="")
    writer = csv.writer(f, lineterminator="\n")
    writer.writerow(CSV_HEADER)

    client = None
    try:
        try:
            client, addr = srv.accept()
            client.setblocking(False)
            print(f"[honeypot] client connecte depuis {addr}")
        except socket.timeout:
            print("[honeypot] aucun client connecte dans le delai. Journal vide.")
            return 1

        while time.time() < deadline:
            r, _, _ = select.select([sitl, client], [], [], 0.5)
            for s in r:
                try:
                    data = s.recv(8192)
                except (BlockingIOError, InterruptedError):
                    continue
                except ConnectionResetError:
                    data = b""
                if not data:
                    if s is client:
                        print("[honeypot] client deconnecte, fin de la capture.")
                        raise StopIteration
                    else:
                        print("[honeypot] SITL deconnecte, fin de la capture.")
                        raise StopIteration
                if s is client:
                    try:
                        sitl.send(data)            # relais brut, sans modification
                    except Exception:
                        pass
                    count_a2d += log_messages(writer, parser_a2d, data, scenario, "a2d")
                else:
                    try:
                        client.send(data)          # relais brut, sans modification
                    except Exception:
                        pass
                    count_d2a += log_messages(writer, parser_d2a, data, scenario, "d2a")
    except StopIteration:
        pass
    finally:
        f.close()
        try:
            if client:
                client.close()
        except Exception:
            pass
        try:
            srv.close()
            sitl.close()
        except Exception:
            pass

    total = count_a2d + count_d2a
    print("-" * 60)
    print(f"[honeypot] journal ecrit : {out_path}")
    print(f"[honeypot] messages journalises : {total} "
          f"(a2d={count_a2d}, d2a={count_d2a})")
    if total == 0:
        print("[honeypot] ATTENTION : aucun message journalise.")
        return 1
    print("[honeypot] capture terminee avec succes.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="MAVTrap — honeypot MAVLink instrumente")
    ap.add_argument("--scenario", required=True,
                    help="etiquette du scenario (ex: test_honeypot, legitimate, dos)")
    ap.add_argument("--duration", type=float, default=30.0,
                    help="duree de capture en secondes")
    ap.add_argument("--output", required=True,
                    help="chemin du journal CSV de sortie")
    ap.add_argument("--sitl", default=config.SITL_CONNECTION,
                    help="connexion a SITL en coulisses")
    ap.add_argument("--host", default=config.HONEYPOT_HOST)
    ap.add_argument("--port", type=int, default=config.HONEYPOT_PORT)
    args = ap.parse_args()

    print("=" * 60)
    print("MAVTrap — Honeypot MAVLink instrumente")
    print(f"  scenario : {args.scenario}")
    print(f"  duree    : {args.duration} s")
    print(f"  sortie   : {args.output}")
    print("=" * 60)

    return run_honeypot(args.scenario, args.duration, args.output,
                        args.sitl, args.host, args.port)


if __name__ == "__main__":
    raise SystemExit(main())
