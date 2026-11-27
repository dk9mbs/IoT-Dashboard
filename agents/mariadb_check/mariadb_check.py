#!/usr/bin/env python3
"""
Prüft, ob ein MariaDB-Server über das Netzwerk erreichbar ist und Anfragen
beantwortet. Genau eine Instanz je Aufruf, Spezifikation siehe
docs/mysql-remote-agent.md.

Drei Stufen nacheinander, die erste fehlgeschlagene bricht ab:
    Port        TCP-Verbindung zu host:port               Fehler -> Exit 2 (DOWN)
    Login       Anmeldung mit dem Monitoring-Benutzer     Fehler -> Exit 1 (FEHLER)
    Abfrage     SELECT VERSION() ausführen und lesen      Fehler -> Exit 1 (FEHLER)
Alles erfolgreich -> Exit 0 (OK), ungültige Einstellungen -> Exit 3 (UNKNOWN).

Ausgabetyp 2 (Add Sensor Value): das Ergebnis geht als JSON {"data": [...]} auf
stdout, der Runner schreibt es nach iot_sensor_data; Log-Meldungen auf stderr.

Sensor-IDs (brauchen je eine Zeile in iot_sensor und iot_sensor_routing):
    mariadb_<name>_up            1 = alle Stufen erfolgreich, 0 = Stufe fehlgeschlagen
    mariadb_<name>_response_ms   Verbindungsaufbau bis Ergebnis der Abfrage (nur bei Erfolg)

Benachrichtigung wie beim watchdog: einmal beim Ausfall, einmal bei der
Erholung; der letzte Zustand steht in state.json (bei IOT_DRY_RUN unverändert).

Einstellungen (IOT_AGENT_SETTINGS, siehe settings.json.skelet):
    host        Hostname oder IP des Datenbankservers (Pflicht)
    port        TCP-Port (Standard 3306)
    user        Monitoring-Benutzer ohne Rechte (Standard "monitor")
    password    Passwort (Pflicht), erscheint nie im Log oder in der Meldung
    timeout     Sekunden je Prüfstufe (Standard 3)
    tls         TLS zur Datenbank (Standard true)
    tls_ca      CA-Datei: Zertifikat und Hostname prüfen; leer = verschlüsselt,
                aber ohne Zertifikatsprüfung
    name        Kurzname für Meldungen und Sensor-IDs (Standard: host)
    namespace   sensor_namespace der Messwerte (Standard "mariadb")
"""

import json
import os
import re
import signal
import socket
import ssl
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pymysql
from pymysql.constants import CLIENT

from dk9mbs_iot.agent import dry_run_from_env, log, settings_from_env, write_output  # vom Agenten-Runner

AGENT_DIR = Path(__file__).resolve().parent
STATE_FILE = AGENT_DIR / "state.json"

EXIT_OK = 0
EXIT_ERROR = 1    # Port offen, Login oder Abfrage fehlgeschlagen
EXIT_DOWN = 2     # Port nicht erreichbar
EXIT_UNKNOWN = 3  # Einstellungen fehlen oder ungültig

STAGE_PORT = "Port"
STAGE_LOGIN = "Login"
STAGE_QUERY = "Abfrage"

DEFAULTS = {
    "port": 3306,
    "user": "monitor",
    "timeout": 3,
    "tls": True,
    "tls_ca": "",
    "namespace": "mariadb",
}


class SettingsError(Exception):
    """Einstellungen fehlen oder sind ungültig (Exit 3)."""


class CheckFailed(Exception):
    """Eine Prüfstufe ist fehlgeschlagen."""

    def __init__(self, stage: str, error: str):
        super().__init__(f"{stage}: {error}")
        self.stage = stage
        self.error = error


class StageTimeout(Exception):
    """Zeitlimit einer Prüfstufe überschritten."""


def load_settings() -> dict:
    """Einstellungen prüfen und mit Standardwerten ergänzen."""
    try:
        raw = settings_from_env()
    except ValueError as exc:  # auch json.JSONDecodeError
        raise SettingsError(f"IOT_AGENT_SETTINGS ungültig ({exc})") from None
    settings = {**DEFAULTS, **{k: v for k, v in raw.items() if v is not None}}

    for key in ("host", "password"):
        if not isinstance(settings.get(key), str) or not settings[key]:
            raise SettingsError(f"Einstellung '{key}' fehlt")
    for key in ("user", "namespace", "tls_ca"):
        if not isinstance(settings[key], str):
            raise SettingsError(f"Einstellung '{key}' muss Text sein")
    if not settings["user"]:
        raise SettingsError("Einstellung 'user' ist leer")
    if not isinstance(settings["tls"], bool):
        raise SettingsError("Einstellung 'tls' muss true oder false sein")
    try:
        settings["port"] = int(settings["port"])
        settings["timeout"] = float(settings["timeout"])
    except (TypeError, ValueError):
        raise SettingsError("Einstellung 'port' bzw. 'timeout' ist keine Zahl") from None
    if not 0 < settings["port"] < 65536:
        raise SettingsError(f"Einstellung 'port' ungültig ({settings['port']})")
    if settings["timeout"] <= 0:
        raise SettingsError("Einstellung 'timeout' muss größer 0 sein")
    if settings["tls_ca"] and not os.path.isfile(settings["tls_ca"]):
        raise SettingsError(f"Einstellung 'tls_ca': Datei {settings['tls_ca']} fehlt")

    name = settings.get("name") or settings["host"]
    if not isinstance(name, str):
        raise SettingsError("Einstellung 'name' muss Text sein")
    settings["name"] = name
    settings["sensor_name"] = sensor_name(name)
    return settings


def sensor_name(name: str) -> str:
    """Teil der Sensor-ID: 'DB-1.example.org' -> 'db_1_example_org'."""
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "db"


@contextmanager
def time_limit(seconds: float):
    """Bricht den Block nach seconds mit StageTimeout ab (hartes Limit je Stufe)."""
    def on_alarm(signum, frame):
        raise StageTimeout(f"keine Antwort nach {seconds:g} s")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def describe(exc: Exception) -> str:
    """Fehlertext einzeilig; PyMySQL-Fehler als '(Code) Text'."""
    if isinstance(exc, pymysql.err.MySQLError) and len(exc.args) >= 2:
        text = f"({exc.args[0]}) {exc.args[1]}"
    else:
        text = str(exc) or type(exc).__name__
    return " ".join(text.split())


def tls_context(settings: dict) -> ssl.SSLContext:
    if settings["tls_ca"]:
        return ssl.create_default_context(cafile=settings["tls_ca"])
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def check_port(settings: dict) -> None:
    """Stufe 1: TCP-Verbindung aufbauen und gleich wieder schließen."""
    address = f"{settings['host']}:{settings['port']}"
    try:
        with time_limit(settings["timeout"]):
            sock = socket.create_connection((settings["host"], settings["port"]),
                                            timeout=settings["timeout"])
            sock.close()
    except socket.timeout:
        raise CheckFailed(STAGE_PORT, f"{address} keine Antwort nach "
                                      f"{settings['timeout']:g} s") from None
    except (OSError, StageTimeout) as exc:
        raise CheckFailed(STAGE_PORT, f"{address} nicht erreichbar ({describe(exc)})") from None


def check_database(settings: dict) -> tuple:
    """Stufen 2 und 3: anmelden, SELECT VERSION() lesen -> (Version, Antwortzeit in ms)."""
    timeout = settings["timeout"]
    connection = None
    # TLS-Kontext vorab anlegen (CA-Zertifikate laden), zählt nicht zur Antwortzeit
    context = tls_context(settings) if settings["tls"] else None
    started = time.monotonic()
    try:
        try:
            with time_limit(timeout):
                connection = pymysql.connect(
                    host=settings["host"], port=settings["port"],
                    user=settings["user"], password=settings["password"],
                    connect_timeout=timeout, read_timeout=timeout, write_timeout=timeout,
                    ssl=context,
                    ssl_disabled=not settings["tls"],
                    autocommit=True)
        except (pymysql.err.MySQLError, OSError, StageTimeout, ssl.SSLError) as exc:
            raise CheckFailed(STAGE_LOGIN, describe(exc)) from None
        if settings["tls"] and not connection.server_capabilities & CLIENT.SSL:
            raise CheckFailed(STAGE_LOGIN, "Server bietet kein TLS an (tls: false zum Abschalten)")

        try:
            with time_limit(timeout):
                with connection.cursor() as cursor:
                    cursor.execute("SELECT VERSION()")
                    row = cursor.fetchone()
        except (pymysql.err.MySQLError, OSError, StageTimeout) as exc:
            raise CheckFailed(STAGE_QUERY, describe(exc)) from None
        if not row or not row[0]:
            raise CheckFailed(STAGE_QUERY, "leeres Ergebnis von SELECT VERSION()")
        response_ms = round((time.monotonic() - started) * 1000)
        return str(row[0]), response_ms
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:  # Verbindung evtl. schon weg
                pass


def load_state() -> dict:
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(state: dict) -> None:
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)


def state_change(state: dict, settings: dict, failure) -> list:
    """
    Vergleicht mit dem zuletzt gemeldeten Zustand je Instanz (failure=None bei
    Erfolg) und gibt die Benachrichtigungen zurück: einmal beim Wechsel zu
    Fehler, einmal bei der Erholung. state wird dabei aktualisiert.
    Ohne gespeicherten Zustand gilt die Instanz als OK.
    """
    name = settings["name"]
    previous = state.get(name) or {}
    was_ok = previous.get("ok", True)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    notify = []
    if failure is None:
        if not was_ok:
            notify.append(f"MariaDB {name} wieder erreichbar")
        if not was_ok or not previous:
            state[name] = {"ok": True, "since": now}
    else:
        if was_ok:
            notify.append(f"MariaDB {name} nicht erreichbar: {failure.stage} – {failure.error}")
            state[name] = {"ok": False, "since": now, "stage": failure.stage}
    return notify


def main() -> int:
    try:
        settings = load_settings()
    except SettingsError as exc:
        log(f"UNKNOWN: {exc}")
        write_output([], f"UNKNOWN – {exc}")
        return EXIT_UNKNOWN

    name = settings["name"]
    prefix = f"mariadb_{settings['sensor_name']}"
    namespace = settings["namespace"]
    log(f"Prüfe MariaDB {name} ({settings['host']}:{settings['port']}, "
        f"Benutzer {settings['user']}, TLS {'an' if settings['tls'] else 'aus'}, "
        f"Timeout {settings['timeout']:g} s je Stufe)")

    failure = None
    try:
        check_port(settings)
        log(f"{STAGE_PORT}: offen")
        version, response_ms = check_database(settings)
    except CheckFailed as exc:
        failure = exc
        log(f"{exc.stage}: fehlgeschlagen - {exc.error}")

    if failure is None:
        log(f"{STAGE_LOGIN}/{STAGE_QUERY}: ok, Version {version}, {response_ms} ms")
        items = [
            {"id": f"{prefix}_up", "value": 1, "namespace": namespace},
            {"id": f"{prefix}_response_ms", "value": response_ms, "namespace": namespace},
        ]
        message = f"OK – MariaDB {version.split('-')[0]}, {response_ms} ms"
        exit_code = EXIT_OK
    else:
        items = [{"id": f"{prefix}_up", "value": 0, "namespace": namespace}]
        down = failure.stage == STAGE_PORT
        message = f"{'DOWN' if down else 'FEHLER'} – {failure.stage}: {failure.error}"
        exit_code = EXIT_DOWN if down else EXIT_ERROR

    state = load_state()
    notify = state_change(state, settings, failure)
    for text in notify:
        log(f"Benachrichtigung: {text}")

    # Der Zustand gilt mit der Ausgabe als gemeldet
    write_output(items, message, notify)
    if dry_run_from_env():
        log("[dry-run] Zustand nicht gespeichert")
    else:
        try:
            save_state(state)
        except OSError as exc:
            log(f"Zustand nicht gespeichert: {exc}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
