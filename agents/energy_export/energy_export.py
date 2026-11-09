#!/usr/bin/env python3
"""
Überträgt die stündlichen Energieverbräuche aus der ioBroker-Datenbank
(MariaDB "iobroker", View v_export_energy_consumption) nach iot_sensor_data.

Jede Stunde je Datenpunkt wird genau einmal übertragen:
  - jede Zeile bekommt eine feste sys_row_id (UUIDv5 aus namespace_uuid und
    "<export_name>:<record_key>"), gesendet als __sys_row_id
  - vor jedem Anlegen prüft eine Abfrage per REST, ob es die sys_row_id schon
    gibt (Pflicht, nicht abschaltbar); Fehler bei der Prüfung -> kein POST
  - 409 beim Anlegen (Unique-Index auf sys_row_id) gilt als "schon vorhanden"
  - was übertragen ist, steht in export_transfer_log (Datenbank iobroker),
    COMMIT nach jedem Datensatz

Ausgabetyp 1 (No Action): Der Agent schreibt selbst, weil Vorprüfung,
409-Behandlung und Vermerk je Datensatz zusammengehören. Auf stdout geht nur
{"data": [], "message": "..."} für iot_agent_status, das Log nach stderr.

Einrichtung: setup.sql (Merktabelle und View, Unique-Index in der REST-DB).

Nutzung:
    python3 energy_export.py [--dry-run] [--limit N] [-v]

Einstellungen (IOT_AGENT_SETTINGS, siehe settings.json.skelet):
    database               host, port, user, password, database
    namespace_uuid         einmalig erzeugt, NIE ändern
    export_name            Standard "energy_hourly"
    source_view            Standard "v_export_energy_consumption"
    target_table           Standard "iot_sensor_data"
    sensor_namespace       Standard "iobroker.energy.hourly"
    buffer_hours           Standard 1
    export_from            leer = gesamte Historie, sonst "YYYY-MM-DD HH:MM:SS"
    max_records            Standard 5000
    max_consecutive_errors Standard 5
    verify_tls             Standard true

Exitcodes: 0 ok, 1 einzelne Fehler, 2 abgebrochen (zu viele Fehler in Folge,
DB nicht erreichbar, Konfiguration falsch), 3 anderer Lauf aktiv.
"""

import argparse
import logging
import re
import sys
import time
import uuid
from xml.sax.saxutils import quoteattr

import pymysql
import requests

from dk9mbs_iot.agent import dry_run_from_env, rest_from_env, settings_from_env, write_output

EXIT_OK = 0
EXIT_ERRORS = 1
EXIT_ABORTED = 2
EXIT_LOCKED = 3

LOCK_NAME = "energy_export"
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

STATUS_CREATED = "created"
STATUS_EXISTS = "already_exists"

log = logging.getLogger("energy_export")


class ConfigError(ValueError):
    """Einstellungen fehlen oder sind ungültig."""


class CheckError(Exception):
    """Vorprüfung oder POST fehlgeschlagen - Datensatz überspringen."""


def load_config(settings: dict, limit) -> dict:
    """Einstellungen prüfen und mit Standardwerten ergänzen."""
    db = settings.get("database") or {}
    for key in ("host", "user", "password", "database"):
        if not db.get(key):
            raise ConfigError(f'database.{key} fehlt')
    try:
        namespace = uuid.UUID(str(settings.get("namespace_uuid") or ""))
    except ValueError:
        raise ConfigError("namespace_uuid fehlt oder ist keine UUID") from None
    cfg = {
        "db": {"host": db["host"], "port": int(db.get("port") or 3306), "user": db["user"],
               "password": db["password"], "database": db["database"]},
        "namespace": namespace,
        "export_name": settings.get("export_name") or "energy_hourly",
        "source_view": settings.get("source_view") or "v_export_energy_consumption",
        "target_table": settings.get("target_table") or "iot_sensor_data",
        "sensor_namespace": settings.get("sensor_namespace") or "iobroker.energy.hourly",
        "buffer_hours": int(settings.get("buffer_hours", 1)),
        "export_from": settings.get("export_from") or None,
        "max_records": int(limit if limit is not None else settings.get("max_records") or 5000),
        "max_consecutive_errors": int(settings.get("max_consecutive_errors") or 5),
        "verify_tls": bool(settings.get("verify_tls", True)),
    }
    # Namen landen direkt im SQL bzw. im Pfad - nur einfache Bezeichner zulassen
    for key in ("source_view", "target_table"):
        if not IDENTIFIER.match(cfg[key]):
            raise ConfigError(f"{key} ungültig: {cfg[key]!r}")
    if cfg["buffer_hours"] < 0 or cfg["max_records"] < 1 or cfg["max_consecutive_errors"] < 1:
        raise ConfigError("buffer_hours >= 0, max_records >= 1, max_consecutive_errors >= 1")
    return cfg


def sys_row_id(cfg: dict, record_key: str) -> str:
    return str(uuid.uuid5(cfg["namespace"], f"{cfg['export_name']}:{record_key}"))


# -- MariaDB ------------------------------------------------------------------

def open_records(conn, cfg: dict) -> list:
    """Noch nicht übertragene, abgeschlossene Stunden (die View einmal pro Lauf)."""
    sql = f"""
        SELECT v.record_key, v.datapoint_id, v.datapoint_name, v.hour_start, v.consumption_kwh
        FROM {cfg['source_view']} v
        LEFT JOIN export_transfer_log l
               ON l.export_name = %(export_name)s
              AND l.record_key  = v.record_key
        WHERE l.record_key IS NULL
          AND v.hour_start < CAST(DATE_FORMAT(NOW() - INTERVAL %(buffer_hours)s HOUR,
                                              '%%Y-%%m-%%d %%H:00:00') AS DATETIME)
          AND (%(export_from)s IS NULL OR v.hour_start >= %(export_from)s)
        ORDER BY v.hour_start, v.datapoint_id
        LIMIT %(max_records)s"""
    with conn.cursor() as cur:
        cur.execute(sql, {key: cfg[key] for key in
                          ("export_name", "buffer_hours", "export_from", "max_records")})
        rows = cur.fetchall()
    conn.commit()  # Lesetransaktion beenden
    return rows


def remember(conn, cfg: dict, row: dict, row_id: str, status: str, target_id=None) -> None:
    """Übertragung in export_transfer_log vermerken, sofort festschreiben."""
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO export_transfer_log
                   (export_name, record_key, sys_row_id, datapoint_id, hour_start,
                    consumption_kwh, transfer_status, target_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (cfg["export_name"], row["record_key"], row_id, row["datapoint_id"],
             row["hour_start"], row["consumption_kwh"], status, target_id))
    conn.commit()


# -- REST ---------------------------------------------------------------------

class RestTarget:
    """Vorprüfung und Anlegen in der Zieltabelle; eine Session für den ganzen Lauf."""

    def __init__(self, rest: dict, cfg: dict):
        self.url = f"{rest['base_url']}/data"
        self.timeout = rest["timeout"]
        self.table = cfg["target_table"]
        self.session = requests.Session()
        self.session.headers["apikey"] = rest["apikey"]
        self.session.verify = cfg["verify_tls"]

    def exists(self, row_id: str) -> bool:
        """True, wenn es die sys_row_id schon gibt; CheckError bei jedem Fehler."""
        xml = (f'<restapi type="select"><table name={quoteattr(self.table)} alias="a"/>'
               f'<filter type="and"><condition field="sys_row_id" value={quoteattr(row_id)} '
               f'operator="eq" /></filter></restapi>')
        try:
            resp = self.session.post(self.url, data=xml.encode("utf-8"), timeout=self.timeout,
                                     headers={"Content-Type": "application/xml"})
        except requests.RequestException as exc:
            raise CheckError(f"Vorprüfung: {exc}") from None
        if resp.status_code != 200:
            raise CheckError(f"Vorprüfung: Status {resp.status_code} {resp.text[:200]}")
        try:
            rows = resp.json()
        except ValueError:
            rows = None
        # unklare Antwort nicht als "nicht vorhanden" werten, sonst droht ein Duplikat
        if not isinstance(rows, list):
            raise CheckError(f"Vorprüfung: unerwartete Antwort {resp.text[:200]!r}")
        return bool(rows)

    def create(self, body: dict):
        """Anlegen; Rückgabe (Status, inserted_id), Status None bei 409; sonst CheckError."""
        try:
            resp = self.session.post(f"{self.url}/{self.table}", json=body, timeout=self.timeout)
        except requests.RequestException as exc:
            raise CheckError(f"POST: {exc}") from None
        if resp.status_code == 409:
            return STATUS_EXISTS, None
        if not 200 <= resp.status_code < 300:
            raise CheckError(f"POST: Status {resp.status_code} {resp.text[:200]}")
        try:
            inserted_id = resp.json().get("inserted_id")
        except (ValueError, AttributeError):
            inserted_id = None
        return STATUS_CREATED, inserted_id


# -- Ablauf -------------------------------------------------------------------

def transfer(conn, target: RestTarget, cfg: dict, rows: list, dry_run: bool) -> dict:
    counts = {"created": 0, "exists": 0, "errors": 0, "aborted": False}
    consecutive = 0
    for row in rows:
        row_id = sys_row_id(cfg, row["record_key"])
        hour = row["hour_start"].strftime("%Y-%m-%d %H:%M:%S")
        what = f"{row['record_key']} {row_id}"
        try:
            if target.exists(row_id):
                status, target_id = STATUS_EXISTS, None
            else:
                body = {"__sys_row_id": row_id,
                        "sensor_id": row["datapoint_name"],
                        "sensor_namespace": cfg["sensor_namespace"],
                        "sensor_value": float(row["consumption_kwh"]),
                        "created_on": hour}
                if dry_run:
                    log.info("%s: [dry-run] würde anlegen: %s = %s kWh (%s)",
                             what, row["datapoint_name"], row["consumption_kwh"], hour)
                    counts["created"] += 1
                    consecutive = 0
                    continue
                status, target_id = target.create(body)
        except CheckError as exc:
            counts["errors"] += 1
            consecutive += 1
            log.error("%s: Fehler, übersprungen - %s", what, exc)
            if consecutive >= cfg["max_consecutive_errors"]:
                log.error("%d Fehler in Folge - Lauf abgebrochen", consecutive)
                counts["aborted"] = True
                break
            continue

        if dry_run:
            log.info("%s: bereits vorhanden ([dry-run] nicht vermerkt)", what)
        else:
            remember(conn, cfg, row, row_id, status, target_id)
            log.info("%s: %s%s", what, status, f" (id {target_id})" if target_id else "")
        counts["created" if status == STATUS_CREATED else "exists"] += 1
        consecutive = 0
    return counts


def run(args) -> tuple:
    """Rückgabe (Exitcode, Meldung für iot_agent_status)."""
    dry_run = args.dry_run or dry_run_from_env()
    try:
        cfg = load_config(settings_from_env(), args.limit)
        rest = rest_from_env()
    except (ConfigError, RuntimeError, ValueError) as exc:
        log.error("Konfiguration: %s", exc)
        return EXIT_ABORTED, f"Konfiguration: {exc}"

    try:
        conn = pymysql.connect(**cfg["db"], autocommit=False, charset="utf8mb4",
                               cursorclass=pymysql.cursors.DictCursor, connect_timeout=10)
    except pymysql.MySQLError as exc:
        log.error("Datenbank %s@%s nicht erreichbar: %s", cfg["db"]["database"], cfg["db"]["host"], exc)
        return EXIT_ABORTED, "Datenbank nicht erreichbar"

    start = time.monotonic()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT GET_LOCK(%s, 0) AS got", (LOCK_NAME,))
            if not cur.fetchone()["got"]:
                log.warning("anderer Lauf aktiv (Sperre %s belegt) - Ende", LOCK_NAME)
                return EXIT_LOCKED, "anderer Lauf aktiv"
        try:
            rows = open_records(conn, cfg)
            log.info("%d offene Stunde(n)%s", len(rows), " [dry-run]" if dry_run else "")
            counts = transfer(conn, RestTarget(rest, cfg), cfg, rows, dry_run)
        finally:
            with conn.cursor() as cur:
                cur.execute("SELECT RELEASE_LOCK(%s)", (LOCK_NAME,))
    except pymysql.MySQLError as exc:
        log.error("Datenbankfehler: %s", exc)
        return EXIT_ABORTED, f"Datenbankfehler: {exc}"
    finally:
        conn.close()

    summary = (f"gelesen={len(rows)}, angelegt={counts['created']}, "
               f"bereits_vorhanden={counts['exists']}, fehler={counts['errors']}, "
               f"dauer={time.monotonic() - start:.1f}s")
    log.info("%s%s", "[dry-run] " if dry_run else "", summary)
    if counts["aborted"]:
        return EXIT_ABORTED, f"abgebrochen: {summary}"
    return (EXIT_ERRORS if counts["errors"] else EXIT_OK), summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Stündliche Energieverbräuche ioBroker -> iot_sensor_data")
    ap.add_argument("--dry-run", action="store_true",
                    help="View lesen und Vorprüfung ausführen, aber nichts anlegen oder vermerken")
    ap.add_argument("--limit", type=int, help="überschreibt max_records")
    ap.add_argument("-v", "--verbose", action="store_true", help="Log-Level DEBUG")
    args = ap.parse_args()
    # Log nach stderr (Runner-Log), stdout ist dem JSON-Ergebnis vorbehalten
    logging.basicConfig(stream=sys.stderr, level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)  # keine Header im Log

    exit_code, message = run(args)
    write_output([], message)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
