#!/usr/bin/env python3
"""
Liest Soll- und Ist-Temperatur sowie den Batteriestand der Shelly BLU TRV (Heizkörperthermostate) über
die Shelly BLU Gateways Gen3 als Messwerte für iot_sensor_data.

Das Gateway führt jedes gekoppelte Thermostat als Komponente 'blutrv:<id>'
(ab 200) mit current_C (Ist), target_C (Soll), pos (Ventil %), battery und
rssi. Abgefragt wird /rpc/Shelly.GetComponents?dynamic_only=true (seitenweise).

Gateways: aus der Einstellung 'gateways' (Adressen), sonst alle Geräte aus
iot_device mit ID 'shellyblugw…' ausser Status 'disabled'.

Werte werden übersprungen, wenn das Thermostat nicht verbunden ist oder sein
letzter Stand älter als 'max_age_minutes' ist.

Sensor-ID: trv_<gateway-id>_<komponenten-id>_<kennzahl>, z.B.
    trv_shellyblugwg3-34cdb078cafc_200_current   Ist-Temperatur
    trv_shellyblugwg3-34cdb078cafc_200_target    Soll-Temperatur
    trv_shellyblugwg3-34cdb078cafc_200_battery   Batterie in %
Die Sensoren brauchen eine Zeile in iot_sensor und iot_sensor_routing.

Ausgabetyp 2 (Add Sensor Value): das Ergebnis geht als JSON {"data": [...]} auf
stdout, der Runner schreibt es nach iot_sensor_data; Log-Meldungen auf stderr.

Nutzung:
    python3 shelly_trv.py                 Einstellungen vom Agenten-Runner
    python3 shelly_trv.py 2>/dev/null     nur das JSON-Ergebnis anzeigen

Einstellungen (IOT_AGENT_SETTINGS, siehe settings.json.skelet):
    gateways         Adressen der Gateways; leer = aus iot_device ermitteln
    metrics          Felder von blutrv, die gesendet werden
                     (Standard current_C, target_C, battery; möglich auch pos, rssi)
    max_age_minutes  ältere Stände werden übersprungen (Standard 30, 0 = aus)
    namespace        sensor_namespace der Messwerte (Standard "shelly.blutrv")
    timeout          HTTP-Timeout je Anfrage in Sekunden (Standard 5)
"""

import sys
import time

import requests

from dk9mbs_iot.agent import log, rest_from_env, settings_from_env, write_output  # vom Agenten-Runner
from dk9mbs_iot.query.device import IotDeviceClient

DEFAULT_METRICS = ["current_C", "target_C", "battery"]
# Feld der Komponente -> Endung der Sensor-ID
METRIC_SUFFIX = {
    "current_C": "current",
    "target_C": "target",
    "pos": "pos",
    "battery": "battery",
    "rssi": "rssi",
}
GATEWAY_PREFIX = "shellyblugw"
STATUS_IGNORED = "disabled"


def _value(record: dict, field: str):
    """Rohwert eines Feldes aus der REST-Antwort ({'value': ..., 'formatted_value': ...})."""
    data = record.get(field)
    return data.get("value") if isinstance(data, dict) else data


def gateways_from_iot_device() -> list:
    """Adressen aller BLU Gateways aus iot_device."""
    rest = rest_from_env()
    client = IotDeviceClient(apikey=rest["apikey"], base_url=rest["base_url"])
    return [str(_value(d, "address")) for d in client.fetch_all_shelly_devices()
            if str(_value(d, "id") or "").startswith(GATEWAY_PREFIX)
            and _value(d, "status_id") != STATUS_IGNORED and _value(d, "address")]


def fetch_components(address: str, timeout: float) -> list:
    """Alle dynamischen Komponenten eines Gateways (GetComponents liefert seitenweise)."""
    components, offset = [], 0
    while True:
        response = requests.get(f"http://{address}/rpc/Shelly.GetComponents",
                                params={"dynamic_only": "true", "offset": offset},
                                timeout=timeout)
        response.raise_for_status()
        page = response.json()
        batch = page.get("components") or []
        components.extend(batch)
        offset += len(batch)
        if not batch or offset >= page.get("total", 0):
            return components


def gateway_id(address: str, timeout: float) -> str:
    """Geräte-ID des Gateways laut /shelly, z.B. shellyblugwg3-34cdb078cafc."""
    response = requests.get(f"http://{address}/shelly", timeout=timeout)
    response.raise_for_status()
    return response.json()["id"]


def main() -> int:
    settings = settings_from_env()
    metrics = settings.get("metrics") or DEFAULT_METRICS
    max_age = float(settings.get("max_age_minutes", 30)) * 60
    namespace = settings.get("namespace", "shelly.blutrv")
    timeout = settings.get("timeout", 5)

    unknown = [m for m in metrics if m not in METRIC_SUFFIX]
    if unknown:
        log(f"Fehler: unbekannte Kennzahl(en) {unknown}, möglich: {list(METRIC_SUFFIX)}")
        return 1

    gateways = settings.get("gateways") or []
    if not gateways:
        try:
            gateways = gateways_from_iot_device()
        except (RuntimeError, requests.RequestException) as e:
            log(f"Fehler: Gateways konnten nicht aus iot_device gelesen werden: {e}")
            return 1
    if not gateways:
        log("Fehler: keine BLU Gateways gefunden")
        return 1

    errors = 0
    output = []
    summary = []  # Kurzmeldung fuer den Runner, z.B. "200 19.8/19.3, 201 19.6/18.0"
    now = time.time()
    for address in gateways:
        try:
            gw_id = gateway_id(address, timeout)
            components = fetch_components(address, timeout)
        except (requests.RequestException, ValueError, KeyError) as e:
            errors += 1
            log(f"{address}: nicht abfragbar ({e})")
            continue

        trvs = [c for c in components if str(c.get("key", "")).startswith("blutrv:")]
        log(f"{gw_id} ({address}): {len(trvs)} Thermostat(e)")
        for trv in trvs:
            status = trv.get("status") or {}
            trv_id = status.get("id", trv["key"].split(":", 1)[1])
            label = f"{gw_id} blutrv:{trv_id}"
            if not status.get("connected", True):
                errors += 1
                log(f"  {label}: nicht verbunden, übersprungen")
                continue
            updated = status.get("last_updated_ts")
            if max_age and updated and now - updated > max_age:
                errors += 1
                log(f"  {label}: letzter Stand vor {(now - updated) / 60:.0f} min, übersprungen")
                continue

            values = []
            for metric in metrics:
                value = status.get(metric)
                if not isinstance(value, (int, float)):
                    log(f"  {label}: {metric} fehlt ({value!r})")
                    continue
                values.append(f"{metric} {value}")
                output.append({"id": f"trv_{gw_id}_{trv_id}_{METRIC_SUFFIX[metric]}",
                               "value": value, "namespace": namespace})
            log(f"  {label}: {', '.join(values) or 'keine Werte'}")
            if "current_C" in status and "target_C" in status:
                summary.append(f"{trv_id} {status['current_C']}/{status['target_C']} °C")

    if not output:
        log("Fehler: keine Messwerte gefunden")
        return 1
    write_output(output, "Ist/Soll: " + ", ".join(summary) if summary else f"{len(output)} Werte")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
