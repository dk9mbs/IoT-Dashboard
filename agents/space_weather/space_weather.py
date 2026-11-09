#!/usr/bin/env python3
"""
Holt die Weltraumwetter-Daten von hamqsl.com (solarxml.php) als Messwerte für
iot_sensor_data.

Ausgabetyp 2 (Add Sensor Value): das Ergebnis geht als JSON {"data": [...]} auf
stdout, der Runner schreibt es nach iot_sensor_data; Log-Meldungen auf stderr.

Sensor-ID je Kennzahl: sw_<element>, z.B. sw_kindex, sw_solarflux.
Die Sensoren brauchen eine Zeile in iot_sensor und iot_sensor_routing.

Nutzung:
    python3 space_weather.py                 Einstellungen vom Agenten-Runner
    python3 space_weather.py 2>/dev/null     nur das JSON-Ergebnis anzeigen

Einstellungen (IOT_AGENT_SETTINGS, siehe settings.json.skelet):
    url         Quelle (Standard https://www.hamqsl.com/solarxml.php)
    metrics     Elemente unter <solardata>, die gesendet werden
    namespace   sensor_namespace der Messwerte (Standard "com.hamqsl.solarxml.php")
    timeout     HTTP-Timeout in Sekunden (Standard 30)
"""

import sys
import xml.etree.ElementTree as ET

import requests

from dk9mbs_iot.agent import log, settings_from_env, write_output  # vom Agenten-Runner

DEFAULT_URL = "https://www.hamqsl.com/solarxml.php"
# xray ("C2.4") ist nicht numerisch und fehlt deshalb in der Standardauswahl
DEFAULT_METRICS = ["kindex", "aindex", "solarflux", "sunspots", "aurora",
                   "solarwind", "magneticfield"]


def to_number(text: str):
    """'21' -> 21, '736.6' -> 736.6; None, wenn nicht numerisch."""
    try:
        number = float(text)
    except (TypeError, ValueError):
        return None
    return int(number) if number.is_integer() and "." not in text else number


def main() -> int:
    settings = settings_from_env()
    url = settings.get("url") or DEFAULT_URL
    metrics = settings.get("metrics") or DEFAULT_METRICS
    namespace = settings.get("namespace", "com.hamqsl.solarxml.php")
    timeout = settings.get("timeout", 30)

    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        solardata = ET.fromstring(response.content).find("solardata")
    except (requests.RequestException, ET.ParseError) as e:
        log(f"Fehler: {url} nicht lesbar ({e})")
        return 1
    if solardata is None:
        log(f"Fehler: kein <solardata> in der Antwort von {url}")
        return 1

    updated = (solardata.findtext("updated") or "").strip()
    log(f"Stand laut Quelle: {updated or 'unbekannt'}")

    errors = 0
    output = []
    summary = []  # Kurzmeldung fuer den Runner, z.B. "K 2, A 21, SFI 128"
    for metric in metrics:
        text = (solardata.findtext(metric) or "").strip()
        value = to_number(text)
        if value is None:
            errors += 1
            log(f"{metric}: kein Zahlenwert ({text!r}), übersprungen")
            continue
        log(f"{metric}: {value}")
        summary.append(f"{metric} {value}")
        output.append({"id": f"sw_{metric}", "value": value, "namespace": namespace})

    if not output:
        log("Fehler: keine Messwerte gefunden")
        return 1
    message = ", ".join(summary) + (f" (Stand {updated})" if updated else "")
    write_output(output, message)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
