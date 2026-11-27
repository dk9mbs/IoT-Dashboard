#!/bin/bash
# Liest Soll- und Ist-Temperatur der Shelly BLU TRV ueber die BLU Gateways und
# gibt sie als JSON fuer den Runner aus.
# Einstellungen gibt der Agenten-Runner als Umgebungsvariablen mit.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Python des Runners (IOT_PYTHON), sonst gemeinsames .venv im Repo-Root
PYTHON="${IOT_PYTHON:-$SCRIPT_DIR/../../.venv/bin/python3}"
exec "$PYTHON" "$SCRIPT_DIR/shelly_trv.py" "$@"
