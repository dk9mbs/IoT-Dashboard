# Spezifikation: MariaDB-Verfügbarkeitsprüfung (Agent `mariadb_check`)

14. Nov. 2026 · @Markus · umgesetzt in `agents/mariadb_check/`

## Ziel und Zweck

Ein Python-Skript prüft, ob der MariaDB-Server erreichbar ist und Anfragen
beantwortet. Das Ergebnis wird als kurze Textmeldung und als Exit-Code
ausgegeben, damit der aufrufende Runner es auswerten kann.

## Geltungsbereich und Abgrenzung

Geprüft wird genau eine MariaDB-Instanz pro Aufruf.

Im Umfang:

- Erreichbarkeit des TCP-Ports
- Erfolgreiche Anmeldung mit einem Monitoring-Benutzer
- Ausführung einer einfachen Testabfrage

Nicht im Umfang:

- Performance- oder Lastmessung
- Prüfung von Replikation oder Galera-Cluster
- Automatischer Neustart des Dienstes
- Zeitplanung, Aufruf, Schreiben per REST und Versand von Benachrichtigungen
  (übernehmen der Runner und der Agent `notify`)

## Funktionale Anforderungen

Die Prüfung läuft in drei Stufen nacheinander. Schlägt eine Stufe fehl, bricht
das Skript ab und meldet diese Stufe als Ursache.

1. **Port-Prüfung:** TCP-Verbindung zu Host und Port aufbauen.
   Fehler = Server nicht erreichbar.
2. **Login:** Mit dem konfigurierten Monitoring-Benutzer anmelden.
   Fehler = Server läuft, aber Anmeldung abgelehnt oder Protokollfehler.
3. **Testabfrage:** `SELECT VERSION()` ausführen und das Ergebnis lesen.
   Fehler = Server antwortet nicht korrekt.

Bei Erfolg gibt das Skript die Serverversion und die gemessene Antwortzeit in
Millisekunden aus.

Das Skript läuft auf einem separaten Prüfserver, nicht auf dem
Datenbankserver. Eine Abfrage des systemd-Status entfällt deshalb; die Prüfung
erfolgt ausschließlich über das Netzwerk.

## Konfiguration und Zugangsdaten

Das Skript ist ein Agent des bestehenden Runners (`agents/run_agents.py`).
Der Runner übergibt die Einstellungen als JSON in der Umgebungsvariable
`IOT_AGENT_SETTINGS`; gepflegt werden sie zentral im Feld `settings` von
`iot_agent_config`. Kommandozeilenargumente, eigene Umgebungsvariablen oder
`~/.my.cnf` wertet der Agent nicht aus.

| Schlüssel   | Standardwert  | Pflicht | Beschreibung |
|-------------|---------------|---------|--------------|
| `host`      | –             | ja      | Hostname oder IP des Datenbankservers |
| `port`      | `3306`        | nein    | TCP-Port |
| `user`      | `monitor`     | nein    | Monitoring-Benutzer ohne Rechte |
| `password`  | –             | ja      | Steht nur in `iot_agent_config.settings`; der Runner speichert seine Kopie mit Rechten 600 |
| `timeout`   | `3`           | nein    | Sekunden je Prüfstufe |
| `tls`       | `true`        | nein    | TLS-Verbindung zur Datenbank |
| `tls_ca`    | leer          | nein    | *Ergänzung:* CA-Datei; gesetzt = Zertifikat und Hostname prüfen, leer = verschlüsselt ohne Zertifikatsprüfung |
| `name`      | Wert von `host` | nein  | Kurzname für Meldungen und Sensor-IDs |
| `namespace` | `mariadb`     | nein    | `sensor_namespace` der Messwerte |

Vorlage: `agents/mariadb_check/settings.json.skelet`.

### Aufbau des Agenten

| Datei | Zweck |
|---|---|
| `agents/mariadb_check/run.sh` | startet das Python des Runners (`IOT_PYTHON`), sonst das gemeinsame `.venv` |
| `agents/mariadb_check/mariadb_check.py` | die Prüfung, nutzt `dk9mbs_iot.agent` (`settings_from_env`, `log`, `write_output`) |
| `agents/mariadb_check/requirements.txt` | PyMySQL (≥ 1.1) |
| `agents/mariadb_check/settings.json.skelet` | Vorlage für die Einstellungen |
| `agents/mariadb_check/state.json` | Zustand für Benachrichtigungen, wird automatisch geschrieben, nicht eingecheckt |

### Registrierung

Ein Datensatz in `iot_agent` mit Ausgabetyp 2 (Add Sensor Value) und je
Prüfserver ein Datensatz in `iot_agent_config` mit `every_minutes`,
`timeout_seconds`, `enabled` und `settings`. `timeout_seconds` muss über
3 × `timeout` liegen, zum Beispiel 30 s.

```sql
INSERT INTO iot_agent (id, description, output_type_id)
    VALUES ('mariadb_check', 'Verfügbarkeit eines MariaDB-Servers (Port, Login, SELECT VERSION())', 2);

INSERT INTO iot_agent_config (host_id, agent, enabled, every_minutes, timeout_seconds, settings)
    VALUES ('<Prüfserver>', 'mariadb_check', -1, 5, 30,
            '{"host": "192.0.2.10", "password": "CHANGE_ME", "name": "db1"}');
```

Sensoren (je Name, hier `db1`), sonst landen die Werte bei keinem Sensor:

```sql
INSERT INTO iot_sensor (id, alias, description, unit, type_id, watchdog_warning_sec)
    VALUES ('MARIADB_DB1_UP', 'MARIADB_DB1_UP', 'MariaDB db1 erreichbar', '-', <type_id>, 1200),
           ('MARIADB_DB1_RESPONSE_MS', 'MARIADB_DB1_RESPONSE_MS', 'MariaDB db1 Antwortzeit', 'ms', <type_id>, 0);

INSERT INTO iot_sensor_routing (external_sensor_id, internal_sensor_id, description, status_id)
    VALUES ('mariadb_db1_up', 'MARIADB_DB1_UP', 'MariaDB db1 erreichbar', 10),
           ('mariadb_db1_response_ms', 'MARIADB_DB1_RESPONSE_MS', 'MariaDB db1 Antwortzeit', 10);
```

Test auf dem Prüfserver:

```bash
python3 agents/run_agents.py --run mariadb_check --dry-run
```

### Voraussetzungen auf dem Datenbankserver

- MariaDB lauscht auf der Netzwerkschnittstelle (`bind-address` nicht nur `127.0.0.1`)
- Firewall gibt Port 3306 nur für die IP-Adresse des Prüfservers frei
- Benutzer ohne Rechte und nur für die IP des Prüfservers; für
  `SELECT VERSION()` ist kein GRANT nötig:

  ```sql
  CREATE USER 'monitor'@'<IP des Prüfservers>' IDENTIFIED BY '<Passwort>';
  ```

- Für `tls: true` muss der Server TLS anbieten (`SHOW VARIABLES LIKE 'have_ssl'`
  = `YES`); sonst schlägt die Stufe Login mit „SSL is required but the server
  doesn't support it“ fehl.

## Ausgabe, Exit-Codes, Logging

Der Agent gibt auf stdout ausschließlich ein JSON-Objekt im Format des Runners
aus; Log-Meldungen gehen auf stderr und landen im Agenten-Log des Runners.

```json
{"data": [...], "message": "OK – MariaDB 10.11.6, 12 ms", "notify": ["..."]}
```

- `message`: einzeiliges Ergebnis, der Runner schreibt es nach
  `iot_agent_status` (maximal 250 Zeichen)
- `data`: nur numerische Messwerte für `iot_sensor_data` (siehe Messwerte)
- `notify`: Text bei Ausfall bzw. Erholung; der Runner stellt ihn in
  `iot_notification` ein, verschickt wird er vom Agenten `notify`

| Exit-Code | Status  | Bedeutung | Beispiel `message` |
|-----------|---------|-----------|--------------------|
| 0         | OK      | Alle drei Stufen erfolgreich | `OK – MariaDB 10.11.6, 12 ms` |
| 1         | FEHLER  | Port offen, aber Login oder Testabfrage fehlgeschlagen | `FEHLER – Login: (1045) Access denied for user 'monitor'@'…' (using password: YES)` |
| 2         | DOWN    | Port nicht erreichbar | `DOWN – Port: 192.0.2.10:3306 nicht erreichbar ([Errno 111] Connection refused)` |
| 3         | UNKNOWN | Einstellungen fehlen oder sind ungültig | `UNKNOWN – Einstellung 'password' fehlt` |

Der Runner übernimmt den Exit-Code nach `iot_agent_status`. Die Codes 124 bis
127 sind für den Runner reserviert und werden vom Agenten nicht verwendet.

## Messwerte (Ausgabetyp 2)

Jeder Lauf liefert in `data` nur numerische Werte, je Eintrag
`{"id", "value", "namespace"}`. Bei UNKNOWN ist `data` leer.

| Sensor-ID | Wert | Einheit | Bedeutung |
|---|---|---|---|
| `mariadb_<name>_up` | 1 oder 0 | – | 1 = alle drei Stufen erfolgreich, 0 = eine Stufe fehlgeschlagen |
| `mariadb_<name>_response_ms` | Zahl | ms | Zeit vom Aufbau der Datenbankverbindung (Stufe 2) bis zum Ergebnis der Testabfrage; nur bei Erfolg |

`<name>` wird für die Sensor-ID klein geschrieben, alles außer `a-z0-9` wird
zu `_` (`DB-1.example.org` → `mariadb_db_1_example_org_up`). In Meldungen
steht der Name unverändert.

Beide Sensoren müssen vorher in `iot_sensor` angelegt sein und je eine Zeile in
`iot_sensor_routing` haben (`status_id` 10).

## Benachrichtigung (wie beim Agenten watchdog)

Gemeldet wird jedes Ereignis genau einmal beim Auftreten und einmal bei der
Erholung.

- Der letzte Zustand steht je Name in `agents/mariadb_check/state.json`.
  Ohne gespeicherten Zustand gilt die Instanz als OK.
- Wechsel von OK zu Fehler: „MariaDB `<name>` nicht erreichbar: `<Stufe>` – `<Fehler>`“
- Wechsel von Fehler zu OK: „MariaDB `<name>` wieder erreichbar“
- Kein Wechsel (auch Wechsel der fehlerhaften Stufe): kein `notify`, nur
  Messwerte und `message`
- Der Zustand gilt mit der Ausgabe als gemeldet; bei `IOT_DRY_RUN` wird die
  Zustandsdatei nicht geschrieben.

## Nicht-funktionale Anforderungen

- **Laufzeitumgebung:** Prüfserver mit installiertem Runner (Dienst
  `iot-agents`), nicht der Datenbankserver
- **Abhängigkeiten:** PyMySQL und das gemeinsame Paket `dk9mbs_iot`, keine
  C-Bibliotheken
- **Laufzeit:** höchstens 3 × `timeout`, standardmäßig 9 s; muss unter
  `timeout_seconds` des Runners bleiben, sonst bricht der Runner mit Exit 124
  ab. Umsetzung: jede Stufe hat neben den Socket-Timeouts ein hartes Zeitlimit
  (`SIGALRM`), auch wenn der Server Daten nur tröpfchenweise schickt.
- **Sicherheit:** Passwort nur in den Einstellungen, nie im Code, im Log oder
  in `message`
- **Verschlüsselung:** TLS zur Datenbank standardmäßig aktiv und dann
  erzwungen (kein stiller Rückfall auf unverschlüsselt), über `tls: false`
  abschaltbar
- **Nebenwirkungen:** keine Schreibzugriffe auf die Datenbank, keine
  dauerhaften Verbindungen; per REST schreibt nur der Runner
- **Probelauf:** `IOT_DRY_RUN` wird beachtet, ein gespeicherter Zustand wird
  dann nicht verändert

## Akzeptanzkriterien

| Testfall | Vorbedingung | Erwarteter Exit-Code | Erwartete Ausgabe |
|---|---|---|---|
| Server läuft | Dienst aktiv, Zugangsdaten korrekt | 0 | `message` mit Version und Antwortzeit |
| Falsches Passwort | Dienst aktiv, Passwort falsch | 1 | `message` FEHLER, Stufe Login |
| Dienst gestoppt | `systemctl stop mariadb` auf dem DB-Server | 2 | `message` DOWN, Stufe Port, `notify` mit Ausfallmeldung |
| Host nicht erreichbar | Firewall blockiert Port 3306 | 2 | DOWN nach spätestens 3 s |
| Server wieder da | nach einem Ausfall | 0 | `notify` mit Erholungsmeldung |
| Einstellungen fehlen | kein Passwort in `settings` | 3 | `message` UNKNOWN mit Hinweis auf den Schlüssel |
| Ausgabe gültig | alle Fälle oben | – | stdout ist immer gültiges JSON, Runner meldet nie Exit 126 |
| Probelauf | `run_agents.py --run mariadb_check --dry-run` | wie oben | nichts per REST gesendet, Zustand unverändert |

## Offene Punkte (alle entschieden)

- [x] Läuft das Skript lokal oder auf einem anderen Rechner? Auf einem separaten Server.
- [x] Wer ruft das Skript auf? Der Runner, der mehrere Agenten startet und jeden mit seiner Konfiguration versorgt.
- [x] Benachrichtigung bei Ausfall? Übernimmt der bestehende Runner.
- [x] Eine oder mehrere Instanzen pro Aufruf? Eine Instanz.
- [x] Optionale systemd-Prüfung: entfällt, da das Skript nicht auf dem Datenbankserver läuft.
- [x] Wie übergibt der Runner die Konfiguration? Als JSON in `IOT_AGENT_SETTINGS` aus `iot_agent_config.settings`.
- [x] Was wertet der Runner aus? Exit-Code und JSON auf stdout (`message`, `data`, `notify`).
- [x] Ausgabetyp? 2 (Add Sensor Value), nur numerische Werte.
- [x] Wann benachrichtigen? Wie beim watchdog, einmal bei Ausfall und einmal bei Erholung.
- [x] Agentname? `mariadb_check`.
