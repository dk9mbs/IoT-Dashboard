-- Einrichtung des Agenten energy_export (einmalig)
--
-- 1. REST-Datenbank (tuxlog): Unique-Index auf iot_sensor_data.sys_row_id
--      SHOW INDEX FROM iot_sensor_data WHERE Column_name = 'sys_row_id';
--      -- falls nicht vorhanden:
--      ALTER TABLE iot_sensor_data ADD UNIQUE INDEX ux_sys_row_id (sys_row_id);
--
-- 2. Diese Datei in der Datenbank "iobroker" ausführen (Merktabelle, View).
--    ts_number und datapoints werden nicht verändert.
--
-- 3. namespace_uuid einmalig erzeugen und NIE ändern:
--      python3 -c "import uuid; print(uuid.uuid4())"
--
-- 4. Agent in iot_agent / iot_agent_config eintragen (Ausgabetyp 1, settings
--    siehe settings.json.skelet), dann testen:
--      python3 agents/run_agents.py --run energy_export --dry-run
--
-- 5. Je Datenpunktname (sensor_id) eine Zeile in iot_sensor und
--    iot_sensor_routing (status_id 10), sonst landen die Werte bei keinem Sensor.
--
-- Zeitzone des MariaDB-Servers nicht ändern (hour_start/record_key hängen
-- daran):  SELECT @@global.time_zone, @@system_time_zone;

CREATE TABLE IF NOT EXISTS export_transfer_log (
    export_name       VARCHAR(50)     NOT NULL,                 -- 'energy_hourly'
    record_key        VARCHAR(64)     NOT NULL,                 -- aus der View
    sys_row_id        CHAR(36)        NOT NULL,                 -- übertragene UUIDv5
    datapoint_id      INT             NOT NULL,
    hour_start        DATETIME        NOT NULL,
    consumption_kwh   DECIMAL(18,6)   NOT NULL,                 -- übertragener Wert
    transfer_status   ENUM('created','already_exists') NOT NULL,
    target_id         INT             NULL,                     -- inserted_id der REST-API (nur bei 'created')
    transferred_on    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (export_name, record_key),
    UNIQUE KEY ux_sys_row_id (sys_row_id)
) ENGINE=InnoDB;

CREATE OR REPLACE VIEW v_export_energy_consumption AS
SELECT
    CONCAT(c.datapoint_id, '_', DATE_FORMAT(c.measured_at, '%Y%m%d%H'))   AS record_key,
    c.datapoint_id,
    c.datapoint_name,
    CAST(DATE_FORMAT(c.measured_at, '%Y-%m-%d %H:00:00') AS DATETIME)     AS hour_start,
    ROUND(SUM(c.consumption_wh) / 1000, 6)                                AS consumption_kwh,
    COUNT(*)                                                              AS reading_count
FROM (
    SELECT
        t.id                                            AS datapoint_id,
        d.name                                          AS datapoint_name,
        FROM_UNIXTIME(t.ts / 1000)                      AS measured_at,
        CASE
            -- first record of a datapoint: no predecessor
            WHEN LAG(t.val) OVER w IS NULL
                THEN 0
            -- significant drop (below 50 %): meter restarted at 0
            WHEN t.val < LAG(t.val) OVER w * 0.5
                THEN t.val
            -- minor drop: measurement glitch, no consumption
            WHEN t.val < LAG(t.val) OVER w
                THEN 0
            -- normal case: difference to previous reading
            ELSE t.val - LAG(t.val) OVER w
        END                                             AS consumption_wh
    FROM ts_number t
    INNER JOIN datapoints d ON d.id = t.id
    WHERE t.val IS NOT NULL
    WINDOW w AS (PARTITION BY t.id ORDER BY t.ts)
) c
GROUP BY
    c.datapoint_id,
    c.datapoint_name,
    DATE_FORMAT(c.measured_at, '%Y-%m-%d %H:00:00');
