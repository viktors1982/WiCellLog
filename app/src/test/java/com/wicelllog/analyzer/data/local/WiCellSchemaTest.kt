package com.wicelllog.analyzer.data.local

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.sql.DriverManager

/**
 * Verifies the Room-exported v1 and v2 SQLite schema JSONs (`1.json`, `2.json`) and
 * `MIGRATION_1_2` execute cleanly against a real SQLite engine with matching schemas.
 */
class WiCellSchemaTest {

    private fun executeRoomSchemaJson(schemaFile: File, stmt: java.sql.Statement): Int {
        val json = schemaFile.readText()
        val tableCreateRegex = Regex(""""createSql"\s*:\s*"([^"]+)"""")
        val entityBlocks = json.split(Regex(""""tableName"\s*:\s*"""")).drop(1)
        var executedCount = 0
        for (block in entityBlocks) {
            val tName = block.removePrefix("\"").substringBefore("\"")
            val sqlMatches = tableCreateRegex.findAll(block).toList()
            for (m in sqlMatches) {
                val sql = m.groupValues[1]
                    .replace("\${TABLE_NAME}", tName)
                    .replace("\\\"", "\"")
                stmt.execute(sql)
                executedCount++
            }
        }
        return executedCount
    }

    @Test
    fun roomExportedV1SchemaExecutesCleanlyInRealSqlite() {
        val schemaFile = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/1.json")
        assertTrue("Room schema 1.json must be exported at ${schemaFile.absolutePath}", schemaFile.exists())
        val json = schemaFile.readText()

        val tableNameRegex = Regex(""""tableName"\s*:\s*"([^"]+)"""")
        val tableNames = tableNameRegex.findAll(json).map { it.groupValues[1] }.toList()
        assertTrue(tableNames.contains("rf_samples"))
        assertTrue(tableNames.contains("log_sessions"))
        assertTrue(tableNames.contains("cell_towers"))
        assertTrue(tableNames.contains("tower_observations"))
        assertTrue(tableNames.contains("rf_events"))
        assertTrue(tableNames.contains("wol_targets"))

        DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                val executedCount = executeRoomSchemaJson(schemaFile, stmt)
                assertTrue("Expected at least 10 DDL statements (6 tables + 5 indices), got $executedCount", executedCount >= 10)

                stmt.execute(
                    """INSERT INTO cell_towers (towerKey, radio, mcc, mnc, lacOrTac, cellId, latitude, longitude, rangeMeters, source, sampleCount, updatedAtMs)
                       VALUES ('4G LTE:247:1:1024:3160323', 'LTE', 247, 1, 1024, 3160323, 56.9496, 24.1052, 1000, 'BEACONDB', 1, 1750000000000)"""
                )
                val rs = stmt.executeQuery("SELECT COUNT(*) FROM cell_towers WHERE mcc = 247 AND cellId = 3160323")
                assertTrue(rs.next())
                assertTrue(rs.getInt(1) == 1)
            }
        }
    }

    @Test
    fun roomExportedV2SchemaAndMigration1To2MatchInRealSqlite() {
        val v1File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/1.json")
        val v2File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/2.json")
        assertTrue("Room schema 2.json must be exported at ${v2File.absolutePath}", v2File.exists())

        fun snapshotSchema(conn: java.sql.Connection): Map<String, String> {
            val map = sortedMapOf<String, String>()
            conn.createStatement().use { stmt ->
                val rs = stmt.executeQuery("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type, name")
                while (rs.next()) {
                    map["${rs.getString(1)}:${rs.getString(2)}"] = rs.getString(3)
                        .replace("IF NOT EXISTS ", "")
                        .replace("`", "")
                        .replace(Regex("\\s+"), " ")
                        .trim()
                }
            }
            return map
        }

        // 1. Fresh v2 DB from 2.json
        val freshV2Schema = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                val count = executeRoomSchemaJson(v2File, stmt)
                assertTrue("Expected >= 13 DDL statements in v2 schema, got $count", count >= 13)
            }
            snapshotSchema(conn)
        }

        // 2. Upgraded v1 DB + MIGRATION_1_2_STATEMENTS (preserving existing v1 rows)
        val migratedSchema = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                executeRoomSchemaJson(v1File, stmt)
                stmt.execute(
                    """INSERT INTO wol_targets (macAddress, name, broadcastIp, port, lastSentMs)
                       VALUES ('AA:BB:CC:DD:EE:FF', 'NAS', '255.255.255.255', 9, 1750000000000)"""
                )
                WiCellDatabase.MIGRATION_1_2_STATEMENTS.forEach { stmt.execute(it) }

                // Smoke-test INSERT into new v2 tables + verify v1 data preserved
                stmt.execute(
                    """INSERT INTO known_lan_devices (deviceKey, ipAddress, macAddress, hostname, vendor, deviceType, customName, isTrusted, firstSeenMs, lastSeenMs, seenCount)
                       VALUES ('IP:192.168.1.1', '192.168.1.1', '', 'router.lan', 'MikroTik', 'Router / Gateway', 'Main Router', 1, 1750000000000, 1750000000000, 1)"""
                )
                stmt.execute(
                    """INSERT INTO watched_hosts (host, label, port, lastUp, lastRttMs, lastCheckedMs, totalChecks, upChecks, consecutiveFailures)
                       VALUES ('1.1.1.1', 'Cloudflare', 0, 1, 12.5, 1750000000000, 1, 1, 0)"""
                )
                val rsWol = stmt.executeQuery("SELECT COUNT(*) FROM wol_targets")
                assertTrue(rsWol.next() && rsWol.getInt(1) == 1)
                val rsLan = stmt.executeQuery("SELECT COUNT(*) FROM known_lan_devices WHERE isTrusted = 1")
                assertTrue(rsLan.next() && rsLan.getInt(1) == 1)
                val rsWatch = stmt.executeQuery("SELECT COUNT(*) FROM watched_hosts WHERE lastUp = 1")
                assertTrue(rsWatch.next() && rsWatch.getInt(1) == 1)
            }
            snapshotSchema(conn)
        }

        assertEquals("MIGRATION_1_2 schema must match exported v2 schema exactly", freshV2Schema, migratedSchema)
    }
}
