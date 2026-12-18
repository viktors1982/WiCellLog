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

    @Test
    fun roomExportedV3SchemaAndMigration2To3MatchInRealSqlite() {
        val v1File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/1.json")
        val v2File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/2.json")
        val v3File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/3.json")
        assertTrue("Room schema 3.json must be exported at ${v3File.absolutePath}", v3File.exists())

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

        // 1. Fresh v3 DB from 3.json
        val freshV3Schema = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                val count = executeRoomSchemaJson(v3File, stmt)
                assertTrue("Expected >= 15 DDL statements in v3 schema, got $count", count >= 15)
            }
            snapshotSchema(conn)
        }

        // 2. Upgraded v2 DB + MIGRATION_2_3_STATEMENTS (preserving v2 rows)
        val migratedFromV2 = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                executeRoomSchemaJson(v2File, stmt)
                stmt.execute(
                    """INSERT INTO watched_hosts (host, label, port, lastUp, lastRttMs, lastCheckedMs, totalChecks, upChecks, consecutiveFailures)
                       VALUES ('1.1.1.1', 'Cloudflare', 0, 1, 11.2, 1750000000000, 3, 3, 0)"""
                )
                WiCellDatabase.MIGRATION_2_3_STATEMENTS.forEach { stmt.execute(it) }
                stmt.execute(
                    """INSERT INTO network_snapshots (label, timestampMs, wifiSsid, wifiBand, wifiChannel, wifiRssiDbm, wifiLinkMbps, cellGen, cellBand, cellRsrpDbm, cellSinrDb, pingAvgMs, pingJitterMs, pingLossPct, downloadMbps, uploadMbps, bufferbloatGrade, overallScore)
                       VALUES ('After Ch149', 1750000000000, 'Home5G', '5 GHz', 149, -54, 866, '5G SA', 'n78', -86, 18, 12.4, 1.8, 0.0, 420.5, 95.0, 'A+', 94)"""
                )
                val rsWatch = stmt.executeQuery("SELECT COUNT(*) FROM watched_hosts")
                assertTrue(rsWatch.next() && rsWatch.getInt(1) == 1)
                val rsSnap = stmt.executeQuery("SELECT COUNT(*) FROM network_snapshots WHERE overallScore = 94")
                assertTrue(rsSnap.next() && rsSnap.getInt(1) == 1)
            }
            snapshotSchema(conn)
        }

        // 3. Full v1 -> v2 -> v3 chained migration
        val migratedFromV1 = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                executeRoomSchemaJson(v1File, stmt)
                WiCellDatabase.MIGRATION_1_2_STATEMENTS.forEach { stmt.execute(it) }
                WiCellDatabase.MIGRATION_2_3_STATEMENTS.forEach { stmt.execute(it) }
            }
            snapshotSchema(conn)
        }

        assertEquals("MIGRATION_2_3 schema must match exported v3 schema exactly", freshV3Schema, migratedFromV2)
        assertEquals("Chained v1->v2->v3 schema must match exported v3 schema exactly", freshV3Schema, migratedFromV1)
    }

    @Test
    fun roomExportedV4SchemaAndMigration3To4MatchInRealSqlite() {
        val v1File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/1.json")
        val v3File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/3.json")
        val v4File = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/4.json")
        assertTrue("Room schema 4.json must be exported at ${v4File.absolutePath}", v4File.exists())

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

        // 1. Fresh v4 DB from 4.json
        val freshV4Schema = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                val count = executeRoomSchemaJson(v4File, stmt)
                assertTrue("Expected >= 18 DDL statements in v4 schema, got $count", count >= 18)
            }
            snapshotSchema(conn)
        }

        // 2. Upgraded v3 DB + MIGRATION_3_4_STATEMENTS (preserving v3 rows)
        val migratedFromV3 = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                executeRoomSchemaJson(v3File, stmt)
                stmt.execute(
                    """INSERT INTO network_snapshots (label, timestampMs, wifiSsid, wifiBand, wifiChannel, wifiRssiDbm, wifiLinkMbps, cellGen, cellBand, cellRsrpDbm, cellSinrDb, pingAvgMs, pingJitterMs, pingLossPct, downloadMbps, uploadMbps, bufferbloatGrade, overallScore)
                       VALUES ('Baseline', 1750000000000, 'Home5G', '5 GHz', 36, -58, 866, '5G SA', 'n78', -88, 16, 14.0, 2.0, 0.0, 350.0, 80.0, 'A', 90)"""
                )
                WiCellDatabase.MIGRATION_3_4_STATEMENTS.forEach { stmt.execute(it) }
                stmt.execute(
                    """INSERT INTO security_audit_history (timestampMs, category, targetLabel, score, grade, criticalCount, summary)
                       VALUES (1750000000000, 'PUBLIC_WIFI_MITM', 'Home5G', 96, 'A+', 0, 'SAFE')"""
                )
                stmt.execute(
                    """INSERT INTO gateway_baselines (ssidKey, gatewayIp, bssid, vendor, tlsFingerprint, baselineRttMs, firstSeenMs, updatedAtMs)
                       VALUES ('Home5G|192.168.1.1', '192.168.1.1', 'AA:BB:CC:DD:EE:01', 'MikroTik', 'AB:CD', 2.4, 1750000000000, 1750000000000)"""
                )
                val rsSnap = stmt.executeQuery("SELECT COUNT(*) FROM network_snapshots")
                assertTrue(rsSnap.next() && rsSnap.getInt(1) == 1)
                val rsAudit = stmt.executeQuery("SELECT COUNT(*) FROM security_audit_history WHERE score = 96")
                assertTrue(rsAudit.next() && rsAudit.getInt(1) == 1)
                val rsGw = stmt.executeQuery("SELECT COUNT(*) FROM gateway_baselines WHERE vendor = 'MikroTik'")
                assertTrue(rsGw.next() && rsGw.getInt(1) == 1)
            }
            snapshotSchema(conn)
        }

        // 3. Full v1 -> v2 -> v3 -> v4 chained migration
        val migratedFromV1 = DriverManager.getConnection("jdbc:sqlite::memory:").use { conn ->
            conn.createStatement().use { stmt ->
                executeRoomSchemaJson(v1File, stmt)
                WiCellDatabase.MIGRATION_1_2_STATEMENTS.forEach { stmt.execute(it) }
                WiCellDatabase.MIGRATION_2_3_STATEMENTS.forEach { stmt.execute(it) }
                WiCellDatabase.MIGRATION_3_4_STATEMENTS.forEach { stmt.execute(it) }
            }
            snapshotSchema(conn)
        }

        assertEquals("MIGRATION_3_4 schema must match exported v4 schema exactly", freshV4Schema, migratedFromV3)
        assertEquals("Chained v1->v2->v3->v4 schema must match exported v4 schema exactly", freshV4Schema, migratedFromV1)
    }
}
