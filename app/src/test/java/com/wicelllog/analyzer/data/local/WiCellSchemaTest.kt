package com.wicelllog.analyzer.data.local

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.sql.DriverManager

/**
 * Verifies the Room-exported v1 SQLite schema JSON (`app/schemas/.../1.json`)
 * actually executes cleanly against a real SQLite engine with all tables and indices.
 */
class WiCellSchemaTest {

    @Test
    fun roomExportedV1SchemaExecutesCleanlyInRealSqlite() {
        val schemaFile = File("schemas/com.wicelllog.analyzer.data.local.WiCellDatabase/1.json")
        assertTrue("Room schema 1.json must be exported at ${schemaFile.absolutePath}", schemaFile.exists())
        val json = schemaFile.readText()

        // Extract every CREATE TABLE / CREATE INDEX statement from Room's schema JSON
        val tableCreateRegex = Regex(""""createSql"\s*:\s*"([^"]+)"""")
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
                // Parse entity blocks (Room outputs pretty-printed JSON) and execute CREATE TABLE + CREATE INDEX statements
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
                assertTrue("Expected at least 10 DDL statements (6 tables + 5 indices), got $executedCount", executedCount >= 10)

                // Smoke-test real INSERT + SELECT on cell_towers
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
}
