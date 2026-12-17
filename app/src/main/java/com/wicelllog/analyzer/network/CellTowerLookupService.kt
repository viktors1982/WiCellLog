package com.wicelllog.analyzer.network

import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.TowerObservationEntity
import com.wicelllog.analyzer.data.local.WiCellDao
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.SignalGeoObservation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.GZIPInputStream

/**
 * 4-Tier Cell Tower Location Engine:
 * 1. Local Room cache & offline imported OpenCelliD CSV database
 * 2. BeaconDB keyless public geolocation API (https://api.beacondb.net/v1/geolocate)
 * 3. Optional OpenCelliD REST API (when user supplies a free API key)
 * 4. On-device RF Weighted Signal Centroid + Timing Advance estimation
 */
class CellTowerLookupService(private val dao: WiCellDao) {

    // Per-cell negative-cache cooldown so unresolved towers do not hammer BeaconDB / OpenCelliD every 3s
    private val failedOnlineLookupAtMs = ConcurrentHashMap<String, Long>()

    companion object {
        private const val ONLINE_RETRY_COOLDOWN_MS = 5 * 60_000L
    }

    suspend fun recordObservation(cell: CellTowerSnapshot, geo: DeviceGeoPoint?) {
        if (geo == null || cell.ci <= 0L || cell.mcc <= 0) return
        if (geo.accuracyMeters > 150f) return
        withContext(Dispatchers.IO) {
            dao.insertTowerObservation(
                TowerObservationEntity(
                    towerKey = cell.towerKey,
                    latitude = geo.latitude,
                    longitude = geo.longitude,
                    signalDbm = cell.primarySignalDbm,
                    timingAdvance = cell.timingAdvance,
                    timestampMs = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun resolveTowerLocation(
        cell: CellTowerSnapshot,
        allowBeaconDb: Boolean,
        openCellIdApiKey: String,
        forceRefreshOnline: Boolean = false
    ): CellTowerLocation? = withContext(Dispatchers.IO) {
        if (cell.ci <= 0L || cell.mcc <= 0) return@withContext null

        // Tier 1: Local Room cache / imported OpenCelliD CSV
        val cached = dao.findTower(cell.mcc, cell.mnc, cell.tacOrLac, cell.ci)
            ?: dao.findTowerByKey(cell.towerKey)
        if (cached != null && !forceRefreshOnline && cached.source != CellLookupSource.RF_ESTIMATED.name) {
            return@withContext cached.toDomain()
        }

        // Tier 2 & 3: Online lookups (skipped during 5-minute negative-cache cooldown unless manually forced)
        val now = System.currentTimeMillis()
        val lastFail = failedOnlineLookupAtMs[cell.towerKey]
        val canQueryOnline = forceRefreshOnline || lastFail == null || (now - lastFail) >= ONLINE_RETRY_COOLDOWN_MS

        if (canQueryOnline && (allowBeaconDb || openCellIdApiKey.isNotBlank())) {
            // Tier 2: BeaconDB keyless API (privacy-friendly successor to Mozilla Location Services)
            if (allowBeaconDb) {
                val beaconResult = queryBeaconDb(cell)
                if (beaconResult != null) {
                    failedOnlineLookupAtMs.remove(cell.towerKey)
                    dao.upsertTower(beaconResult.toEntity())
                    return@withContext beaconResult
                }
            }

            // Tier 3: Optional OpenCelliD API if key provided
            if (openCellIdApiKey.isNotBlank()) {
                val ocidResult = queryOpenCellIdApi(cell, openCellIdApiKey)
                if (ocidResult != null) {
                    failedOnlineLookupAtMs.remove(cell.towerKey)
                    dao.upsertTower(ocidResult.toEntity())
                    return@withContext ocidResult
                }
            }

            failedOnlineLookupAtMs[cell.towerKey] = now
        }

        // Tier 4: On-Device RF Signal-Weighted Triangulation from collected GPS observations
        val observations = dao.getObservationsForTower(cell.towerKey)
        if (observations.isNotEmpty()) {
            val estimated = CellTowerTriangulator.estimateTowerLocationFromObservations(
                towerKey = cell.towerKey,
                radio = radioCode(cell.generation),
                mcc = cell.mcc,
                mnc = cell.mnc,
                lacOrTac = cell.tacOrLac,
                cellId = cell.ci,
                observations = observations.map {
                    SignalGeoObservation(
                        latitude = it.latitude,
                        longitude = it.longitude,
                        signalDbm = it.signalDbm,
                        timingAdvance = it.timingAdvance
                    )
                }
            )
            if (estimated != null) {
                dao.upsertTower(estimated.toEntity())
                return@withContext estimated
            }
        }

        cached?.toDomain()
    }

    /**
     * Streams an OpenCelliD CSV or gzipped `.csv.gz` file (country dump or area export)
     * into local Room DB in batches. Returns count of successfully imported tower records.
     */
    suspend fun importOpenCellIdCsv(
        inputStream: InputStream,
        filterMcc: Int? = null,
        maxRecords: Int = 100_000
    ): Int = withContext(Dispatchers.IO) {
        var imported = 0
        val batch = ArrayList<CellTowerEntity>(500)
        val buffered = BufferedInputStream(inputStream)
        buffered.mark(2)
        val b0 = buffered.read()
        val b1 = buffered.read()
        buffered.reset()
        val effectiveStream: InputStream = if (b0 == 0x1F && b1 == 0x8B) {
            GZIPInputStream(buffered)
        } else {
            buffered
        }
        BufferedReader(InputStreamReader(effectiveStream, Charsets.UTF_8)).use { reader ->
            while (imported < maxRecords) {
                val line = reader.readLine() ?: break
                val parsed = CellTowerTriangulator.parseOpenCellIdCsvLine(line) ?: continue
                if (filterMcc != null && parsed.mcc != filterMcc) continue
                batch += parsed.toEntity()
                imported++
                if (batch.size >= 500) {
                    dao.upsertTowers(batch.toList())
                    batch.clear()
                }
            }
            if (batch.isNotEmpty()) {
                dao.upsertTowers(batch)
                batch.clear()
            }
        }
        imported
    }

    private fun queryBeaconDb(cell: CellTowerSnapshot): CellTowerLocation? {
        val body = CellTowerTriangulator.buildBeaconDbRequestJson(cell) ?: return null
        return runCatching {
            val conn = (URL("https://api.beacondb.net/v1/geolocate").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5_000
                readTimeout = 5_000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("User-Agent", "WiCellLog/1.0 (Android RF Analyzer)")
            }
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return null
            }
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            val (lat, lon, acc) = CellTowerTriangulator.parseBeaconDbResponse(text) ?: return null
            CellTowerLocation(
                towerKey = cell.towerKey,
                radio = radioCode(cell.generation),
                mcc = cell.mcc,
                mnc = cell.mnc,
                lacOrTac = cell.tacOrLac,
                cellId = cell.ci,
                latitude = lat,
                longitude = lon,
                rangeMeters = acc,
                source = CellLookupSource.BEACONDB,
                sampleCount = 1
            )
        }.getOrNull()
    }

    private fun queryOpenCellIdApi(cell: CellTowerSnapshot, apiKey: String): CellTowerLocation? {
        val radio = radioCode(cell.generation)
        val urlStr =
            "https://opencellid.org/cell/get?key=$apiKey&mcc=${cell.mcc}&mnc=${cell.mnc}&lac=${cell.tacOrLac}&cellid=${cell.ci}&radio=$radio&format=json"
        return runCatching {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5_000
                readTimeout = 5_000
                setRequestProperty("User-Agent", "WiCellLog/1.0")
            }
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return null
            }
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            val (lat, lon, range) = CellTowerTriangulator.parseOpenCellIdJsonResponse(text) ?: return null
            CellTowerLocation(
                towerKey = cell.towerKey,
                radio = radio,
                mcc = cell.mcc,
                mnc = cell.mnc,
                lacOrTac = cell.tacOrLac,
                cellId = cell.ci,
                latitude = lat,
                longitude = lon,
                rangeMeters = range,
                source = CellLookupSource.OPENCELLID_API,
                sampleCount = 1
            )
        }.getOrNull()
    }

    private fun radioCode(gen: CellGeneration): String = when (gen) {
        CellGeneration.GSM_2G -> "GSM"
        CellGeneration.WCDMA_3G -> "UMTS"
        // 5G NSA serving cell identity (ECI + TAC) comes from the LTE anchor cell
        CellGeneration.LTE_4G, CellGeneration.NR_5G_NSA -> "LTE"
        CellGeneration.NR_5G_SA -> "NR"
        CellGeneration.UNKNOWN -> "LTE"
    }

    private fun CellTowerEntity.toDomain(): CellTowerLocation = CellTowerLocation(
        towerKey = towerKey,
        radio = radio,
        mcc = mcc,
        mnc = mnc,
        lacOrTac = lacOrTac,
        cellId = cellId,
        latitude = latitude,
        longitude = longitude,
        rangeMeters = rangeMeters,
        source = runCatching { CellLookupSource.valueOf(source) }.getOrDefault(CellLookupSource.LOCAL_CACHE),
        sampleCount = sampleCount,
        updatedAtMs = updatedAtMs
    )

    private fun CellTowerLocation.toEntity(): CellTowerEntity = CellTowerEntity(
        towerKey = towerKey,
        radio = radio,
        mcc = mcc,
        mnc = mnc,
        lacOrTac = lacOrTac,
        cellId = cellId,
        latitude = latitude,
        longitude = longitude,
        rangeMeters = rangeMeters,
        source = source.name,
        sampleCount = sampleCount,
        updatedAtMs = updatedAtMs
    )
}
