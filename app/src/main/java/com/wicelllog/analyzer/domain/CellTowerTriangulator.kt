package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.TowerBearing
import kotlin.math.asin
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

data class SignalGeoObservation(
    val latitude: Double,
    val longitude: Double,
    val signalDbm: Int,
    val timingAdvance: Int? = null
)

/**
 * Pure-Kotlin geospatial & RF math for cell tower location determination:
 * - Haversine distance & true azimuth bearing (0..360° + cardinal)
 * - 3GPP Timing Advance -> physical distance estimation (LTE, GSM, 5G NR)
 * - Multi-observation RF Signal-Weighted Centroid estimation (works 100% offline)
 * - BeaconDB Ichnaea JSON request/response codec (zero org.json dependency for JVM testing)
 * - OpenCelliD bulk & API CSV/JSON parser
 */
object CellTowerTriangulator {

    private const val EARTH_RADIUS_METERS = 6_371_000.0

    fun haversineDistanceMeters(
        lat1: Double,
        lon1: Double,
        lat2: Double,
        lon2: Double
    ): Double {
        val dLat = Math.toRadians(lat2 - lat1)
        val dLon = Math.toRadians(lon2 - lon1)
        val rLat1 = Math.toRadians(lat1)
        val rLat2 = Math.toRadians(lat2)

        val a = sin(dLat / 2.0).pow(2.0) +
            cos(rLat1) * cos(rLat2) * sin(dLon / 2.0).pow(2.0)
        val c = 2.0 * atan2(sqrt(a), sqrt((1.0 - a).coerceAtLeast(0.0)))
        return EARTH_RADIUS_METERS * c
    }

    fun bearingDegrees(
        fromLat: Double,
        fromLon: Double,
        toLat: Double,
        toLon: Double
    ): Double {
        val phi1 = Math.toRadians(fromLat)
        val phi2 = Math.toRadians(toLat)
        val deltaLambda = Math.toRadians(toLon - fromLon)

        val y = sin(deltaLambda) * cos(phi2)
        val x = cos(phi1) * sin(phi2) - sin(phi1) * cos(phi2) * cos(deltaLambda)
        val deg = Math.toDegrees(atan2(y, x))
        return ((deg % 360.0) + 360.0) % 360.0
    }

    fun cardinalFromBearing(bearingDeg: Double): String {
        val dirs = arrayOf("N", "NE", "E", "SE", "S", "SW", "W", "NW")
        val normalized = ((bearingDeg % 360.0) + 360.0) % 360.0
        val index = (((normalized + 22.5) % 360.0) / 45.0).toInt().coerceIn(0, 7)
        return dirs[index]
    }

    fun computeBearing(
        deviceLat: Double,
        deviceLon: Double,
        towerLat: Double,
        towerLon: Double
    ): TowerBearing {
        val dist = haversineDistanceMeters(deviceLat, deviceLon, towerLat, towerLon)
        val deg = bearingDegrees(deviceLat, deviceLon, towerLat, towerLon)
        return TowerBearing(
            distanceMeters = dist,
            bearingDegrees = deg,
            cardinalDirection = cardinalFromBearing(deg)
        )
    }

    /**
     * Computes destination latitude/longitude from ([lat], [lon]) moving [distanceMeters]
     * along true azimuth [bearingDeg] (spherical forward geodesic).
     */
    fun destinationPoint(
        lat: Double,
        lon: Double,
        bearingDeg: Double,
        distanceMeters: Double
    ): Pair<Double, Double> {
        val angularDist = distanceMeters / EARTH_RADIUS_METERS
        val brng = Math.toRadians(((bearingDeg % 360.0) + 360.0) % 360.0)
        val lat1 = Math.toRadians(lat)
        val lon1 = Math.toRadians(lon)

        val lat2 = asin(
            (sin(lat1) * cos(angularDist) + cos(lat1) * sin(angularDist) * cos(brng)).coerceIn(-1.0, 1.0)
        )
        val lon2 = lon1 + atan2(
            sin(brng) * sin(angularDist) * cos(lat1),
            cos(angularDist) - sin(lat1) * sin(lat2)
        )
        val normLon = (((Math.toDegrees(lon2) % 360.0) + 540.0) % 360.0) - 180.0
        return Math.toDegrees(lat2) to normLon
    }

    /**
     * Builds a closed directional Cell Tower Sector Cone polygon (apex at tower + curved beam arc)
     * for visualizing estimated cellular antenna sector coverage on OpenStreetMap.
     */
    fun buildSectorConePolygon(
        towerLat: Double,
        towerLon: Double,
        azimuthDeg: Double,
        radiusMeters: Double,
        beamWidthDeg: Double = 60.0,
        arcSteps: Int = 12
    ): List<Pair<Double, Double>> {
        val clampedRadius = radiusMeters.coerceIn(120.0, 15_000.0)
        val clampedBeam = beamWidthDeg.coerceIn(15.0, 180.0)
        val steps = arcSteps.coerceIn(4, 36)
        val startAngle = azimuthDeg - clampedBeam / 2.0
        val points = ArrayList<Pair<Double, Double>>(steps + 3)
        points += towerLat to towerLon
        for (i in 0..steps) {
            val angle = startAngle + (clampedBeam * i.toDouble() / steps.toDouble())
            points += destinationPoint(towerLat, towerLon, angle, clampedRadius)
        }
        points += towerLat to towerLon
        return points
    }

    /**
     * Estimates standard 3-sector cell panel orientation (`0°`, `120°`, `240°`) from 3GPP Sector ID
     * when live device→tower GPS bearing is not available.
     */
    fun estimateSectorAzimuthFromId(sectorId: Int?): Double {
        if (sectorId == null || sectorId < 0) return 0.0
        val mod = sectorId % 3
        return (mod * 120.0) % 360.0
    }

    /**
     * Converts Timing Advance (TA) into estimated propagation distance in meters:
     * - LTE / 5G NSA LTE anchor (3GPP TS 36.213): 1 TA unit = 16 Ts ≈ 78.12 m (range 0..1282 ≈ 100 km)
     * - GSM (3GPP TS 45.010): 1 TA unit = 1 bit period ≈ 553.85 m (range 0..63 ≈ 35 km)
     * - 5G NR SA (Android API 34+ CellSignalStrengthNr.getTimingAdvanceMicros):
     *   one-way propagation delay in microseconds (µs, range 0..1282); 1 µs ≈ 299.79 m (speed of light)
     */
    fun estimateDistanceFromTimingAdvance(generation: CellGeneration, ta: Int?): Double? {
        if (ta == null || ta < 0 || ta == Int.MAX_VALUE) return null
        return when (generation) {
            CellGeneration.LTE_4G, CellGeneration.NR_5G_NSA -> if (ta <= 1282) (ta + 0.5) * 78.12 else null
            CellGeneration.GSM_2G -> if (ta <= 63) (ta + 0.5) * 553.85 else null
            CellGeneration.NR_5G_SA -> if (ta <= 1282) (ta + 0.5) * 299.792 else null
            else -> null
        }
    }

    /**
     * Estimates a cell tower's coordinates from one or more GPS+RSRP observations
     * using inverse-path-loss exponential signal weighting (linear power in mW).
     * Stronger observations pull the estimated tower position closer to the real site.
     */
    fun estimateTowerLocationFromObservations(
        towerKey: String,
        radio: String,
        mcc: Int,
        mnc: Int,
        lacOrTac: Int,
        cellId: Long,
        observations: List<SignalGeoObservation>
    ): CellTowerLocation? {
        val valid = observations.filter {
            it.latitude in -90.0..90.0 &&
                it.longitude in -180.0..180.0 &&
                !(it.latitude == 0.0 && it.longitude == 0.0)
        }
        if (valid.isEmpty()) return null

        var weightedLat = 0.0
        var weightedLon = 0.0
        var totalWeight = 0.0

        for (obs in valid) {
            // Convert dBm to relative linear RF power weight (exponent clamped for numerical stability)
            val clampedDbm = obs.signalDbm.coerceIn(-140, -40)
            val weight = 10.0.pow((clampedDbm + 140.0) / 15.0)
            weightedLat += obs.latitude * weight
            weightedLon += obs.longitude * weight
            totalWeight += weight
        }

        if (totalWeight <= 0.0) return null
        val estLat = weightedLat / totalWeight
        val estLon = weightedLon / totalWeight

        // Estimate range radius from spread of observations or Timing Advance if available
        val maxSpread = valid.maxOfOrNull {
            haversineDistanceMeters(estLat, estLon, it.latitude, it.longitude)
        } ?: 0.0
        val gen = when (radio.trim().uppercase()) {
            "LTE", "4G LTE", "5G NSA" -> CellGeneration.LTE_4G
            "GSM", "2G" -> CellGeneration.GSM_2G
            "NR", "5G", "5G SA" -> CellGeneration.NR_5G_SA
            else -> CellGeneration.UNKNOWN
        }
        val taEstimate = valid.mapNotNull { estimateDistanceFromTimingAdvance(gen, it.timingAdvance) }
            .minOrNull()
        val rangeMeters = maxOf(
            taEstimate?.toInt() ?: 350,
            maxSpread.toInt().coerceAtLeast(250)
        ).coerceIn(150, 35_000)

        return CellTowerLocation(
            towerKey = towerKey,
            radio = radio,
            mcc = mcc,
            mnc = mnc,
            lacOrTac = lacOrTac,
            cellId = cellId,
            latitude = estLat,
            longitude = estLon,
            rangeMeters = rangeMeters,
            source = CellLookupSource.RF_ESTIMATED,
            sampleCount = valid.size
        )
    }

    /**
     * Builds an Ichnaea / BeaconDB compatible JSON body for `POST https://api.beacondb.net/v1/geolocate`.
     * Note: Android 5G NSA serving cells are reported as LTE anchor cells (28-bit ECI + LTE TAC),
     * so they must be queried with `"radioType":"lte"` while true 5G SA uses `"radioType":"nr"`.
     */
    fun buildBeaconDbRequestJson(cell: CellTowerSnapshot): String? {
        if (cell.mcc <= 0 || cell.mnc < 0 || cell.ci <= 0L) return null
        val radioType = when (cell.generation) {
            CellGeneration.GSM_2G -> "gsm"
            CellGeneration.WCDMA_3G -> "wcdma"
            CellGeneration.LTE_4G, CellGeneration.NR_5G_NSA -> "lte"
            CellGeneration.NR_5G_SA -> "nr"
            CellGeneration.UNKNOWN -> return null
        }
        val lacPart = cell.tacOrLac.takeIf { it > 0 }?.let { ""","locationAreaCode":$it""" } ?: ""
        val signalPart = cell.primarySignalDbm.takeIf { it > -140 }?.let { ""","signalStrength":$it""" } ?: ""
        val pscPart = cell.pciOrPsc.takeIf { it >= 0 }?.let { ""","psc":$it""" } ?: ""
        return """{"cellTowers":[{"radioType":"$radioType","mobileCountryCode":${cell.mcc},"mobileNetworkCode":${cell.mnc}$lacPart,"cellId":${cell.ci}$signalPart$pscPart}],"fallbacks":{"lacf":false,"ipf":false}}"""
    }

    /**
     * Parses BeaconDB / Ichnaea JSON response:
     * `{"location":{"lat":56.9496,"lng":24.1052},"accuracy":450.0}`
     */
    fun parseBeaconDbResponse(json: String): Triple<Double, Double, Int>? {
        val num = """(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"""
        val latMatch = Regex(""""lat"\s*:\s*$num""").find(json) ?: return null
        val lngMatch = Regex(""""lng"\s*:\s*$num""").find(json) ?: return null
        val accMatch = Regex(""""accuracy"\s*:\s*(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)""").find(json)

        val lat = latMatch.groupValues[1].toDoubleOrNull() ?: return null
        val lng = lngMatch.groupValues[1].toDoubleOrNull() ?: return null
        if (!lat.isFinite() || !lng.isFinite() || lat !in -90.0..90.0 || lng !in -180.0..180.0) return null
        if (lat == 0.0 && lng == 0.0) return null
        val acc = accMatch?.groupValues?.get(1)?.toDoubleOrNull()?.toInt()?.coerceIn(50, 50_000) ?: 500
        return Triple(lat, lng, acc)
    }

    /**
     * Parses OpenCelliD `/cell/get?format=json` response:
     * `{"lat":56.9496,"lon":24.1052,"range":1000,"samples":12,...}`
     */
    fun parseOpenCellIdJsonResponse(json: String): Triple<Double, Double, Int>? {
        if (json.contains(""""stat"\s*:\s*"fail"""".toRegex())) return null
        val num = """(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"""
        val latMatch = Regex(""""lat"\s*:\s*"?$num"?""").find(json) ?: return null
        val lonMatch = Regex(""""lon"\s*:\s*"?$num"?""").find(json) ?: return null
        val rangeMatch = Regex(""""range"\s*:\s*"?(\d+(?:\.\d+)?)"?""").find(json)

        val lat = latMatch.groupValues[1].toDoubleOrNull() ?: return null
        val lon = lonMatch.groupValues[1].toDoubleOrNull() ?: return null
        if (!lat.isFinite() || !lon.isFinite() || lat !in -90.0..90.0 || lon !in -180.0..180.0) return null
        if (lat == 0.0 && lon == 0.0) return null
        val range = rangeMatch?.groupValues?.get(1)?.toDoubleOrNull()?.toInt()?.coerceIn(50, 50_000) ?: 1000
        return Triple(lat, lon, range)
    }

    /**
     * Parses an OpenCelliD CSV line supporting BOTH:
     * 1) Standard 14-column bulk export:
     *    `radio,mcc,net,area,cell,unit,lon,lat,range,samples,changeable,created,updated,averageSignal`
     * 2) 8-column API getInArea CSV:
     *    `radio,mcc,net,area,cell,lon,lat,range`
     */
    fun parseOpenCellIdCsvLine(line: String): CellTowerLocation? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        val cols = trimmed.split(",").map { it.trim().trim('"') }
        if (cols.size < 8) return null
        if (cols[0].equals("radio", ignoreCase = true)) return null

        val radio = cols[0].uppercase()
        val mcc = cols[1].toIntOrNull() ?: return null
        val mnc = cols[2].toIntOrNull() ?: return null
        val lac = cols[3].toIntOrNull() ?: return null
        val cid = cols[4].toLongOrNull() ?: return null

        // Bulk 14-col format has `unit` at col[5], `lon` at col[6], `lat` at col[7], `range` at col[8]
        // 8-col format has `lon` at col[5], `lat` at col[6], `range` at col[7]
        val (lon, lat, range, samples) = if (cols.size >= 9) {
            val lonVal = cols[6].toDoubleOrNull() ?: return null
            val latVal = cols[7].toDoubleOrNull() ?: return null
            val rangeVal = cols[8].toIntOrNull() ?: 1000
            val samplesVal = cols.getOrNull(9)?.toIntOrNull() ?: 1
            Quad(lonVal, latVal, rangeVal, samplesVal)
        } else {
            val lonVal = cols[5].toDoubleOrNull() ?: return null
            val latVal = cols[6].toDoubleOrNull() ?: return null
            val rangeVal = cols[7].toIntOrNull() ?: 1000
            Quad(lonVal, latVal, rangeVal, 1)
        }

        if (!lat.isFinite() || !lon.isFinite() || lat !in -90.0..90.0 || lon !in -180.0..180.0) return null
        if (lat == 0.0 && lon == 0.0) return null
        val normalizedRadio = when (radio) {
            "UMTS", "WCDMA" -> "3G"
            "LTE" -> "4G LTE"
            "NR", "5G" -> "5G SA"
            "GSM" -> "2G"
            else -> radio
        }
        val key = "$normalizedRadio:$mcc:$mnc:$lac:$cid"
        return CellTowerLocation(
            towerKey = key,
            radio = radio,
            mcc = mcc,
            mnc = mnc,
            lacOrTac = lac,
            cellId = cid,
            latitude = lat,
            longitude = lon,
            rangeMeters = range.coerceIn(50, 50_000),
            source = CellLookupSource.OPENCELLID_CSV,
            sampleCount = samples.coerceAtLeast(1)
        )
    }

    private data class Quad(val lon: Double, val lat: Double, val range: Int, val samples: Int)
}
