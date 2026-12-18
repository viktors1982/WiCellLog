package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.NetworkSnapshotEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.model.AuditActionItem
import com.wicelllog.analyzer.data.model.BgpAsnInfo
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.BottleneckStatus
import com.wicelllog.analyzer.data.model.BufferbloatGrade
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.BurstMosResult
import com.wicelllog.analyzer.data.model.CellCongestionCategory
import com.wicelllog.analyzer.data.model.CellCongestionEstimate
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellStabilityReport
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.Cost231HataResult
import com.wicelllog.analyzer.data.model.DnsHijackStatus
import com.wicelllog.analyzer.data.model.DnsSecurityAuditResult
import com.wicelllog.analyzer.data.model.DualSimComparisonResult
import com.wicelllog.analyzer.data.model.FullStackActionCode
import com.wicelllog.analyzer.data.model.FullStackAuditReport
import com.wicelllog.analyzer.data.model.Ipv6CidrInfo
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.NtnReasonCode
import com.wicelllog.analyzer.data.model.NtnStatusReport
import com.wicelllog.analyzer.data.model.OutdoorClutterType
import com.wicelllog.analyzer.data.model.RecommendationPriority
import com.wicelllog.analyzer.data.model.RpkiStatus
import com.wicelllog.analyzer.data.model.SimSlotTelemetry
import com.wicelllog.analyzer.data.model.SnapshotDiffResult
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.StickyClientStatus
import com.wicelllog.analyzer.data.model.StunNatReport
import com.wicelllog.analyzer.data.model.StunNatType
import com.wicelllog.analyzer.data.model.TcpBdpResult
import com.wicelllog.analyzer.data.model.VoipCodec
import com.wicelllog.analyzer.data.model.WifiAdvisorCode
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import java.math.BigInteger
import java.util.Locale
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.log10
import kotlin.math.roundToInt

/**
 * Pure-Kotlin RF, Transport, IPv6, Cellular Congestion & Full-Stack Optimization Suite (v3.0):
 * - #55: ITU-T G.107 E-Model VoIP MOS & Burst Percentiles (P50 / P95 / P99 / Burst Loss)
 * - #58: RIPEstat BGP / ASN & RPKI ROA JSON Parser
 * - #59: IPv6 Dual-Stack CIDR, RFC 5952 Formatter, EUI-64 & TCP BDP / Window Scale Calculator
 * - #60: 5G / LTE Tower Congestion & PRB Load Estimator (RSRP–RSRQ–SINR decoupling)
 * - #61: 5G SA vs NSA Stability, Flap Rate & Handoff Ping-Pong Analyzer
 * - #62: COST-231 Hata Outdoor Propagation & Satellite NTN Signature Classifier
 * - #63: Dual-SIM Simultaneous Carrier Comparison Engine
 * - #64: Network Baseline Before/After Snapshot Diff Engine
 * - #65: Full-Stack Auto Network Optimizer Synthesizer
 */
object UltraRfAndCalcEngine {

    // ======================== ITU-T G.107 E-Model & Burst Stress (#55) ========================

    /**
     * Computes ITU-T G.107 E-Model Transmission Rating Factor `R` (0..100) and predicted
     * Mean Opinion Score `MOS` (1.0..4.5) from RTT, jitter, packet loss %, and VoIP codec.
     */
    fun computeVoipMos(
        rttMs: Double,
        jitterMs: Double,
        lossPercent: Double,
        codec: VoipCodec = VoipCodec.OPUS
    ): Pair<Double, Double> {
        val safeRtt = rttMs.coerceAtLeast(0.0)
        val safeJitter = jitterMs.coerceAtLeast(0.0)
        val safeLoss = lossPercent.coerceIn(0.0, 100.0)

        // Effective one-way delay (ms): propagation (RTT/2) + adaptive jitter buffer (2*jitter) + codec framing (10ms)
        val ta = (safeRtt / 2.0) + (2.0 * safeJitter) + 10.0
        val h = if (ta > 177.3) 1.0 else 0.0
        val id = (0.024 * ta) + (0.11 * (ta - 177.3) * h)

        val ieEff = codec.ieBase + (95.0 - codec.ieBase) * (safeLoss / (safeLoss + codec.bpl))
        val rFactor = (93.2 - id - ieEff).coerceIn(0.0, 100.0)

        val mos = when {
            rFactor <= 0.0 -> 1.0
            rFactor >= 100.0 -> 4.5
            else -> (1.0 + 0.035 * rFactor + 7.0e-6 * rFactor * (rFactor - 60.0) * (100.0 - rFactor))
                .coerceIn(1.0, 4.5)
        }
        return rFactor to mos
    }

    /**
     * Computes full burst stress statistics (Min / P50 / P95 / P99 / Max, RFC-3550 Jitter,
     * consecutive packet-loss burst length, ITU-T G.107 R-Factor & MOS) from ordered RTT samples
     * (`null` entries represent lost packets).
     */
    fun computeBurstMosStats(
        target: String,
        samplesMs: List<Double?>,
        codec: VoipCodec = VoipCodec.OPUS,
        isRunning: Boolean = false
    ): BurstMosResult {
        val sent = samplesMs.size
        val ok = samplesMs.filterNotNull()
        val received = ok.size
        val lossPct = if (sent == 0) 0.0 else ((sent - received) * 100.0) / sent

        // Longest consecutive packet-loss burst run
        var maxLossRun = 0
        var curRun = 0
        for (s in samplesMs) {
            if (s == null) {
                curRun++
                if (curRun > maxLossRun) maxLossRun = curRun
            } else {
                curRun = 0
            }
        }

        val sorted = ok.sorted()
        fun pct(p: Double): Double? {
            if (sorted.isEmpty()) return null
            val idx = ((sorted.size - 1) * p).roundToInt().coerceIn(0, sorted.lastIndex)
            return sorted[idx]
        }

        // RFC-3550 inter-packet jitter
        var jitter = 0.0
        if (ok.size >= 2) {
            for (i in 1 until ok.size) {
                val d = abs(ok[i] - ok[i - 1])
                jitter += (d - jitter) / 16.0
            }
        }

        val avgRtt = if (ok.isNotEmpty()) ok.average() else 999.0
        val jitterVal = if (ok.size >= 2) jitter else 0.0
        val (rFactor, mos) = if (received == 0) {
            0.0 to 1.0
        } else {
            computeVoipMos(avgRtt, jitterVal, lossPct, codec)
        }
        val scoreInt = ((mos - 1.0) / 3.5 * 100.0).roundToInt().coerceIn(0, 100)

        return BurstMosResult(
            target = target,
            codec = codec,
            sent = sent,
            received = received,
            lossPercent = lossPct,
            maxBurstLossRun = maxLossRun,
            minMs = sorted.firstOrNull(),
            p50Ms = pct(0.50),
            p95Ms = pct(0.95),
            p99Ms = pct(0.99),
            maxMs = sorted.lastOrNull(),
            jitterMs = if (ok.size >= 2) jitterVal else null,
            rFactor = rFactor,
            mosScore = mos,
            grade = RfFrequencyDecoder.gradeFromScore(scoreInt),
            samplesMs = samplesMs,
            isRunning = isRunning
        )
    }

    // ======================== IPv6 CIDR, EUI-64 & TCP BDP (#59) ========================

    /**
     * Parses a standard, compressed, or IPv4-embedded IPv6 address (with optional `[...]` and `%zone`
     * stripped) into 16 raw bytes without touching DNS or network APIs.
     */
    fun parseIpv6Bytes(raw: String): ByteArray? {
        var clean = raw.trim().removePrefix("[").removeSuffix("]").substringBefore("%")
        if (clean.isEmpty() || !clean.contains(":")) return null

        // Handle RFC 4291 IPv4-embedded IPv6 suffix (e.g. ::ffff:192.0.2.128 or 64:ff9b::1.1.1.1)
        if (clean.contains(".")) {
            val lastColon = clean.lastIndexOf(':')
            if (lastColon < 0) return null
            val ipv4Part = clean.substring(lastColon + 1)
            val ipv4Long = SubnetCidrCalculator.parseIpv4ToLong(ipv4Part) ?: return null
            val hi16 = ((ipv4Long ushr 16) and 0xFFFFL).toString(16)
            val lo16 = (ipv4Long and 0xFFFFL).toString(16)
            clean = clean.substring(0, lastColon + 1) + "$hi16:$lo16"
        }

        val doubleColonCount = clean.split("::").size - 1
        if (doubleColonCount > 1) return null

        val parts = if (doubleColonCount == 1) {
            val halves = clean.split("::")
            val left = if (halves[0].isEmpty()) emptyList() else halves[0].split(":")
            val right = if (halves[1].isEmpty()) emptyList() else halves[1].split(":")
            val missing = 8 - (left.size + right.size)
            if (missing < 1) return null
            left + List(missing) { "0" } + right
        } else {
            val list = clean.split(":")
            if (list.size != 8) return null
            list
        }
        if (parts.size != 8) return null

        val out = ByteArray(16)
        for (i in 0 until 8) {
            val token = parts[i]
            if (token.isEmpty() || token.length > 4) return null
            if (!token.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
            val v = token.toIntOrNull(16) ?: return null
            if (v !in 0..0xFFFF) return null
            out[i * 2] = ((v ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (v and 0xFF).toByte()
        }
        return out
    }

    /**
     * Formats 16 IPv6 bytes into canonical RFC 5952 lowercase compressed representation.
     */
    fun formatIpv6Canonical(data: ByteArray, offset: Int = 0): String {
        require(offset >= 0 && offset + 16 <= data.size)
        val hextets = IntArray(8) { i ->
            val idx = offset + i * 2
            ((data[idx].toInt() and 0xFF) shl 8) or (data[idx + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (hextets[i] == 0) {
                if (curStart == -1) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            bestStart = -1
            bestLen = 0
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (i > 0 && i != bestStart + bestLen) sb.append(':')
            sb.append(hextets[i].toString(16))
            i++
        }
        return sb.toString()
    }

    fun formatIpv6Expanded(data: ByteArray): String =
        (0 until 8).joinToString(":") { i ->
            val v = ((data[i * 2].toInt() and 0xFF) shl 8) or (data[i * 2 + 1].toInt() and 0xFF)
            "%04x".format(Locale.US, v)
        }

    fun classifyIpv6Scope(bytes: ByteArray): String {
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val isAllZero = bytes.all { it.toInt() == 0 }
        val isLoopback = bytes.take(15).all { it.toInt() == 0 } && (bytes[15].toInt() and 0xFF) == 1
        val isIpv4Mapped = (0..9).all { bytes[it].toInt() == 0 } &&
            (bytes[10].toInt() and 0xFF) == 0xFF && (bytes[11].toInt() and 0xFF) == 0xFF
        val isNat64WellKnown = b0 == 0x00 && b1 == 0x64 &&
            (bytes[2].toInt() and 0xFF) == 0xFF && (bytes[3].toInt() and 0xFF) == 0x9B &&
            (4..11).all { bytes[it].toInt() == 0 }
        return when {
            isAllZero -> "Unspecified (::)"
            isLoopback -> "Loopback (::1)"
            isIpv4Mapped -> "IPv4-Mapped (::ffff:0:0/96)"
            isNat64WellKnown -> "NAT64 Well-Known (64:ff9b::/96)"
            b0 == 0xFF -> "Multicast (ff00::/8)"
            b0 == 0xFE && (b1 and 0xC0) == 0x80 -> "Link-Local (fe80::/10)"
            (b0 and 0xFE) == 0xFC -> "Unique Local / ULA (fc00::/7)"
            b0 == 0x20 && b1 == 0x01 && (bytes[2].toInt() and 0xFF) == 0x0D && (bytes[3].toInt() and 0xFF) == 0xB8 ->
                "Documentation (2001:db8::/32)"
            (b0 and 0xE0) == 0x20 -> "Global Unicast / GUA (2000::/3)"
            else -> "Reserved / Special"
        }
    }

    fun calculateIpv6Cidr(cidrInput: String): Ipv6CidrInfo? {
        val trimmed = cidrInput.trim()
        val parts = trimmed.split("/")
        if (parts.size > 2) return null
        val addrStr = parts[0].trim()
        val prefix = if (parts.size == 2) {
            val p = parts[1].trim()
            if (p.isEmpty() || !p.all { it.isDigit() }) return null
            p.toIntOrNull() ?: return null
        } else {
            64
        }
        if (prefix !in 0..128) return null
        val bytes = parseIpv6Bytes(addrStr) ?: return null

        val firstBytes = ByteArray(16)
        val lastBytes = ByteArray(16)
        for (bit in 0 until 128) {
            val byteIdx = bit / 8
            val bitMask = 1 shl (7 - (bit % 8))
            if (bit < prefix) {
                val origBit = bytes[byteIdx].toInt() and bitMask
                firstBytes[byteIdx] = (firstBytes[byteIdx].toInt() or origBit).toByte()
                lastBytes[byteIdx] = (lastBytes[byteIdx].toInt() or origBit).toByte()
            } else {
                lastBytes[byteIdx] = (lastBytes[byteIdx].toInt() or bitMask).toByte()
            }
        }

        val slash64Display = when {
            prefix > 64 -> "< 1 (host/sub-64)"
            prefix == 64 -> "1"
            else -> {
                val count = BigInteger.ONE.shiftLeft(64 - prefix)
                if (64 - prefix <= 20) count.toString() else "2^${64 - prefix}"
            }
        }

        val firstCanon = formatIpv6Canonical(firstBytes)
        return Ipv6CidrInfo(
            input = "$addrStr/$prefix",
            compressedAddress = formatIpv6Canonical(bytes),
            expandedAddress = formatIpv6Expanded(bytes),
            prefixLength = prefix,
            networkPrefix = "$firstCanon/$prefix",
            firstAddress = firstCanon,
            lastAddress = formatIpv6Canonical(lastBytes),
            addressScope = classifyIpv6Scope(bytes),
            slash64SubnetsDisplay = slash64Display
        )
    }

    /**
     * Derives an RFC 4291 Modified EUI-64 IPv6 address from a 48-bit MAC address and `/64` prefix
     * (defaults to link-local `fe80::`).
     */
    fun macToEui64Ipv6(macAddress: String, prefix64: String = "fe80::"): String? {
        val hex = macAddress.replace(":", "").replace("-", "").replace(".", "").trim()
        if (hex.length != 12 || !hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
        val mac = ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        val prefixBytes = parseIpv6Bytes(prefix64) ?: return null

        val out = ByteArray(16)
        System.arraycopy(prefixBytes, 0, out, 0, 8)
        out[8] = (mac[0].toInt() xor 0x02).toByte() // Flip U/L bit
        out[9] = mac[1]
        out[10] = mac[2]
        out[11] = 0xFF.toByte()
        out[12] = 0xFE.toByte()
        out[13] = mac[3]
        out[14] = mac[4]
        out[15] = mac[5]
        return formatIpv6Canonical(out)
    }

    /**
     * Calculates TCP Bandwidth-Delay Product (BDP), optimal socket buffer window, RFC 7323 window scale,
     * and theoretical single-stream cap at a default 64 KB window.
     */
    fun calculateTcpBdp(bandwidthMbps: Double, rttMs: Double): TcpBdpResult? {
        if (!bandwidthMbps.isFinite() || !rttMs.isFinite() || bandwidthMbps <= 0.0 || rttMs <= 0.0) return null
        val bdpBytes = ((bandwidthMbps * 1_000_000.0 / 8.0) * (rttMs / 1000.0)).toLong().coerceAtLeast(1L)
        val bdpKb = bdpBytes / 1024.0
        val recWindowKb = ceil(bdpKb * 1.25).toInt().coerceAtLeast(64)

        var scaleShift = 0
        while (scaleShift < 14 && (65_535L shl scaleShift) < bdpBytes) {
            scaleShift++
        }
        val max64KbMbps = (65_535.0 * 8.0) / ((rttMs / 1000.0) * 1_000_000.0)

        return TcpBdpResult(
            bandwidthMbps = bandwidthMbps,
            rttMs = rttMs,
            bdpBytes = bdpBytes,
            bdpKilobytes = bdpKb,
            recommendedWindowKb = recWindowKb,
            windowScaleShift = scaleShift,
            maxThroughputAt64KbMbps = max64KbMbps
        )
    }

    // ======================== 5G / LTE Tower Congestion & PRB Load (#60) ========================

    /**
     * Analytical 3GPP RSRP–RSRQ–SINR decoupling model estimating base station PRB traffic load (0..100%).
     * Because RSRQ = N * RSRP / RSSI, strong RSRP paired with depressed RSRQ reveals heavy PRB scheduling load
     * rather than antenna coverage loss.
     */
    fun estimateCellCongestion(
        serving: CellTowerSnapshot?,
        neighbors: List<NeighborCellSnapshot> = emptyList()
    ): CellCongestionEstimate {
        if (serving == null) {
            return CellCongestionEstimate(0, CellCongestionCategory.UNKNOWN, null, null, null, RfFrequencyDecoder.gradeFromScore(0))
        }
        val rsrp = serving.rsrpDbm ?: serving.rssiDbm
        val rsrq = serving.rsrqDb
        val sinr = serving.sinrDb

        if (rsrp == null && rsrq == null) {
            return CellCongestionEstimate(0, CellCongestionCategory.UNKNOWN, null, null, null, serving.grade)
        }

        // Base load estimate from RSRQ (-3 dB = ~5% idle, -10 dB = ~45%, -15 dB = ~80%, -19 dB = ~98%)
        val rsrqLoad = if (rsrq != null) {
            (((-3.0 - rsrq.toDouble()) / 16.0) * 100.0).coerceIn(5.0, 100.0)
        } else {
            // Fallback heuristic when modem omits RSRQ (e.g. 3G/2G)
            if (sinr != null) ((25.0 - sinr) / 30.0 * 85.0).coerceIn(10.0, 95.0) else 35.0
        }

        // Co-channel strong neighbor interference adjustment
        val strongCoBandNeighbors = neighbors.count {
            it.bandName == serving.bandInfo.bandName && (it.deltaFromServingDbm ?: -30) >= -6
        }
        val interferencePenalty = (strongCoBandNeighbors * 6.0).coerceAtMost(18.0)

        // Coverage vs. Load vs. Interference classification
        val category = when {
            rsrp != null && rsrp <= -112 -> CellCongestionCategory.COVERAGE_LIMITED
            rsrp != null && rsrp >= -98 && rsrq != null && rsrq <= -13 -> CellCongestionCategory.CONGESTED_TOWER
            rsrp != null && rsrp >= -100 && sinr != null && sinr <= 2 && (rsrq == null || rsrq > -13) ->
                CellCongestionCategory.INTERFERENCE_LIMITED
            rsrqLoad >= 68.0 -> CellCongestionCategory.CONGESTED_TOWER
            rsrqLoad >= 40.0 -> CellCongestionCategory.MODERATE_LOAD
            else -> CellCongestionCategory.CLEAR_UNLOADED
        }

        // For coverage-limited edge cells, dampen pure load estimate slightly so user isn't misled into thinking tower is full
        val adjustedLoad = when (category) {
            CellCongestionCategory.COVERAGE_LIMITED -> (rsrqLoad * 0.65).roundToInt().coerceIn(5, 100)
            CellCongestionCategory.CONGESTED_TOWER -> (rsrqLoad + interferencePenalty * 0.4).roundToInt().coerceIn(60, 100)
            else -> (rsrqLoad + interferencePenalty * 0.3).roundToInt().coerceIn(5, 100)
        }
        val healthScore = (100 - adjustedLoad).coerceIn(0, 100)
        return CellCongestionEstimate(
            loadPercent = adjustedLoad,
            category = category,
            rsrpDbm = rsrp,
            rsrqDb = rsrq,
            sinrDb = sinr,
            grade = RfFrequencyDecoder.gradeFromScore(healthScore)
        )
    }

    // ======================== 5G SA/NSA Stability & Handoff Ping-Pong (#61) ========================

    /**
     * Analyzes recorded RF events and telemetry samples to detect `A -> B -> A` handoff ping-ponging,
     * 5G SA/NSA <-> 4G LTE generation flapping rate (switches/hr), and technology time-share percentages.
     */
    fun analyzeCellStability(
        events: List<RfEventEntity>,
        samples: List<RfSampleEntity>
    ): CellStabilityReport {
        val orderedEvents = events.sortedBy { it.timestampMs }
        val handoffs = orderedEvents.filter { it.category == "CELL_HANDOFF" }
        val genSwitches = orderedEvents.filter { it.category == "GEN_CHANGE" }

        // Detect A -> B -> A cell ping-pong oscillations within 3-minute sliding windows
        var pingPongs = 0
        val explicitCiRegex = Regex("""\bCI\s*[:#]?\s*(\d+)""", RegexOption.IGNORE_CASE)
        val fallbackDigitsRegex = Regex("""(\d+)""")
        val handoffCis = handoffs.map { ev ->
            val ci = explicitCiRegex.find(ev.title)?.groupValues?.get(1)
                ?: fallbackDigitsRegex.find(ev.title)?.groupValues?.get(1)
                ?: ev.title
            ev.timestampMs to ci
        }
        for (i in 2 until handoffCis.size) {
            val (t0, c0) = handoffCis[i - 2]
            val (_, c1) = handoffCis[i - 1]
            val (t2, c2) = handoffCis[i]
            if (c0 == c2 && c0 != c1 && (t2 - t0) <= 180_000L) {
                pingPongs++
            }
        }

        val cellSamples = samples.filter { !it.cellGeneration.isNullOrBlank() }
        val total = cellSamples.size
        val pct5gSa = if (total > 0) (cellSamples.count { it.cellGeneration == "5G SA" } * 100) / total else 0
        val pct5gNsa = if (total > 0) (cellSamples.count { it.cellGeneration == "5G NSA" } * 100) / total else 0
        val pct4gLte = if (total > 0) (cellSamples.count { it.cellGeneration == "4G LTE" } * 100) / total else 0
        val pctLegacy = if (total > 0) (100 - pct5gSa - pct5gNsa - pct4gLte).coerceAtLeast(0) else 0

        val allTimestamps = (orderedEvents.map { it.timestampMs } + samples.map { it.timestampMs })
        val spanHours = if (allTimestamps.size >= 2) {
            ((allTimestamps.max() - allTimestamps.min()) / 3_600_000.0).coerceAtLeast(0.1)
        } else {
            1.0
        }
        val flapsPerHour = ((genSwitches.size + pingPongs) / spanHours).coerceAtLeast(0.0)

        val penalty = (pingPongs * 10) + (genSwitches.size * 5) + (flapsPerHour * 2.5).roundToInt()
        val score = (100 - penalty).coerceIn(0, 100)
        return CellStabilityReport(
            totalSamples = total,
            handoffCount = handoffs.size,
            pingPongCount = pingPongs,
            genSwitchCount = genSwitches.size,
            flapsPerHour = flapsPerHour,
            pct5gSa = pct5gSa,
            pct5gNsa = pct5gNsa,
            pct4gLte = pct4gLte,
            pctLegacy = pctLegacy,
            stabilityScore = score,
            grade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    // ======================== COST-231 Hata Outdoor Propagation & NTN (#62) ========================

    /**
     * Okumura-Hata (150–1500 MHz) & COST-231 Hata (1500–3800 MHz extended FWA model)
     * outdoor non-line-of-sight cellular propagation calculator.
     */
    fun computeCost231Hata(
        frequencyMhz: Double,
        distanceKm: Double,
        baseStationHeightM: Double = 30.0,
        mobileHeightM: Double = 1.5,
        clutter: OutdoorClutterType = OutdoorClutterType.SUBURBAN,
        eirpDbm: Double = 58.0
    ): Cost231HataResult? {
        if (!frequencyMhz.isFinite() || !distanceKm.isFinite() ||
            !baseStationHeightM.isFinite() || !mobileHeightM.isFinite() ||
            frequencyMhz !in 150.0..4000.0 || distanceKm <= 0.05 ||
            baseStationHeightM !in 5.0..200.0 || mobileHeightM !in 1.0..15.0
        ) {
            return null
        }
        val logF = log10(frequencyMhz)
        val logHb = log10(baseStationHeightM)
        val logD = log10(distanceKm.coerceAtLeast(0.1))
        val aHm = (1.1 * logF - 0.7) * mobileHeightM - (1.56 * logF - 0.8)

        val urbanLoss = if (frequencyMhz <= 1500.0) {
            69.55 + 26.16 * logF - 13.82 * logHb - aHm + (44.9 - 6.55 * logHb) * logD
        } else {
            val cm = if (clutter == OutdoorClutterType.URBAN) 3.0 else 0.0
            46.3 + 33.9 * logF - 13.82 * logHb - aHm + (44.9 - 6.55 * logHb) * logD + cm
        }

        val finalLoss = when (clutter) {
            OutdoorClutterType.URBAN -> urbanLoss
            OutdoorClutterType.SUBURBAN -> {
                val subCorr = 2.0 * log10(frequencyMhz / 28.0) * log10(frequencyMhz / 28.0) + 5.4
                urbanLoss - subCorr
            }
            OutdoorClutterType.RURAL -> {
                val ruralCorr = 4.78 * logF * logF - 18.33 * logF + 40.94
                urbanLoss - ruralCorr
            }
        }.coerceAtLeast(40.0)

        // Approximate per-RE RSRP from macro EIRP (~-28 dB RE power offset for 10–20 MHz carrier)
        val estRsrp = (eirpDbm - 28.0) - finalLoss
        val score = RfFrequencyDecoder.cellQualityScore(estRsrp.toInt())
        return Cost231HataResult(
            pathLossDb = finalLoss,
            estimatedRxDbm = estRsrp,
            clutter = clutter,
            signalGrade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    /**
     * Evaluates whether the cellular radio is operating over a Satellite / Non-Terrestrial Network (NTN)
     * via Android 15+ ServiceState API flag or 3GPP Rel-17 NTN band/operator signatures (n255/n256, Starlink D2C).
     */
    fun evaluateNtnStatus(cell: CellTowerSnapshot?): NtnStatusReport {
        if (cell == null) {
            return NtnStatusReport(false, "No active cellular link", false, NtnReasonCode.NO_CELL_LINK)
        }
        if (cell.isNonTerrestrialNetwork) {
            return NtnStatusReport(true, "Android NTN ServiceState Active", true, NtnReasonCode.ANDROID_NTN_SERVICE_STATE)
        }
        val opUpper = cell.operatorName.uppercase(Locale.US)
        val bandUpper = cell.bandInfo.bandName.uppercase(Locale.US)
        if (bandUpper == "N255" || bandUpper == "N256") {
            return NtnStatusReport(true, "3GPP Rel-17 NTN Band ($bandUpper)", false, NtnReasonCode.NTN_BAND_SIGNATURE, bandUpper)
        }
        if (opUpper.contains("STARLINK") || opUpper.contains("SPACEMOBILE") || opUpper.contains("SATELLITE") || opUpper.contains("NTN")) {
            return NtnStatusReport(true, "Satellite Operator (${cell.operatorName})", false, NtnReasonCode.SATELLITE_OPERATOR, cell.operatorName)
        }
        val detail = "${cell.generation.shortLabel} ${cell.bandInfo.bandName}".trim()
        return NtnStatusReport(false, "Terrestrial ($detail)", false, NtnReasonCode.TERRESTRIAL, detail)
    }

    // ======================== Dual-SIM Carrier Comparison (#63) ========================

    fun compareDualSim(slots: List<SimSlotTelemetry>): DualSimComparisonResult {
        if (slots.isEmpty()) return DualSimComparisonResult(emptyList(), null, 0)
        val scored = slots.map { slot ->
            val cell = slot.servingCell
            val composite = if (cell == null) {
                0
            } else {
                val genBonus = when (cell.generation) {
                    CellGeneration.NR_5G_SA -> 18
                    CellGeneration.NR_5G_NSA -> 14
                    CellGeneration.LTE_4G -> 8
                    CellGeneration.WCDMA_3G -> 2
                    else -> 0
                }
                val congestionPenalty = (slot.congestion.loadPercent * 0.22).roundToInt()
                val speedBonus = (slot.estimatedPeakMbps / 25.0).roundToInt().coerceAtMost(20)
                (cell.qualityScore * 0.70 + genBonus + speedBonus - congestionPenalty).roundToInt().coerceIn(0, 100)
            }
            slot to composite
        }.sortedByDescending { it.second }

        val best = scored.firstOrNull()
        val second = scored.getOrNull(1)
        val adv = if (best != null && second != null) (best.second - second.second).coerceAtLeast(0) else 0
        return DualSimComparisonResult(
            slots = slots,
            recommendedSlotIndex = best?.takeIf { it.second > 0 }?.first?.slotIndex,
            advantagePoints = adv
        )
    }

    // ======================== Before/After Snapshot Diff (#64) ========================

    fun computeSnapshotDiff(before: NetworkSnapshotEntity, after: NetworkSnapshotEntity): SnapshotDiffResult {
        fun diffInt(a: Int?, b: Int?): Int? = if (a != null && b != null) b - a else null
        fun diffDbl(a: Double?, b: Double?): Double? = if (a != null && b != null) b - a else null
        return SnapshotDiffResult(
            beforeLabel = before.label,
            afterLabel = after.label,
            wifiRssiDeltaDb = diffInt(before.wifiRssiDbm, after.wifiRssiDbm),
            wifiLinkDeltaMbps = diffInt(before.wifiLinkMbps, after.wifiLinkMbps),
            cellRsrpDeltaDb = diffInt(before.cellRsrpDbm, after.cellRsrpDbm),
            cellSinrDeltaDb = diffInt(before.cellSinrDb, after.cellSinrDb),
            pingDeltaMs = diffDbl(before.pingAvgMs, after.pingAvgMs),
            jitterDeltaMs = diffDbl(before.pingJitterMs, after.pingJitterMs),
            downloadDeltaMbps = diffDbl(before.downloadMbps, after.downloadMbps),
            uploadDeltaMbps = diffDbl(before.uploadMbps, after.uploadMbps),
            scoreDelta = after.overallScore - before.overallScore
        )
    }

    // ======================== RIPEstat BGP / ASN & RPKI Parser (#58) ========================

    @Suppress("UNCHECKED_CAST")
    fun parseRipestatBgpAndRpki(
        queryIp: String,
        networkInfoJson: String,
        rpkiJson: String? = null
    ): BgpAsnInfo {
        val netRoot = ProDiagnosticsParser.parseJsonObject(networkInfoJson)
            ?: return BgpAsnInfo(queryIp = queryIp, error = "Invalid RIPEstat JSON response")
        val netData = (netRoot["data"] as? Map<String, Any?>) ?: emptyMap()

        val prefix = (netData["prefix"] as? String).orEmpty().trim()
        val asnList = (netData["asns"] as? List<*>)
            ?.mapNotNull { item ->
                when (item) {
                    is Number -> item.toLong().toString()
                    is String -> item.trim().removePrefix("AS").removePrefix("as").takeIf { it.isNotEmpty() && it.all(Char::isDigit) }
                    else -> null
                }
            }
            .orEmpty()
        val asn = asnList.firstOrNull()?.let { "AS$it" }.orEmpty()
        val holder = (netData["holder"] as? String).orEmpty().trim()

        val rpki = if (!rpkiJson.isNullOrBlank()) {
            val rpkiRoot = ProDiagnosticsParser.parseJsonObject(rpkiJson)
            val rpkiData = rpkiRoot?.get("data") as? Map<String, Any?>
            when ((rpkiData?.get("status") as? String)?.trim()?.lowercase(Locale.US)) {
                "valid" -> RpkiStatus.VALID
                "invalid", "invalid_asn", "invalid_length" -> RpkiStatus.INVALID
                else -> RpkiStatus.UNKNOWN
            }
        } else {
            RpkiStatus.UNKNOWN
        }

        if (prefix.isBlank() && asn.isBlank()) {
            return BgpAsnInfo(queryIp = queryIp, error = "No BGP announcement found for $queryIp")
        }
        return BgpAsnInfo(
            queryIp = queryIp,
            asn = asn,
            prefix = prefix,
            holder = holder,
            rpkiStatus = rpki
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseRipestatAsHolder(asOverviewJson: String?): String {
        if (asOverviewJson.isNullOrBlank()) return ""
        val root = ProDiagnosticsParser.parseJsonObject(asOverviewJson) ?: return ""
        val data = root["data"] as? Map<String, Any?> ?: return ""
        return (data["holder"] as? String).orEmpty().trim()
    }

    // ======================== Full-Stack Auto Network Optimizer (#65) ========================

    fun synthesizeFullStackAudit(
        wifi: WifiConnectionInfo,
        aps: List<WifiScanAp>,
        cell: CellTowerSnapshot?,
        neighbors: List<NeighborCellSnapshot>,
        bottleneck: BottleneckResult?,
        bufferbloat: BufferbloatResult?,
        dnsAudit: DnsSecurityAuditResult?,
        stunNat: StunNatReport?,
        isLowLatencyLockOn: Boolean
    ): FullStackAuditReport {
        val actions = mutableListOf<AuditActionItem>()

        // 1. Wi-Fi Optimization Score
        val wifiOpt = WifiOptimizerEngine.buildWifiOptimizationPlan(wifi, aps)
        val wifiScore = if (wifi.isConnected) {
            ((wifi.qualityScore * 0.45) + (wifiOpt.score * 0.55)).roundToInt().coerceIn(0, 100)
        } else {
            75 // Neutral if user is purely on cellular
        }

        if (wifi.isConnected) {
            wifiOpt.recommendations.forEach { rec ->
                when (rec.code) {
                    WifiAdvisorCode.WEAK_ENCRYPTION, WifiAdvisorCode.WPS_ENABLED ->
                        actions += AuditActionItem(FullStackActionCode.WIFI_DISABLE_WPS_OR_WEAK_SEC, rec.priority, rec.detailArg1)
                    WifiAdvisorCode.BAND_24_WIDE_40MHZ ->
                        actions += AuditActionItem(FullStackActionCode.WIFI_CHANGE_CHANNEL, rec.priority, "2.4G ${rec.detailArg1}")
                    WifiAdvisorCode.BAND_24_NON_STANDARD_CHANNEL,
                    WifiAdvisorCode.CHANNEL_CHANGE_RECOMMENDED,
                    WifiAdvisorCode.BAND_6_NON_PSC_CHANNEL ->
                        actions += AuditActionItem(FullStackActionCode.WIFI_CHANGE_CHANNEL, rec.priority, "#${rec.detailArg2.ifBlank { rec.detailArg1 }}")
                    WifiAdvisorCode.BAND_STEER_TO_5_OR_6GHZ ->
                        actions += AuditActionItem(FullStackActionCode.WIFI_SWITCH_TO_5_OR_6GHZ, rec.priority, rec.detailArg1)
                    WifiAdvisorCode.STICKY_CLIENT_ROAM ->
                        actions += AuditActionItem(FullStackActionCode.WIFI_ROAM_STICKY_CLIENT, rec.priority, rec.detailArg2)
                    else -> Unit
                }
            }
            if (!isLowLatencyLockOn && (bottleneck?.gatewayAvgMs ?: 0.0) > 15.0) {
                actions += AuditActionItem(FullStackActionCode.WIFI_ENABLE_LOW_LATENCY, RecommendationPriority.TIP, "${"%.0f".format(Locale.US, bottleneck?.gatewayAvgMs ?: 0.0)} ms")
            }
        }

        // 2. Latency & Bufferbloat Score
        var latencyScore = 88
        if (bottleneck != null) {
            when (bottleneck.status) {
                BottleneckStatus.GATEWAY_UNREACHABLE, BottleneckStatus.WAN_DOWN -> {
                    latencyScore = 20
                    actions += AuditActionItem(FullStackActionCode.LAN_HIGH_LOCAL_LAG, RecommendationPriority.CRITICAL, "OFFLINE")
                }
                BottleneckStatus.HIGH_LOCAL_WIFI_LATENCY -> {
                    latencyScore -= 30
                    actions += AuditActionItem(
                        FullStackActionCode.LAN_HIGH_LOCAL_LAG,
                        RecommendationPriority.HIGH,
                        bottleneck.gatewayAvgMs?.let { "${"%.0f".format(Locale.US, it)} ms" }.orEmpty()
                    )
                }
                BottleneckStatus.SLOW_WAN_BACKHAUL -> latencyScore -= 18
                else -> Unit
            }
        }
        val validBloat = bufferbloat?.takeIf { it.phase == SpeedTestPhase.COMPLETED && it.error == null }
        if (validBloat != null) {
            if (validBloat.grade in setOf(BufferbloatGrade.C, BufferbloatGrade.D, BufferbloatGrade.F)) {
                latencyScore -= if (validBloat.grade == BufferbloatGrade.F) 35 else 22
                actions += AuditActionItem(FullStackActionCode.WAN_BUFFERBLOAT_SQM, RecommendationPriority.HIGH, validBloat.grade.label)
            }
        }
        if (stunNat != null && (stunNat.natType == StunNatType.SYMMETRIC_NAT || stunNat.natType == StunNatType.UDP_BLOCKED)) {
            latencyScore -= 12
            actions += AuditActionItem(FullStackActionCode.NAT_STRICT_OR_CGNAT_WARN, RecommendationPriority.MEDIUM, "NAT 3")
        }
        latencyScore = latencyScore.coerceIn(0, 100)

        // 3. DNS Privacy & Integrity Score
        val dnsScore = dnsAudit?.score ?: 75
        if (dnsAudit != null) {
            if (dnsAudit.status == DnsHijackStatus.NXDOMAIN_HIJACKED || dnsAudit.status == DnsHijackStatus.PORT53_INTERCEPTED) {
                actions += AuditActionItem(FullStackActionCode.DNS_HIJACK_OR_DNSSEC_WARN, RecommendationPriority.CRITICAL, "UDP:53")
            } else if (!dnsAudit.dnssecAdValidated) {
                actions += AuditActionItem(FullStackActionCode.DNS_ENABLE_ENCRYPTED_PRIVATE_DNS, RecommendationPriority.MEDIUM, "DoT / DoH")
            }
        }

        // 4. Cellular RF & Congestion Score
        val cellCong = estimateCellCongestion(cell, neighbors)
        val cellScore = if (cell != null) {
            ((cell.qualityScore * 0.60) + ((100 - cellCong.loadPercent) * 0.40)).roundToInt().coerceIn(0, 100)
        } else {
            75
        }
        if (cell != null) {
            if (cellCong.category == CellCongestionCategory.CONGESTED_TOWER) {
                actions += AuditActionItem(FullStackActionCode.CELL_TOWER_CONGESTION, RecommendationPriority.MEDIUM, "${cellCong.loadPercent}%")
            } else if (cellCong.category == CellCongestionCategory.COVERAGE_LIMITED) {
                actions += AuditActionItem(FullStackActionCode.CELL_WEAK_SIGNAL_ANTENNA, RecommendationPriority.MEDIUM, "${cell.primarySignalDbm} dBm")
            }
        }

        // Sort by priority FIRST so distinctBy always preserves the highest-severity item per action code
        val dedupedActions = actions
            .sortedBy { it.priority.ordinal }
            .distinctBy { it.code }
            .ifEmpty {
                listOf(AuditActionItem(FullStackActionCode.ALL_SYSTEMS_OPTIMAL, RecommendationPriority.TIP, "OK"))
            }

        val overall = ((wifiScore * 0.32) + (latencyScore * 0.28) + (dnsScore * 0.20) + (cellScore * 0.20))
            .roundToInt()
            .coerceIn(0, 100)

        return FullStackAuditReport(
            overallScore = overall,
            grade = RfFrequencyDecoder.gradeFromScore(overall),
            wifiScore = wifiScore,
            latencyScore = latencyScore,
            dnsScore = dnsScore,
            cellScore = cellScore,
            actions = dedupedActions
        )
    }
}
