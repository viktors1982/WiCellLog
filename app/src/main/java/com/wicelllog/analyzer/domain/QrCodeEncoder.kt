package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.WifiQrSecurity
import kotlin.math.abs

/**
 * Pure-Kotlin ISO/IEC 18004 QR Code encoder (Versions 1–10, Error Correction Level M, Byte mode)
 * with GF(256) Reed-Solomon error correction, 8-mask penalty scoring, and Wi-Fi QR URI escaping.
 * Zero external dependencies.
 */
object QrCodeEncoder {

    data class QrMatrix(
        val version: Int,
        val size: Int,
        val modules: Array<BooleanArray>
    ) {
        fun isDark(x: Int, y: Int): Boolean =
            y in 0 until size && x in 0 until size && modules[y][x]
    }

    private data class VersionSpec(
        val version: Int,
        val ecCodewordsPerBlock: Int,
        val g1Blocks: Int,
        val g1DataCw: Int,
        val g2Blocks: Int,
        val g2DataCw: Int,
        val alignCenters: IntArray
    ) {
        val totalDataCodewords: Int get() = g1Blocks * g1DataCw + g2Blocks * g2DataCw
        val size: Int get() = 17 + version * 4
    }

    // ISO/IEC 18004 Table 9 — Error Correction Level M (15% recovery), Versions 1..10
    private val specs = listOf(
        VersionSpec(1, 10, 1, 16, 0, 0, intArrayOf()),
        VersionSpec(2, 16, 1, 28, 0, 0, intArrayOf(6, 18)),
        VersionSpec(3, 26, 1, 44, 0, 0, intArrayOf(6, 22)),
        VersionSpec(4, 18, 2, 32, 0, 0, intArrayOf(6, 26)),
        VersionSpec(5, 24, 2, 43, 0, 0, intArrayOf(6, 30)),
        VersionSpec(6, 16, 4, 27, 0, 0, intArrayOf(6, 34)),
        VersionSpec(7, 18, 4, 31, 0, 0, intArrayOf(6, 22, 38)),
        VersionSpec(8, 22, 2, 38, 2, 39, intArrayOf(6, 24, 42)),
        VersionSpec(9, 22, 3, 36, 2, 37, intArrayOf(6, 26, 46)),
        VersionSpec(10, 26, 4, 43, 1, 44, intArrayOf(6, 28, 50))
    )

    /**
     * Escapes special characters per standard Android/iOS Wi-Fi QR syntax (`\`, `;`, `,`, `"`, `:`)
     * and formats `WIFI:T:<type>;S:<ssid>;P:<pass>;H:<hidden>;;`.
     */
    fun formatWifiQrPayload(
        ssid: String,
        password: String,
        security: WifiQrSecurity,
        isHidden: Boolean = false
    ): String {
        val escSsid = escapeWifiField(ssid)
        val escPass = if (security == WifiQrSecurity.OPEN) "" else escapeWifiField(password)
        val hiddenPart = if (isHidden) "H:true;" else ""
        return if (security == WifiQrSecurity.OPEN) {
            "WIFI:T:nopass;S:$escSsid;${hiddenPart};"
        } else {
            "WIFI:T:${security.qrToken};S:$escSsid;P:$escPass;${hiddenPart};"
        }
    }

    internal fun escapeWifiField(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            if (ch == '\\' || ch == ';' || ch == ',' || ch == '"' || ch == ':') {
                sb.append('\\')
            }
            sb.append(ch)
        }
        return sb.toString()
    }

    /**
     * Encodes [text] (UTF-8) into a standard ISO/IEC 18004 QR Code matrix (EC Level M).
     * Returns `null` if [text] is empty or exceeds Version 10 Byte-mode capacity (213 bytes).
     */
    fun encode(text: String): QrMatrix? {
        if (text.isEmpty()) return null
        val payload = text.toByteArray(Charsets.UTF_8)
        val spec = specs.firstOrNull { s ->
            val charCountBits = if (s.version <= 9) 8 else 16
            val neededBits = 4 + charCountBits + payload.size * 8
            neededBits <= s.totalDataCodewords * 8
        } ?: return null

        val dataCodewords = buildDataCodewords(payload, spec)
        val finalStream = interleaveWithEcc(dataCodewords, spec)
        val size = spec.size

        // Build base matrix with function patterns marked in isFunction[][]
        val baseModules = Array(size) { BooleanArray(size) }
        val isFunction = Array(size) { BooleanArray(size) }
        placeFunctionPatterns(baseModules, isFunction, spec)
        placeCodewords(baseModules, isFunction, finalStream)

        // Evaluate all 8 mask patterns and choose lowest ISO penalty score
        var bestMask = 0
        var bestPenalty = Int.MAX_VALUE
        var bestMatrix: Array<BooleanArray>? = null

        for (mask in 0..7) {
            val candidate = Array(size) { y -> baseModules[y].clone() }
            applyMask(candidate, isFunction, mask)
            drawFormatBits(candidate, mask)
            if (spec.version >= 7) {
                drawVersionBits(candidate, spec.version)
            }
            val penalty = computePenaltyScore(candidate)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestMask = mask
                bestMatrix = candidate
            }
        }

        val finalModules = bestMatrix ?: return null
        return QrMatrix(version = spec.version, size = size, modules = finalModules)
    }

    private fun buildDataCodewords(payload: ByteArray, spec: VersionSpec): ByteArray {
        val bitBuf = ArrayList<Int>(spec.totalDataCodewords * 8)
        fun appendBits(value: Int, count: Int) {
            for (i in count - 1 downTo 0) {
                bitBuf.add((value ushr i) and 1)
            }
        }

        // Byte mode indicator = 0100
        appendBits(0b0100, 4)
        val countBits = if (spec.version <= 9) 8 else 16
        appendBits(payload.size, countBits)
        for (b in payload) {
            appendBits(b.toInt() and 0xFF, 8)
        }

        val capacityBits = spec.totalDataCodewords * 8
        // Up to 4-bit terminator
        val termBits = (capacityBits - bitBuf.size).coerceAtMost(4)
        repeat(termBits) { bitBuf.add(0) }
        // Pad to byte boundary
        while (bitBuf.size % 8 != 0) {
            bitBuf.add(0)
        }
        // Pad alternating 0xEC, 0x11 codewords
        var padToggle = true
        while (bitBuf.size < capacityBits) {
            appendBits(if (padToggle) 0xEC else 0x11, 8)
            padToggle = !padToggle
        }

        return ByteArray(spec.totalDataCodewords) { i ->
            var v = 0
            for (bit in 0 until 8) {
                v = (v shl 1) or bitBuf[i * 8 + bit]
            }
            v.toByte()
        }
    }

    private fun interleaveWithEcc(data: ByteArray, spec: VersionSpec): ByteArray {
        val dataBlocks = mutableListOf<ByteArray>()
        val eccBlocks = mutableListOf<ByteArray>()
        val genPoly = rsGeneratorPoly(spec.ecCodewordsPerBlock)
        var offset = 0

        repeat(spec.g1Blocks) {
            val blk = data.copyOfRange(offset, offset + spec.g1DataCw)
            offset += spec.g1DataCw
            dataBlocks += blk
            eccBlocks += rsComputeRemainder(blk, genPoly)
        }
        repeat(spec.g2Blocks) {
            val blk = data.copyOfRange(offset, offset + spec.g2DataCw)
            offset += spec.g2DataCw
            dataBlocks += blk
            eccBlocks += rsComputeRemainder(blk, genPoly)
        }

        val out = ArrayList<Byte>(data.size + (spec.g1Blocks + spec.g2Blocks) * spec.ecCodewordsPerBlock)
        val maxDataLen = maxOf(spec.g1DataCw, spec.g2DataCw)
        for (i in 0 until maxDataLen) {
            for (blk in dataBlocks) {
                if (i < blk.size) out.add(blk[i])
            }
        }
        for (i in 0 until spec.ecCodewordsPerBlock) {
            for (ecc in eccBlocks) {
                out.add(ecc[i])
            }
        }
        return out.toByteArray()
    }

    // GF(256) arithmetic with primitive polynomial 0x11D
    private fun gfMultiply(a: Int, b: Int): Int {
        var x = a
        var y = b
        var res = 0
        repeat(8) {
            if ((y and 1) != 0) res = res xor x
            val hi = x and 0x80
            x = (x shl 1) and 0xFF
            if (hi != 0) x = x xor 0x1D
            y = y ushr 1
        }
        return res
    }

    private fun rsGeneratorPoly(degree: Int): IntArray {
        var poly = intArrayOf(1)
        var root = 1
        repeat(degree) {
            val next = IntArray(poly.size + 1)
            for (i in poly.indices) {
                next[i] = next[i] xor poly[i]
                next[i + 1] = next[i + 1] xor gfMultiply(poly[i], root)
            }
            poly = next
            root = gfMultiply(root, 2)
        }
        return poly
    }

    private fun rsComputeRemainder(data: ByteArray, gen: IntArray): ByteArray {
        val eccLen = gen.size - 1
        val rem = IntArray(eccLen)
        for (b in data) {
            val factor = (b.toInt() and 0xFF) xor rem[0]
            System.arraycopy(rem, 1, rem, 0, eccLen - 1)
            rem[eccLen - 1] = 0
            for (i in 0 until eccLen) {
                rem[i] = rem[i] xor gfMultiply(gen[i + 1], factor)
            }
        }
        return ByteArray(eccLen) { rem[it].toByte() }
    }

    private fun placeFunctionPatterns(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        spec: VersionSpec
    ) {
        val size = spec.size
        fun setFn(x: Int, y: Int, dark: Boolean) {
            if (x in 0 until size && y in 0 until size) {
                modules[y][x] = dark
                isFunction[y][x] = true
            }
        }

        // Timing patterns
        for (i in 0 until size) {
            setFn(6, i, i % 2 == 0)
            setFn(i, 6, i % 2 == 0)
        }

        // 3 Finder patterns + 1-module separators
        fun drawFinder(cx: Int, cy: Int) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val dist = maxOf(abs(dx), abs(dy))
                    val dark = dist != 2 && dist != 4
                    setFn(cx + dx, cy + dy, dark)
                }
            }
        }
        drawFinder(3, 3)
        drawFinder(size - 4, 3)
        drawFinder(3, size - 4)

        // Alignment patterns (skipping finder corners)
        val centers = spec.alignCenters
        for (cy in centers) {
            for (cx in centers) {
                val overlapsFinder = (cx == 6 && cy == 6) ||
                    (cx == 6 && cy == centers.last()) ||
                    (cx == centers.last() && cy == 6)
                if (overlapsFinder) continue
                for (dy in -2..2) {
                    for (dx in -2..2) {
                        val dark = maxOf(abs(dx), abs(dy)) != 1
                        setFn(cx + dx, cy + dy, dark)
                    }
                }
            }
        }

        // Reserve Format Info areas + Dark Module
        for (i in 0..8) {
            if (i != 6) {
                setFn(8, i, false)
                setFn(i, 8, false)
            }
        }
        for (i in 0..7) {
            setFn(size - 1 - i, 8, false)
            setFn(8, size - 1 - i, false)
        }
        setFn(8, size - 8, true) // Mandatory dark module

        // Reserve Version Info areas for Version >= 7
        if (spec.version >= 7) {
            for (i in 0 until 6) {
                for (j in 0 until 3) {
                    setFn(size - 11 + j, i, false)
                    setFn(i, size - 11 + j, false)
                }
            }
        }
    }

    private fun placeCodewords(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        data: ByteArray
    ) {
        val size = modules.size
        var bitIdx = 0
        val totalBits = data.size * 8
        var upward = true
        var right = size - 1

        while (right >= 1) {
            if (right == 6) right = 5 // Skip vertical timing column
            for (vert in 0 until size) {
                val y = if (upward) size - 1 - vert else vert
                for (dx in 0..1) {
                    val x = right - dx
                    if (!isFunction[y][x]) {
                        val dark = if (bitIdx < totalBits) {
                            ((data[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1) != 0
                        } else {
                            false
                        }
                        modules[y][x] = dark
                        bitIdx++
                    }
                }
            }
            upward = !upward
            right -= 2
        }
    }

    private fun applyMask(modules: Array<BooleanArray>, isFunction: Array<BooleanArray>, mask: Int) {
        val size = modules.size
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (isFunction[y][x]) continue
                val invert = when (mask) {
                    0 -> (x + y) % 2 == 0
                    1 -> y % 2 == 0
                    2 -> x % 3 == 0
                    3 -> (x + y) % 3 == 0
                    4 -> (x / 3 + y / 2) % 2 == 0
                    5 -> (x * y) % 2 + (x * y) % 3 == 0
                    6 -> ((x * y) % 2 + (x * y) % 3) % 2 == 0
                    7 -> ((x + y) % 2 + (x * y) % 3) % 2 == 0
                    else -> false
                }
                if (invert) modules[y][x] = !modules[y][x]
            }
        }
    }

    private fun drawFormatBits(modules: Array<BooleanArray>, mask: Int) {
        val size = modules.size
        // EC Level M = 0b00, combined with 3-bit mask -> 5-bit data
        val data = (0b00 shl 3) or (mask and 0x7)
        var rem = data
        repeat(10) {
            rem = (rem shl 1) xor ((rem ushr 9) * 0x537)
        }
        val bits = ((data shl 10) or rem) xor 0x5412

        // First copy around top-left finder
        for (i in 0..5) modules[i][8] = ((bits ushr i) and 1) != 0
        modules[7][8] = ((bits ushr 6) and 1) != 0
        modules[8][8] = ((bits ushr 7) and 1) != 0
        modules[8][7] = ((bits ushr 8) and 1) != 0
        for (i in 9..14) modules[8][14 - i] = ((bits ushr i) and 1) != 0

        // Second copy around top-right & bottom-left finders
        for (i in 0..7) modules[8][size - 1 - i] = ((bits ushr i) and 1) != 0
        for (i in 8..14) modules[size - 15 + i][8] = ((bits ushr i) and 1) != 0
        modules[size - 8][8] = true
    }

    private fun drawVersionBits(modules: Array<BooleanArray>, version: Int) {
        val size = modules.size
        var rem = version
        repeat(12) {
            rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25)
        }
        val bits = (version shl 12) or rem
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            modules[b][a] = dark
            modules[a][b] = dark
        }
    }

    private fun computePenaltyScore(m: Array<BooleanArray>): Int {
        val n = m.size
        var penalty = 0

        // Rule 1: Adjacent runs of >= 5 same-color modules
        for (y in 0 until n) {
            var runColor = m[y][0]
            var runLen = 1
            for (x in 1 until n) {
                if (m[y][x] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) penalty += 3 + (runLen - 5)
                    runColor = m[y][x]
                    runLen = 1
                }
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5)
        }
        for (x in 0 until n) {
            var runColor = m[0][x]
            var runLen = 1
            for (y in 1 until n) {
                if (m[y][x] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) penalty += 3 + (runLen - 5)
                    runColor = m[y][x]
                    runLen = 1
                }
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5)
        }

        // Rule 2: 2x2 uniform blocks
        for (y in 0 until n - 1) {
            for (x in 0 until n - 1) {
                val c = m[y][x]
                if (c == m[y][x + 1] && c == m[y + 1][x] && c == m[y + 1][x + 1]) {
                    penalty += 3
                }
            }
        }

        // Rule 3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules (+40 each)
        // Crucial so camera detectors never lock onto false finder patterns inside the data area.
        for (y in 0 until n) {
            val hist = IntArray(7)
            var runColor = false
            var runLen = 0
            for (x in 0 until n) {
                if (m[y][x] == runColor) {
                    runLen++
                } else {
                    finderPenaltyAddHistory(runLen, hist, n)
                    if (!runColor) {
                        penalty += finderPenaltyCountPatterns(hist) * 40
                    }
                    runColor = m[y][x]
                    runLen = 1
                }
            }
            penalty += finderPenaltyTerminateAndCount(runColor, runLen, hist, n) * 40
        }
        for (x in 0 until n) {
            val hist = IntArray(7)
            var runColor = false
            var runLen = 0
            for (y in 0 until n) {
                if (m[y][x] == runColor) {
                    runLen++
                } else {
                    finderPenaltyAddHistory(runLen, hist, n)
                    if (!runColor) {
                        penalty += finderPenaltyCountPatterns(hist) * 40
                    }
                    runColor = m[y][x]
                    runLen = 1
                }
            }
            penalty += finderPenaltyTerminateAndCount(runColor, runLen, hist, n) * 40
        }

        // Rule 4: Dark/light balance deviation from 50% (exact ISO/IEC 18004 step calculation)
        var darkCount = 0
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (m[y][x]) darkCount++
            }
        }
        val total = n * n
        val k = ((abs(darkCount * 20 - total * 10) + total - 1) / total) - 1
        penalty += k.coerceAtLeast(0) * 10

        return penalty
    }

    private fun finderPenaltyAddHistory(currentRunLen: Int, runHistory: IntArray, n: Int) {
        var len = currentRunLen
        if (runHistory[0] == 0) len += n // Treat implicit quiet-zone light border before row/col start
        System.arraycopy(runHistory, 0, runHistory, 1, runHistory.size - 1)
        runHistory[0] = len
    }

    private fun finderPenaltyCountPatterns(runHistory: IntArray): Int {
        val unit = runHistory[1]
        if (unit <= 0) return 0
        val core = runHistory[2] == unit &&
            runHistory[3] == unit * 3 &&
            runHistory[4] == unit &&
            runHistory[5] == unit
        if (!core) return 0
        var count = 0
        if (runHistory[0] >= unit * 4 && runHistory[6] >= unit) count++
        if (runHistory[6] >= unit * 4 && runHistory[0] >= unit) count++
        return count
    }

    private fun finderPenaltyTerminateAndCount(
        currentRunColor: Boolean,
        currentRunLen: Int,
        runHistory: IntArray,
        n: Int
    ): Int {
        var len = currentRunLen
        if (currentRunColor) {
            finderPenaltyAddHistory(len, runHistory, n)
            len = 0
        }
        len += n // Treat implicit quiet-zone light border after row/col end
        finderPenaltyAddHistory(len, runHistory, n)
        return finderPenaltyCountPatterns(runHistory)
    }
}
