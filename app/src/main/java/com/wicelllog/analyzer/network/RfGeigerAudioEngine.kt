package com.wicelllog.analyzer.network

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import com.wicelllog.analyzer.domain.RfGeigerMath
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Synthesizes real-time Hann-windowed Geiger-counter acoustic clicks using Android [AudioTrack]
 * so users can hunt hidden Wi-Fi APs or aim directional 5G/LTE outdoor antennas hands-free.
 */
class RfGeigerAudioEngine {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val sessionSeq = AtomicLong(0L)

    @Volatile
    private var currentDbm: Int = -110

    @Volatile
    private var isCellMode: Boolean = false

    @Volatile
    var isRunning: Boolean = false
        private set

    fun updateSignal(dbm: Int, isCell: Boolean) {
        currentDbm = dbm
        isCellMode = isCell
    }

    @Synchronized
    fun start(initialDbm: Int, isCell: Boolean) {
        updateSignal(initialDbm, isCell)
        if (job?.isActive == true) return
        val mySeq = sessionSeq.incrementAndGet()
        isRunning = true
        job = scope.launch {
            val sampleRate = 22_050
            val minBuf = AudioTrack.getMinBufferSize(
                sampleRate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(4096)

            val track = runCatching {
                AudioTrack.Builder()
                    .setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_ASSISTANCE_SONIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build()
                    )
                    .setAudioFormat(
                        AudioFormat.Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(sampleRate)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                            .build()
                    )
                    .setBufferSizeInBytes(minBuf)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .build()
            }.getOrNull()

            if (track == null || track.state != AudioTrack.STATE_INITIALIZED) {
                runCatching { track?.release() }
                if (sessionSeq.get() == mySeq) isRunning = false
                return@launch
            }

            try {
                track.play()
                while (isActive) {
                    val params = RfGeigerMath.computeParams(currentDbm, isCellMode)
                    val sampleCount = ((sampleRate * params.pulseDurationMs) / 1000).coerceAtLeast(256)
                    val pcm = ShortArray(sampleCount)
                    val omega = 2.0 * PI * params.frequencyHz / sampleRate.toDouble()
                    for (i in 0 until sampleCount) {
                        // Hann window eliminates click/pop artifacts at pulse edges
                        val window = 0.5 * (1.0 - cos(2.0 * PI * i / (sampleCount - 1).coerceAtLeast(1)))
                        val sample = sin(omega * i) * window * 0.42
                        pcm[i] = (sample * Short.MAX_VALUE).toInt().coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
                    }
                    if (!isActive) break
                    runCatching { track.write(pcm, 0, pcm.size) }
                    val pauseMs = (params.intervalMs - params.pulseDurationMs).coerceAtLeast(60L)
                    delay(pauseMs)
                }
            } finally {
                if (sessionSeq.get() == mySeq) {
                    isRunning = false
                }
                runCatching { track.pause() }
                runCatching { track.flush() }
                runCatching { track.release() }
            }
        }
    }

    @Synchronized
    fun stop() {
        sessionSeq.incrementAndGet()
        job?.cancel()
        job = null
        isRunning = false
    }
}
