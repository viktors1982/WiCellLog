package com.wicelllog.analyzer.network

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import com.wicelllog.analyzer.data.model.BleCoexistenceReport
import com.wicelllog.analyzer.data.model.BleScannedDevice
import com.wicelllog.analyzer.domain.ApexProtocolCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Feature #93: Opt-in Non-Root BLE Anti-Tracker (AirTag / SmartTag / Tile / Google Find My / Chipolo / Flipper Zero)
 * and 2.4 GHz ISM Coexistence Scanner.
 * Gracefully degrades when BLE hardware is absent, Bluetooth is off, or BLUETOOTH_SCAN is not granted.
 */
class BleSecurityScannerEngine(private val context: Context) {

    fun hasBleHardware(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

    fun hasBleScanPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_SCAN) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun scanNearbyBleDevices(durationMs: Long = 5_000L): BleCoexistenceReport =
        withContext(Dispatchers.IO) {
            if (!hasBleHardware()) {
                return@withContext BleCoexistenceReport(
                    bluetoothEnabled = false,
                    error = "Device has no Bluetooth LE hardware"
                )
            }
            if (!hasBleScanPermission()) {
                return@withContext BleCoexistenceReport(
                    permissionMissing = true,
                    error = "Bluetooth scan permission required"
                )
            }
            val bm = context.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            val adapter = bm?.adapter
            if (adapter == null || !adapter.isEnabled) {
                return@withContext BleCoexistenceReport(
                    bluetoothEnabled = false,
                    error = "Bluetooth is turned off"
                )
            }
            val scanner = adapter.bluetoothLeScanner
                ?: return@withContext BleCoexistenceReport(
                    bluetoothEnabled = false,
                    error = "BLE scanner unavailable"
                )

            val found = ConcurrentHashMap<String, BleScannedDevice>()
            val scanErrorCode = AtomicInteger(-1)
            val callback = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    processResult(result, found)
                }

                override fun onBatchScanResults(results: MutableList<ScanResult>) {
                    results.forEach { processResult(it, found) }
                }

                override fun onScanFailed(errorCode: Int) {
                    scanErrorCode.set(errorCode)
                }
            }

            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .build()

            try {
                scanner.startScan(null, settings, callback)
                delay(durationMs.coerceIn(1_500L, 10_000L))
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                return@withContext BleCoexistenceReport(
                    error = t.message ?: t.javaClass.simpleName
                )
            } finally {
                runCatching { scanner.stopScan(callback) }
            }

            val errCode = scanErrorCode.get()
            if (errCode != -1 && found.isEmpty()) {
                return@withContext BleCoexistenceReport(
                    bluetoothEnabled = true,
                    error = "BLE scan failed (code $errCode — wait 30s if throttled by Android)"
                )
            }

            val sorted = found.values.sortedWith(
                compareByDescending<BleScannedDevice> { it.isSuspiciousTracker }
                    .thenByDescending { it.rssiDbm }
            )
            val trackers = sorted.count { it.isSuspiciousTracker }
            val impact = ApexProtocolCodec.estimateBle24GhzCoexistenceImpactPct(sorted.map { it.rssiDbm })

            BleCoexistenceReport(
                devices = sorted,
                trackerCount = trackers,
                totalBleCount = sorted.size,
                ism24CongestionImpactPct = impact,
                bluetoothEnabled = true
            )
        }

    private fun processResult(result: ScanResult, store: ConcurrentHashMap<String, BleScannedDevice>) {
        val addr = result.device?.address?.uppercase(Locale.US) ?: return
        val record = result.scanRecord
        val name = record?.deviceName.orEmpty().trim()
        val mfgDataArray = record?.manufacturerSpecificData
        var mfgId: Int? = null
        var mfgPayload: ByteArray? = null
        if (mfgDataArray != null && mfgDataArray.size() > 0) {
            // Prioritize Apple (0x004C) if multiple manufacturer payloads exist
            val apple = mfgDataArray.get(0x004C)
            if (apple != null) {
                mfgId = 0x004C
                mfgPayload = apple
            } else {
                mfgId = mfgDataArray.keyAt(0)
                mfgPayload = mfgDataArray.valueAt(0)
            }
        }

        val uuids16 = mutableListOf<String>()
        record?.serviceUuids?.forEach { parcelUuid ->
            uuids16 += extractUuid16Hex(parcelUuid)
        }
        var feaaFirstByte: Int? = null
        record?.serviceData?.forEach { (parcelUuid, bytes) ->
            val hex16 = extractUuid16Hex(parcelUuid)
            if (hex16 !in uuids16) uuids16 += hex16
            if (hex16 == "FEAA" && bytes != null && bytes.isNotEmpty()) {
                feaaFirstByte = bytes[0].toInt() and 0xFF
            }
        }

        val (trackerType, suspicious) = ApexProtocolCodec.classifyBleAdvertisement(
            deviceName = name,
            manufacturerId = mfgId,
            manufacturerData = mfgPayload,
            serviceUuids16Hex = uuids16,
            feaaServiceDataFirstByte = feaaFirstByte
        )

        val isRand = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            runCatching { result.device?.addressType == BluetoothDevice.ADDRESS_TYPE_RANDOM }
                .getOrDefault(ApexProtocolCodec.isBleRandomAddress(addr))
        } else {
            ApexProtocolCodec.isBleRandomAddress(addr)
        }
        store[addr] = BleScannedDevice(
            address = addr,
            name = name,
            rssiDbm = result.rssi,
            trackerType = trackerType,
            isSuspiciousTracker = suspicious,
            isRandomizedAddress = isRand,
            manufacturerId = mfgId,
            serviceUuids = uuids16.distinct(),
            lastSeenMs = System.currentTimeMillis()
        )
    }

    private fun extractUuid16Hex(parcelUuid: ParcelUuid): String {
        val full = parcelUuid.uuid.toString().uppercase(Locale.US)
        // Standard Bluetooth Base UUID: 0000XXXX-0000-1000-8000-00805F9B34FB
        return if (full.length >= 8 && full.startsWith("0000")) full.substring(4, 8) else full.take(8)
    }
}
