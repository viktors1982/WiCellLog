package com.wicelllog.analyzer.ui

import android.content.Context
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.ActivityKind
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.BottleneckStatus
import com.wicelllog.analyzer.data.model.CellCongestionCategory
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.ClientIsolationReport
import com.wicelllog.analyzer.data.model.ClientIsolationStatus
import com.wicelllog.analyzer.data.model.DnsHijackStatus
import com.wicelllog.analyzer.data.model.FullStackActionCode
import com.wicelllog.analyzer.data.model.HappyEyeballsVerdict
import com.wicelllog.analyzer.data.model.HardeningCheckCode
import com.wicelllog.analyzer.data.model.MitmVerdict
import com.wicelllog.analyzer.data.model.NatVerdict
import com.wicelllog.analyzer.data.model.NtnReasonCode
import com.wicelllog.analyzer.data.model.NtnStatusReport
import com.wicelllog.analyzer.data.model.OptimizationRecommendation
import com.wicelllog.analyzer.data.model.RecommendationPriority
import com.wicelllog.analyzer.data.model.RogueApFinding
import com.wicelllog.analyzer.data.model.RogueApFindingType
import com.wicelllog.analyzer.data.model.RouterFindingCode
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.StickyClientReport
import com.wicelllog.analyzer.data.model.StickyClientStatus
import com.wicelllog.analyzer.data.model.StunNatType
import com.wicelllog.analyzer.data.model.WifiAdvisorCode
import com.wicelllog.analyzer.data.model.WifiAuditCheckCode
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import java.util.Locale

sealed class UiMessage {
    data class Text(@StringRes val resId: Int, val args: List<Any> = emptyList()) : UiMessage()
    data class Plural(@PluralsRes val resId: Int, val quantity: Int, val args: List<Any> = emptyList()) : UiMessage()
    data class TowerLocated(val source: CellLookupSource, val lat: Double, val lon: Double) : UiMessage()

    fun resolve(context: Context): String = when (this) {
        is Text -> if (args.isEmpty()) context.getString(resId) else context.getString(resId, *args.toTypedArray())
        is Plural -> if (args.isEmpty()) {
            context.resources.getQuantityString(resId, quantity, quantity)
        } else {
            context.resources.getQuantityString(resId, quantity, *args.toTypedArray())
        }
        is TowerLocated -> context.getString(
            R.string.banner_tower_located,
            localizedCellSource(context, source),
            "%.5f".format(Locale.US, lat),
            "%.5f".format(Locale.US, lon)
        )
    }
}

@StringRes
fun cellSourceResId(source: CellLookupSource): Int = when (source) {
    CellLookupSource.LOCAL_CACHE -> R.string.cell_source_cache
    CellLookupSource.OPENCELLID_CSV -> R.string.cell_source_ocid_csv
    CellLookupSource.BEACONDB -> R.string.cell_source_beacondb
    CellLookupSource.OPENCELLID_API -> R.string.cell_source_ocid_api
    CellLookupSource.RF_ESTIMATED -> R.string.cell_source_rf_est
    CellLookupSource.UNKNOWN -> R.string.cell_source_unknown
}

fun parseCellSourceOrNull(rawSource: String): CellLookupSource? =
    runCatching { CellLookupSource.valueOf(rawSource.trim().uppercase(Locale.US)) }.getOrNull()

fun localizedCellSource(context: Context, source: CellLookupSource): String =
    context.getString(cellSourceResId(source))

fun localizedCellSourceFromKey(context: Context, rawSource: String): String =
    parseCellSourceOrNull(rawSource)?.let { localizedCellSource(context, it) } ?: rawSource

@Composable
fun localizedCellSource(source: CellLookupSource): String =
    stringResource(cellSourceResId(source))

@Composable
fun localizedCellSourceFromKey(rawSource: String): String =
    parseCellSourceOrNull(rawSource)?.let { localizedCellSource(it) } ?: rawSource

@Composable
fun localizedWifiSecurity(level: WifiSecurityLevel): String = when (level) {
    WifiSecurityLevel.OWE -> stringResource(R.string.wifi_sec_level_owe)
    WifiSecurityLevel.WPA_PSK -> stringResource(R.string.wifi_sec_level_wpa)
    WifiSecurityLevel.WEP -> stringResource(R.string.wifi_sec_level_wep)
    WifiSecurityLevel.OPEN -> stringResource(R.string.wifi_sec_level_open)
    WifiSecurityLevel.UNKNOWN -> stringResource(R.string.wifi_sec_level_unknown)
    else -> level.label
}

@Composable
fun localizedRogueSeverity(severity: String): String = when (severity.uppercase(Locale.US)) {
    "HIGH" -> stringResource(R.string.wifi_rogue_sev_high)
    "MEDIUM" -> stringResource(R.string.wifi_rogue_sev_medium)
    "LOW" -> stringResource(R.string.wifi_rogue_sev_low)
    else -> severity
}

@Composable
fun localizedRogueReason(finding: RogueApFinding): String = when (finding.type) {
    RogueApFindingType.MIXED_ENCRYPTION -> stringResource(R.string.wifi_rogue_mixed_enc)
    RogueApFindingType.MULTIPLE_VENDORS -> stringResource(
        R.string.wifi_rogue_multi_vendor,
        finding.vendors.joinToString(", ")
    )
    RogueApFindingType.DEPRECATED_WEP -> stringResource(R.string.wifi_rogue_wep)
    RogueApFindingType.GENERIC -> finding.reason
}

@Composable
fun localizedBottleneckVerdict(res: BottleneckResult): String {
    val gw = res.gatewayAvgMs?.let { "%.1f".format(Locale.US, it) } ?: "—"
    val wan = res.wanAvgMs?.let { "%.1f".format(Locale.US, it) } ?: "—"
    return when (res.status) {
        BottleneckStatus.NO_WIFI_GATEWAY -> {
            val wanPart = res.wanAvgMs?.let { "${"%.1f".format(Locale.US, it)} ms" }
                ?: stringResource(R.string.bottleneck_unreachable)
            stringResource(R.string.bottleneck_no_gw, wanPart)
        }
        BottleneckStatus.GATEWAY_UNREACHABLE -> stringResource(R.string.bottleneck_gw_unreachable)
        BottleneckStatus.WAN_DOWN -> stringResource(R.string.bottleneck_wan_down, gw)
        BottleneckStatus.HIGH_LOCAL_WIFI_LATENCY -> stringResource(R.string.bottleneck_high_local, gw)
        BottleneckStatus.SLOW_WAN_BACKHAUL -> stringResource(R.string.bottleneck_slow_wan, gw, wan)
        BottleneckStatus.HEALTHY -> stringResource(R.string.bottleneck_healthy, gw, wan)
    }
}

@Composable
fun localizedDeviceType(deviceType: String): String = when (deviceType) {
    "Router / Gateway" -> stringResource(R.string.lan_dev_router)
    "This Android Device" -> stringResource(R.string.lan_dev_this_device)
    "Apple Device" -> stringResource(R.string.lan_dev_apple)
    "Network Gear" -> stringResource(R.string.lan_dev_network_gear)
    "Smart Home / IoT" -> stringResource(R.string.lan_dev_iot)
    "Network Printer" -> stringResource(R.string.lan_dev_printer)
    "IP Camera / NVR" -> stringResource(R.string.lan_dev_camera)
    "NAS / Storage" -> stringResource(R.string.lan_dev_nas)
    "Smart TV / Cast" -> stringResource(R.string.lan_dev_tv)
    "PC / Windows / SMB" -> stringResource(R.string.lan_dev_pc)
    "Linux / Server" -> stringResource(R.string.lan_dev_linux)
    "Web Device" -> stringResource(R.string.lan_dev_web)
    "LAN Host", "Host" -> stringResource(R.string.lan_dev_host)
    else -> deviceType
}

@Composable
fun localizedActivityKind(kind: ActivityKind): String = when (kind) {
    ActivityKind.STREAMING_4K -> stringResource(R.string.activity_streaming_4k)
    ActivityKind.ONLINE_GAMING -> stringResource(R.string.activity_gaming)
    ActivityKind.VIDEO_CALL -> stringResource(R.string.activity_video_call)
    ActivityKind.VOIP_CALL -> stringResource(R.string.activity_voip)
}

@Composable
fun localizedSpeedPhase(phase: SpeedTestPhase): String = when (phase) {
    SpeedTestPhase.IDLE -> stringResource(R.string.tools_bloat_phase_idle)
    SpeedTestPhase.BASELINE_PING -> stringResource(R.string.tools_bloat_phase_ping)
    SpeedTestPhase.DOWNLOAD_LOADED -> stringResource(R.string.tools_bloat_phase_dl)
    SpeedTestPhase.UPLOAD_LOADED -> stringResource(R.string.tools_bloat_phase_ul)
    SpeedTestPhase.COMPLETED -> stringResource(R.string.tools_bloat_phase_done)
    SpeedTestPhase.FAILED -> stringResource(R.string.tools_bloat_phase_fail)
}

@Composable
fun localizedNatVerdict(verdict: NatVerdict): String = when (verdict) {
    NatVerdict.DIRECT_PUBLIC -> stringResource(R.string.nat_verdict_direct)
    NatVerdict.SINGLE_NAT_CLEAN -> stringResource(R.string.nat_verdict_single)
    NatVerdict.CGNAT_DETECTED -> stringResource(R.string.nat_verdict_cgnat)
    NatVerdict.DOUBLE_NAT_DETECTED -> stringResource(R.string.nat_verdict_double)
    NatVerdict.CAPTIVE_PORTAL -> stringResource(R.string.nat_verdict_captive)
    NatVerdict.OFFLINE -> stringResource(R.string.nat_verdict_offline)
}

@Composable
fun localizedRouterFinding(code: RouterFindingCode): String = when (code) {
    RouterFindingCode.TELNET_OPEN -> stringResource(R.string.router_find_telnet)
    RouterFindingCode.FTP_OPEN -> stringResource(R.string.router_find_ftp)
    RouterFindingCode.HTTP_ADMIN_OPEN -> stringResource(R.string.router_find_http)
    RouterFindingCode.SMB_OPEN -> stringResource(R.string.router_find_smb)
    RouterFindingCode.UPNP_EXPOSED -> stringResource(R.string.router_find_upnp)
    RouterFindingCode.SNMP_OPEN -> stringResource(R.string.router_find_snmp)
    RouterFindingCode.TR069_OPEN -> stringResource(R.string.router_find_tr069)
    RouterFindingCode.WINBOX_OPEN -> stringResource(R.string.router_find_winbox)
    RouterFindingCode.WEAK_WIFI_SECURITY -> stringResource(R.string.router_find_weak_wifi)
    RouterFindingCode.WPS_ENABLED -> stringResource(R.string.router_find_wps)
}

@Composable
fun localizedWifiRecommendation(rec: OptimizationRecommendation): String = when (rec.code) {
    WifiAdvisorCode.BAND_24_WIDE_40MHZ -> stringResource(R.string.wifi_adv_24_40mhz, rec.detailArg1)
    WifiAdvisorCode.BAND_24_NON_STANDARD_CHANNEL -> stringResource(R.string.wifi_adv_24_nonstd, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.BAND_6_NON_PSC_CHANNEL -> stringResource(R.string.wifi_adv_6_nonpsc, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.BAND_5_DFS_ALTERNATIVE -> stringResource(R.string.wifi_adv_5_dfs, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.MESH_MISSING_FAST_ROAM -> stringResource(R.string.wifi_adv_mesh_kvr, rec.detailArg1)
    WifiAdvisorCode.MISSING_PMF_80211W -> stringResource(R.string.wifi_adv_pmf)
    WifiAdvisorCode.WPS_ENABLED -> stringResource(R.string.wifi_adv_wps)
    WifiAdvisorCode.HIGH_QBSS_AIRTIME_LOAD -> stringResource(R.string.wifi_adv_qbss, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.STICKY_CLIENT_ROAM -> stringResource(R.string.wifi_adv_sticky, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.BAND_STEER_TO_5_OR_6GHZ -> stringResource(R.string.wifi_adv_band_steer, rec.detailArg1, rec.detailArg2)
    WifiAdvisorCode.WEAK_ENCRYPTION -> stringResource(R.string.wifi_adv_weak_sec, rec.detailArg1)
    WifiAdvisorCode.HIGH_ADJACENT_INTERFERENCE -> stringResource(R.string.wifi_adv_adj_int, rec.detailArg1)
    WifiAdvisorCode.CHANNEL_CHANGE_RECOMMENDED -> stringResource(R.string.wifi_adv_ch_change, rec.detailArg1, rec.detailArg2)
}

@Composable
fun localizedStickyClientStatus(rep: StickyClientReport): String = when (rep.status) {
    StickyClientStatus.NOT_CONNECTED -> stringResource(R.string.wifi_sticky_status_disconnected)
    StickyClientStatus.OPTIMAL -> stringResource(R.string.wifi_sticky_status_optimal)
    StickyClientStatus.BAND_STEERING_AVAILABLE -> stringResource(
        R.string.wifi_sticky_status_band_steer,
        rep.betterCandidateBand?.label.orEmpty(),
        rep.betterCandidateChannel ?: 0,
        rep.betterCandidateRssiDbm ?: 0
    )
    StickyClientStatus.STICKY_CLIENT_DETECTED -> stringResource(
        R.string.wifi_sticky_status_detected,
        rep.betterCandidateBand?.label.orEmpty(),
        rep.betterCandidateChannel ?: 0,
        rep.betterCandidateRssiDbm ?: 0,
        rep.gainDb
    )
    StickyClientStatus.CONGESTED_AP_ROAM_RECOMMENDED -> stringResource(
        R.string.wifi_sticky_status_congested,
        rep.betterCandidateBand?.label.orEmpty(),
        rep.betterCandidateChannel ?: 0
    )
}

@Composable
fun localizedDnsHijackStatus(status: DnsHijackStatus): String = when (status) {
    DnsHijackStatus.CLEAN -> stringResource(R.string.dns_hijack_clean)
    DnsHijackStatus.NXDOMAIN_HIJACKED -> stringResource(R.string.dns_hijack_nxdomain)
    DnsHijackStatus.PORT53_INTERCEPTED -> stringResource(R.string.dns_hijack_port53)
    DnsHijackStatus.DNSSEC_NOT_VALIDATED -> stringResource(R.string.dns_hijack_nodnssec)
    DnsHijackStatus.INCONCLUSIVE -> stringResource(R.string.dns_hijack_inconclusive)
}

@Composable
fun localizedCellCongestionCategory(cat: CellCongestionCategory): String = when (cat) {
    CellCongestionCategory.CLEAR_UNLOADED -> stringResource(R.string.cell_cong_clear)
    CellCongestionCategory.MODERATE_LOAD -> stringResource(R.string.cell_cong_moderate)
    CellCongestionCategory.CONGESTED_TOWER -> stringResource(R.string.cell_cong_congested)
    CellCongestionCategory.INTERFERENCE_LIMITED -> stringResource(R.string.cell_cong_interference)
    CellCongestionCategory.COVERAGE_LIMITED -> stringResource(R.string.cell_cong_coverage)
    CellCongestionCategory.UNKNOWN -> stringResource(R.string.cell_cong_unknown)
}

@Composable
fun localizedFullStackAction(code: FullStackActionCode): String = when (code) {
    FullStackActionCode.WIFI_CHANGE_CHANNEL -> stringResource(R.string.opt_action_wifi_channel)
    FullStackActionCode.WIFI_SWITCH_TO_5_OR_6GHZ -> stringResource(R.string.opt_action_wifi_5_6ghz)
    FullStackActionCode.WIFI_ROAM_STICKY_CLIENT -> stringResource(R.string.opt_action_wifi_sticky)
    FullStackActionCode.WIFI_DISABLE_WPS_OR_WEAK_SEC -> stringResource(R.string.opt_action_wifi_security)
    FullStackActionCode.WIFI_ENABLE_LOW_LATENCY -> stringResource(R.string.opt_action_wifi_low_lat)
    FullStackActionCode.LAN_HIGH_LOCAL_LAG -> stringResource(R.string.opt_action_lan_lag)
    FullStackActionCode.WAN_BUFFERBLOAT_SQM -> stringResource(R.string.opt_action_wan_sqm)
    FullStackActionCode.DNS_ENABLE_ENCRYPTED_PRIVATE_DNS -> stringResource(R.string.opt_action_dns_private)
    FullStackActionCode.DNS_HIJACK_OR_DNSSEC_WARN -> stringResource(R.string.opt_action_dns_hijack)
    FullStackActionCode.NAT_STRICT_OR_CGNAT_WARN -> stringResource(R.string.opt_action_nat_strict)
    FullStackActionCode.CELL_TOWER_CONGESTION -> stringResource(R.string.opt_action_cell_congestion)
    FullStackActionCode.CELL_WEAK_SIGNAL_ANTENNA -> stringResource(R.string.opt_action_cell_antenna)
    FullStackActionCode.ALL_SYSTEMS_OPTIMAL -> stringResource(R.string.opt_action_all_optimal)
}

@Composable
fun localizedPriority(priority: RecommendationPriority): String = when (priority) {
    RecommendationPriority.CRITICAL -> stringResource(R.string.priority_critical)
    RecommendationPriority.HIGH -> stringResource(R.string.priority_high)
    RecommendationPriority.MEDIUM -> stringResource(R.string.priority_medium)
    RecommendationPriority.TIP -> stringResource(R.string.priority_tip)
}

@Composable
fun localizedNtnReason(ntn: NtnStatusReport): String = when (ntn.reasonCode) {
    NtnReasonCode.NO_CELL_LINK -> stringResource(R.string.cell_ntn_reason_none)
    NtnReasonCode.ANDROID_NTN_SERVICE_STATE -> stringResource(R.string.cell_ntn_reason_android)
    NtnReasonCode.NTN_BAND_SIGNATURE -> stringResource(R.string.cell_ntn_reason_band, ntn.detailArg)
    NtnReasonCode.SATELLITE_OPERATOR -> stringResource(R.string.cell_ntn_reason_operator, ntn.detailArg)
    NtnReasonCode.TERRESTRIAL -> stringResource(R.string.cell_ntn_reason_terrestrial, ntn.detailArg)
}

@Composable
fun localizedStunNatLabel(natType: StunNatType): String = when (natType) {
    StunNatType.OPEN_PUBLIC -> stringResource(R.string.tools_stun_nat_open)
    StunNatType.FULL_CONE -> stringResource(R.string.tools_stun_nat_full_cone)
    StunNatType.RESTRICTED_CONE -> stringResource(R.string.tools_stun_nat_restricted)
    StunNatType.SYMMETRIC_NAT -> stringResource(R.string.tools_stun_nat_symmetric)
    StunNatType.UDP_BLOCKED -> stringResource(R.string.tools_stun_nat_blocked)
}

@Composable
fun localizedWifiAuditCheck(code: WifiAuditCheckCode): String = when (code) {
    WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT -> stringResource(R.string.audit_chk_wpa3)
    WifiAuditCheckCode.PMF_REQUIRED_80211W -> stringResource(R.string.audit_chk_pmf)
    WifiAuditCheckCode.WPS_DISABLED -> stringResource(R.string.audit_chk_wps)
    WifiAuditCheckCode.LEGACY_CIPHER_PURGE -> stringResource(R.string.audit_chk_tkip)
    WifiAuditCheckCode.NO_EVIL_TWIN_CLONES -> stringResource(R.string.audit_chk_eviltwin)
    WifiAuditCheckCode.COUNTRY_CODE_CONSISTENT -> stringResource(R.string.audit_chk_country)
    WifiAuditCheckCode.VENDOR_IE_MINIMIZED -> stringResource(R.string.audit_chk_vendorie)
    WifiAuditCheckCode.OWE_OPEN_PROTECTION -> stringResource(R.string.audit_chk_owe)
    WifiAuditCheckCode.BEACON_FAST_ROAM_HARDENED -> stringResource(R.string.audit_chk_fastroam)
}

@Composable
fun localizedMitmVerdict(verdict: MitmVerdict): String = when (verdict) {
    MitmVerdict.SAFE -> stringResource(R.string.apex_mitm_safe)
    MitmVerdict.CAUTION -> stringResource(R.string.apex_mitm_caution)
    MitmVerdict.HOSTILE_MITM_SUSPECTED -> stringResource(R.string.apex_mitm_hostile)
    MitmVerdict.OFFLINE -> stringResource(R.string.apex_mitm_offline)
}

@Composable
fun localizedHardeningCheck(code: HardeningCheckCode): String = when (code) {
    HardeningCheckCode.SECURITY_PATCH_AGE -> stringResource(R.string.hard_chk_patch)
    HardeningCheckCode.USER_INSTALLED_CA -> stringResource(R.string.hard_chk_user_ca)
    HardeningCheckCode.SYSTEM_HTTP_PROXY -> stringResource(R.string.hard_chk_proxy)
    HardeningCheckCode.PRIVATE_DNS_DOT -> stringResource(R.string.hard_chk_private_dns)
    HardeningCheckCode.VPN_TUNNEL_ACTIVE -> stringResource(R.string.hard_chk_vpn)
    HardeningCheckCode.ADB_DEBUGGING_STATE -> stringResource(R.string.hard_chk_adb)
    HardeningCheckCode.WIFI_MAC_RANDOMIZED -> stringResource(R.string.hard_chk_mac)
}

@Composable
fun localizedHappyEyeballsVerdict(verdict: HappyEyeballsVerdict): String = when (verdict) {
    HappyEyeballsVerdict.IPV6_FASTER -> stringResource(R.string.apex_he_v6_faster)
    HappyEyeballsVerdict.IPV4_FASTER -> stringResource(R.string.apex_he_v4_faster)
    HappyEyeballsVerdict.PARITY -> stringResource(R.string.apex_he_parity)
    HappyEyeballsVerdict.IPV6_BROKEN -> stringResource(R.string.apex_he_v6_broken)
    HappyEyeballsVerdict.IPV4_ONLY -> stringResource(R.string.apex_he_v4_only)
    HappyEyeballsVerdict.OFFLINE -> stringResource(R.string.apex_he_offline)
}

@Composable
fun localizedClientIsolation(report: ClientIsolationReport): String = when (report.status) {
    ClientIsolationStatus.ISOLATED -> stringResource(R.string.apex_isolation_isolated)
    ClientIsolationStatus.PARTIAL_MULTICAST_VISIBLE -> stringResource(R.string.apex_isolation_partial)
    ClientIsolationStatus.LATERAL_EXPOSED -> stringResource(R.string.apex_isolation_exposed, report.reachableSiblingHosts)
    ClientIsolationStatus.UNKNOWN -> stringResource(R.string.apex_isolation_unknown)
}
