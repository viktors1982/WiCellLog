package com.wicelllog.analyzer.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class SubnetCidrCalculatorTest {

    @Test
    fun calculatesStandardSlash24Correctly() {
        val info = SubnetCidrCalculator.calculate("192.168.1.42/24")
        assertNotNull(info)
        assertEquals("255.255.255.0", info!!.subnetMask)
        assertEquals("0.0.0.255", info.wildcardMask)
        assertEquals("192.168.1.0", info.networkAddress)
        assertEquals("192.168.1.255", info.broadcastAddress)
        assertEquals("192.168.1.1", info.firstUsableHost)
        assertEquals("192.168.1.254", info.lastUsableHost)
        assertEquals(254L, info.usableHosts)
    }

    @Test
    fun handlesSlash32AndSlash31PointToPointEdgeCases() {
        val host = SubnetCidrCalculator.calculate("10.0.0.5/32")
        assertNotNull(host)
        assertEquals(1L, host!!.usableHosts)
        assertEquals("10.0.0.5", host.firstUsableHost)
        assertEquals("10.0.0.5", host.lastUsableHost)

        val p2p = SubnetCidrCalculator.calculate("10.0.0.4/31")
        assertNotNull(p2p)
        assertEquals(2L, p2p!!.usableHosts)
        assertEquals("10.0.0.4", p2p.firstUsableHost)
        assertEquals("10.0.0.5", p2p.lastUsableHost)
    }

    @Test
    fun rejectsMalformedIpv4AndOutOfRangePrefix() {
        assertNull(SubnetCidrCalculator.calculate("999.168.1.1/24"))
        assertNull(SubnetCidrCalculator.calculate("192.168.1.1/33"))
        assertNull(SubnetCidrCalculator.calculate("not-an-ip/24"))
        assertNull(SubnetCidrCalculator.calculate("192.168.1.1/24/1"))
        assertNull(SubnetCidrCalculator.calculate("+192.168.1.1/24"))
        assertNull(SubnetCidrCalculator.calculate("192.168.1.1/+24"))
        assertNull(SubnetCidrCalculator.prefixFromNetmask("255.0.255.0"))
        assertEquals(22, SubnetCidrCalculator.prefixFromNetmask("255.255.252.0"))
    }

    @Test
    fun generateScanTargetsSafelyCapsLargeSubnetsTo254Hosts() {
        val targets = SubnetCidrCalculator.generateScanTargets("10.20.30.15", prefixLength = 16)
        assertEquals(254, targets.size)
        assertEquals("10.20.30.1", targets.first())
        assertEquals("10.20.30.254", targets.last())
    }
}
