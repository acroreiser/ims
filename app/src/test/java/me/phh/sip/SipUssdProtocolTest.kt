package me.phh.sip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SipUssdProtocolTest {
    @Test
    fun detectsUssdButNotSupplementaryServices() {
        listOf("*111#", "*100*1#", "#100#").forEach { assertTrue(it, SipUssdProtocol.isUssdDialString(it)) }
        listOf("*21*123#", "##002#", "*#06#x", "*#21#", "**04*1*2*2#", "*31#123", "123", "*111").forEach {
            assertFalse(it, SipUssdProtocol.isUssdDialString(it))
        }
    }

    @Test
    fun roundTripsTextAndReadsMultipart() {
        val body = SipUssdProtocol.inviteBody("*1&<#", "10.0.0.1", false, 9).toByteArray()
        assertEquals("*1&<#", SipUssdProtocol.parse(body)?.text)
        val notify = SipUssdProtocol.parse(SipUssdProtocol.xml(notifyAck = true).toByteArray())!!
        assertTrue(notify.isNotify)
        assertEquals(null, notify.text)
    }
}
