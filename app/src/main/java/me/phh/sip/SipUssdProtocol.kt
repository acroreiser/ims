//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

/** USSD over IMS (3GPP TS 24.390): wire format only, no Android dependencies. */
object SipUssdProtocol {
    const val CONTENT_TYPE = "application/vnd.3gpp.ussd+xml"
    const val INFO_PACKAGE = "g.3gpp.ussd"
    const val BOUNDARY = "phh-ussd-boundary"

    // Values of ImsCallSession.USSD_MODE_*
    const val MODE_NOTIFY = 0
    const val MODE_REQUEST = 1

    // Supplementary service codes (TS 22.030). They are not USSD and stay on CS.
    private val SS_CODES = setOf(
        "002", "004", "03", "04", "05", "21", "30", "31", "33", "35", "43",
        "61", "62", "67", "76", "77", "300", "330", "331", "332", "333",
        "351", "353",
    )
    private val USSD_PATTERN = Regex("^[*#]{1,3}(\\d+)([*#][0-9*#]*)?#$")

    fun isUssdDialString(number: String): Boolean {
        val match = USSD_PATTERN.matchEntire(number.trim()) ?: return false
        val serviceCode = match.groupValues[1]
        // **04*old*new*new# and friends are SIM/PIN procedures too.
        return serviceCode !in SS_CODES && serviceCode !in setOf("042", "052")
    }

    fun requestUri(dialString: String, realm: String): String =
        "sip:${dialString.trim().replace("#", "%23")};phone-context=$realm@$realm;user=dialstring"

    fun xml(text: String? = null, notifyAck: Boolean = false, language: String = "en"): String =
        buildString {
            append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<ussd-data>\r\n")
            if (text != null) {
                append("<language>").append(language).append("</language>\r\n")
                append("<ussd-string>").append(escape(text)).append("</ussd-string>\r\n")
            }
            if (notifyAck) append("<anyExt><UnstructuredSS-Notify/></anyExt>\r\n")
            append("</ussd-data>\r\n")
        }

    fun inviteBody(dialString: String, localAddress: String, ipv6: Boolean, rtpPort: Int): String {
        val sdp = sdp(localAddress, ipv6, rtpPort)
        return "--$BOUNDARY\r\nContent-Type: application/sdp\r\n\r\n$sdp\r\n" +
            "--$BOUNDARY\r\nContent-Type: $CONTENT_TYPE\r\n" +
            "Content-Disposition: render;handling=optional\r\n\r\n${xml(dialString)}\r\n" +
            "--$BOUNDARY--\r\n"
    }

    fun sdp(localAddress: String, ipv6: Boolean, rtpPort: Int): String {
        val family = if (ipv6) "IP6" else "IP4"
        return listOf(
            "v=0",
            "o=- 1 1 IN $family $localAddress",
            "s=-",
            "c=IN $family $localAddress",
            "t=0 0",
            "m=audio $rtpPort RTP/AVP 96",
            "a=rtpmap:96 AMR/8000/1",
            "a=fmtp:96 octet-align=1",
            "a=inactive",
        ).joinToString("\r\n", postfix = "\r\n")
    }

    data class Payload(val text: String?, val errorCode: Int?, val isNotify: Boolean)

    /** Accepts a bare XML body or a multipart body containing it. */
    fun parse(body: ByteArray): Payload? {
        val all = String(body, Charsets.UTF_8)
        val start = all.indexOf("<ussd-data")
        val end = all.indexOf("</ussd-data>", start.coerceAtLeast(0))
        if (start < 0 || end < 0) return null
        val data = all.substring(start, end)
        fun element(name: String): String? =
            Regex("<$name(?:\\s[^>]*)?>(.*?)</$name>", RegexOption.DOT_MATCHES_ALL)
                .find(data)?.groupValues?.get(1)
        return Payload(
            text = element("ussd-string")?.let(::unescape),
            errorCode = element("error-code")?.trim()?.toIntOrNull(),
            isNotify = data.contains("UnstructuredSS-Notify"),
        )
    }

    private fun escape(s: String) =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    private val ENTITY = Regex("<!\\[CDATA\\[(.*?)]]>|&(#x[0-9a-fA-F]+|#\\d+|amp|lt|gt|quot|apos);",
        RegexOption.DOT_MATCHES_ALL)

    private fun unescape(s: String): String = ENTITY.replace(s) { m ->
        val entity = m.groups[2]?.value ?: return@replace m.groupValues[1]
        when (entity) {
            "amp" -> "&"
            "lt" -> "<"
            "gt" -> ">"
            "quot" -> "\""
            "apos" -> "'"
            else -> {
                val code = if (entity.startsWith("#x")) entity.drop(2).toIntOrNull(16)
                else entity.drop(1).toIntOrNull()
                if (code != null && Character.isValidCodePoint(code)) String(Character.toChars(code))
                else m.value
            }
        }
    }
}
