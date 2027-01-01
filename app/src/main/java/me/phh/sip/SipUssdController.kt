//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import android.os.Handler
import android.telephony.Rlog
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

interface SipUssdListener {
    fun onUssdStarted()
    fun onUssdMessage(mode: Int, text: String)
    fun onUssdTerminated()
    /** The request did not reach a usable dialog: the framework may retry over CS. */
    fun onUssdFailed(reason: String)
}

/** Holds events of a network-initiated dialog until the framework accepts it. */
class SipUssdDeferredListener : SipUssdListener {
    private var target: SipUssdListener? = null
    private val pending = mutableListOf<(SipUssdListener) -> Unit>()

    @Synchronized
    fun attach(listener: SipUssdListener) {
        target = listener
        pending.forEach { it(listener) }
        pending.clear()
    }

    @Synchronized
    private fun emit(event: (SipUssdListener) -> Unit) {
        target?.let(event) ?: pending.add(event)
    }

    override fun onUssdStarted() = emit { it.onUssdStarted() }
    override fun onUssdMessage(mode: Int, text: String) = emit { it.onUssdMessage(mode, text) }
    override fun onUssdTerminated() = emit { it.onUssdTerminated() }
    override fun onUssdFailed(reason: String) = emit { it.onUssdFailed(reason) }
}

/** What the controller needs from SipHandler, sampled when the INVITE is built. */
data class SipUssdContext(
    val commonHeaders: SipHeadersMap,
    val contact: String,
    val mySip: String,
    val realm: String,
    val localAddress: String,
    val ipv6: Boolean,
    val accessNetworkHeaders: SipHeadersMap,
    val securityAgreement: Boolean,
)

/** One USSD dialog at a time. */
class SipUssdController(
    private val tag: String,
    private val handler: Handler,
    private val send: (ByteArray, String) -> Boolean,
    private val setResponseCallback: (String, (SipResponse) -> Boolean) -> Unit,
) {
    private class Session(
        val listener: SipUssdListener,
        val context: SipUssdContext,
        val callId: String,
        var localParty: List<String>,
        var remoteParty: List<String>,
        var remoteTarget: String,
        /** Our INVITE; null when the network started the dialog. */
        val invite: SipRequest? = null,
    ) {
        val cseq = AtomicInteger(if (invite != null) 2 else 1)
        /** 200 OK for a network INVITE, resent until the ACK arrives. */
        var answer: ByteArray? = null
        var acked = false
        var ackNotify = false
        var route: List<String>? = null
        var confirmed = false
        var cancelled = false
        var timeout: Runnable? = null
    }

    private var session: Session? = null

    fun start(dialString: String, context: SipUssdContext?, listener: SipUssdListener) {
        thread {
            synchronized(this) {
                if (context == null || session != null) {
                    listener.onUssdFailed("IMS not ready or USSD already in progress")
                    return@thread
                }
                val securityHeaders =
                    if (context.securityAgreement) "Require: sec-agree\nProxy-Require: sec-agree" else ""
                // RTP is never started; the discard port keeps the offer well formed.
                val body = SipUssdProtocol.inviteBody(
                    dialString, context.localAddress, context.ipv6, 9,
                ).toByteArray(Charsets.UTF_8)
                val uri = SipUssdProtocol.requestUri(dialString, context.realm)
                val headers = context.commonHeaders + """
                    From: <${context.mySip}>
                    To: <$uri>
                    P-Preferred-Identity: <${context.mySip}>
                    Contact: ${context.contact}
                    Call-ID: ${randomBytes(12).joinToString("") { "%02x".format(it) }}
                    CSeq: 1 INVITE
                    Allow: INVITE, ACK, CANCEL, BYE, INFO
                    Recv-Info: ${SipUssdProtocol.INFO_PACKAGE}
                    Accept: application/sdp, application/3gpp-ims+xml, ${SipUssdProtocol.CONTENT_TYPE}
                    Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
                    P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel
                    Content-Type: multipart/mixed;boundary=${SipUssdProtocol.BOUNDARY}
                    $securityHeaders
                    """.lines().map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")
                    .toSipHeadersMap() + context.accessNetworkHeaders
                val invite = SipRequest(SipMethod.INVITE, uri, headers, body)
                val s = Session(
                    listener, context, invite.headers["call-id"]!![0],
                    localParty = invite.headers["from"]!!,
                    remoteParty = invite.headers["to"]!!,
                    remoteTarget = uri,
                    invite = invite,
                )
                session = s
                setResponseCallback(s.callId) { response -> onResponse(s, response); false }
                arm(s, INVITE_TIMEOUT_MS)
                if (!send(invite.toByteArray(), "USSD INVITE")) fail(s, "USSD INVITE write failed")
            }
        }
    }

    /** Reply to a network menu. */
    fun reply(text: String) {
        thread {
            synchronized(this) {
                val s = session?.takeIf { it.confirmed } ?: return@thread
                sendInfo(s, SipUssdProtocol.xml(text))
                arm(s, DIALOG_TIMEOUT_MS)
            }
        }
    }

    fun terminate() {
        thread {
            synchronized(this) {
                val s = session ?: return@thread
                if (s.confirmed) {
                    sendBye(s)
                    finish(s)
                    s.listener.onUssdTerminated()
                } else {
                    // CANCEL reuses the INVITE Via branch and CSeq number.
                    val invite = s.invite ?: return@thread
                    s.cancelled = true
                    val headers = invite.headers - "content-type" - "content-length" -
                        "require" - "proxy-require" + ("cseq" to listOf("1 CANCEL"))
                    send(SipRequest(SipMethod.CANCEL, invite.destination, headers).toByteArray(), "USSD CANCEL")
                    arm(s, CANCEL_TIMEOUT_MS)
                }
            }
        }
    }

    /** Registration or transport is gone. */
    @Synchronized
    fun abort(reason: String) {
        val s = session ?: return
        fail(s, reason)
    }

    @Synchronized
    private fun onResponse(s: Session, response: SipResponse) {
        val method = response.headers["cseq"]?.firstOrNull()?.substringAfter(' ')?.trim()
        if (method != "INVITE" || response.statusCode < 200) return
        val to = response.headers["to"]?.firstOrNull()

        if (response.statusCode >= 300) {
            // ACK to a failure belongs to the INVITE transaction: same branch and URI.
            val invite = s.invite ?: return
            val headers = invite.headers - "content-type" - "content-length" -
                "require" - "proxy-require" + ("cseq" to listOf("1 ACK")) +
                ("to" to listOfNotNull(to))
            send(SipRequest(SipMethod.ACK, invite.destination, headers).toByteArray(), "USSD failure ACK")
            if (session !== s) return
            if (s.cancelled) {
                finish(s)
                s.listener.onUssdTerminated()
            } else {
                fail(s, "SIP ${response.statusCode}")
            }
            return
        }

        response.headers["to"]?.let { s.remoteParty = it }
        response.headers["contact"]?.firstOrNull()?.let { s.remoteTarget = extractDestinationFromContact(it) }
        s.route = outgoingDialogRouteSet(response.headers).takeIf { it.isNotEmpty() }
        // Every retransmitted 200 OK has to be acknowledged again.
        send(dialogRequest(s, SipMethod.ACK, 1).toByteArray(), "USSD ACK")
        if (session !== s || s.confirmed) return
        s.confirmed = true
        if (s.cancelled) {
            sendBye(s)
            finish(s)
            s.listener.onUssdTerminated()
            return
        }
        arm(s, DIALOG_TIMEOUT_MS)
        s.listener.onUssdStarted()
    }

    /**
     * Network-initiated USSD (TS 24.390 4.5.4): answer at once, let the framework
     * pick the dialog up afterwards. @return 0 if the response was written here.
     */
    @Synchronized
    fun handleInvite(
        request: SipRequest,
        context: SipUssdContext?,
        respond: (ByteArray) -> Boolean,
        notifyIncoming: (SipUssdDeferredListener) -> Boolean,
    ): Int {
        val callId = request.headers["call-id"]?.firstOrNull() ?: return 480
        session?.let { current ->
            if (current.callId != callId) return 486
            current.answer?.let { respond(it) }
            return 0
        }
        val from = request.headers["from"] ?: return 480
        val to = request.headers["to"]?.firstOrNull() ?: return 480
        val contact = request.headers["contact"]?.firstOrNull() ?: return 480
        val payload = SipUssdProtocol.parse(request.body) ?: return 488
        val text = payload.text ?: return 488
        if (context == null) return 480

        val localTo = "$to;tag=${randomBytes(6).joinToString("") { "%02x".format(it) }}"
        val listener = SipUssdDeferredListener()
        val s = Session(
            listener, context, callId,
            localParty = listOf(localTo),
            remoteParty = from,
            remoteTarget = extractDestinationFromContact(contact),
        )
        s.route = recordRouteValues(request.headers).takeIf { it.isNotEmpty() }
        s.confirmed = true
        s.ackNotify = payload.isNotify
        val headers = request.headers.filter { (k, _) ->
            k in listOf("via", "from", "call-id", "cseq", "record-route")
        } + mapOf(
            "to" to listOf(localTo),
            "contact" to listOf(context.contact),
            "allow" to listOf("INVITE, ACK, CANCEL, BYE, INFO"),
            "recv-info" to listOf(SipUssdProtocol.INFO_PACKAGE),
            "content-type" to listOf("application/sdp"),
        )
        val sdp = SipUssdProtocol.sdp(context.localAddress, context.ipv6, 9)
        val answer = SipResponse(200, "OK", headers, sdp.toByteArray()).toByteArray()
        s.answer = answer
        session = s
        if (!respond(answer)) {
            finish(s)
            return 0
        }
        listener.onUssdMessage(
            if (payload.isNotify) SipUssdProtocol.MODE_NOTIFY else SipUssdProtocol.MODE_REQUEST,
            text,
        )
        arm(s, DIALOG_TIMEOUT_MS)
        retransmitAnswer(s, respond, ANSWER_RETRY_MS)
        thread {
            if (!notifyIncoming(listener)) {
                Rlog.w(tag, "Framework rejected network-initiated USSD")
                terminate()
            }
        }
        return 0
    }

    private fun retransmitAnswer(s: Session, respond: (ByteArray) -> Boolean, delayMs: Long) {
        handler.postDelayed({
            thread {
                synchronized(this) {
                    if (session === s && !s.acked && delayMs <= ANSWER_RETRY_LIMIT_MS) {
                        s.answer?.let { respond(it) }
                        retransmitAnswer(s, respond, delayMs * 2)
                    }
                }
            }
        }, delayMs)
    }

    /** @return true if the ACK belongs to the USSD dialog; it must not be answered. */
    @Synchronized
    fun handleAck(request: SipRequest): Boolean {
        val s = sessionFor(request) ?: return false
        s.acked = true
        if (s.ackNotify) {
            s.ackNotify = false
            thread { synchronized(this) { if (session === s) sendInfo(s, SipUssdProtocol.xml(notifyAck = true)) } }
        }
        return true
    }

    /** A CANCEL after our final response has no effect (RFC 3261 9.2). */
    @Synchronized
    fun handleCancel(request: SipRequest): Int? = sessionFor(request)?.let { 200 }

    /** @return a status code if the request belongs to the USSD dialog, else null. */
    @Synchronized
    fun handleInfo(request: SipRequest): Int? {
        val s = sessionFor(request) ?: return null
        val payload = SipUssdProtocol.parse(request.body) ?: return 200
        val text = payload.text
        if (text != null) {
            val mode = if (payload.isNotify) SipUssdProtocol.MODE_NOTIFY else SipUssdProtocol.MODE_REQUEST
            s.listener.onUssdMessage(mode, text)
        }
        arm(s, DIALOG_TIMEOUT_MS)
        if (payload.isNotify) {
            // Sent after the dispatcher has written the 200 OK for this INFO.
            handler.postDelayed({
                thread {
                    synchronized(this) {
                        if (session === s) sendInfo(s, SipUssdProtocol.xml(notifyAck = true))
                    }
                }
            }, NOTIFY_ACK_DELAY_MS)
        }
        return 200
    }

    @Synchronized
    fun handleBye(request: SipRequest): Int? {
        val s = sessionFor(request) ?: return null
        val payload = SipUssdProtocol.parse(request.body)
        finish(s)
        val text = payload?.text
        if (text != null) s.listener.onUssdMessage(SipUssdProtocol.MODE_NOTIFY, text)
        if (text == null && payload?.errorCode != null) {
            s.listener.onUssdFailed("USSD error-code ${payload.errorCode}")
        } else {
            s.listener.onUssdTerminated()
        }
        return 200
    }

    private fun sessionFor(request: SipRequest): Session? =
        session?.takeIf { it.callId == request.headers["call-id"]?.firstOrNull() }

    private fun dialogRequest(
        s: Session,
        method: SipMethod,
        cseq: Int,
        extra: SipHeadersMap = emptyMap(),
        body: ByteArray = ByteArray(0),
    ): SipRequest {
        val common = s.context.commonHeaders
        var headers = common - "route" - "from" - "to" - "require" - "proxy-require" -
            "content-type" - "content-length" - "p-access-network-info" +
            ("from" to s.localParty) +
            ("to" to s.remoteParty) +
            ("call-id" to listOf(s.callId)) +
            ("cseq" to listOf("$cseq $method")) +
            ("contact" to listOf(s.context.contact))
        s.route?.let { headers = headers + ("route" to it) }
        if (common["security-verify"] != null) headers = headers + ("require" to listOf("sec-agree"))
        return SipRequest(method, s.remoteTarget, headers + extra, body)
    }

    private fun sendInfo(s: Session, xml: String) {
        val extra = """
            Info-Package: ${SipUssdProtocol.INFO_PACKAGE}
            Content-Type: ${SipUssdProtocol.CONTENT_TYPE}
            Content-Disposition: Info-Package
            """.trimIndent().toSipHeadersMap()
        val request = dialogRequest(s, SipMethod.INFO, s.cseq.getAndIncrement(), extra, xml.toByteArray())
        if (!send(request.toByteArray(), "USSD INFO")) fail(s, "USSD INFO write failed")
    }

    private fun sendBye(s: Session) {
        send(dialogRequest(s, SipMethod.BYE, s.cseq.getAndIncrement()).toByteArray(), "USSD BYE")
    }

    private fun arm(s: Session, delayMs: Long) {
        s.timeout?.let(handler::removeCallbacks)
        val runnable = Runnable {
            thread {
                synchronized(this) {
                    if (session === s) {
                        Rlog.w(tag, "USSD timeout, confirmed=${s.confirmed}")
                        if (s.confirmed) sendBye(s)
                        fail(s, "USSD timeout")
                    }
                }
            }
        }
        s.timeout = runnable
        handler.postDelayed(runnable, delayMs)
    }

    private fun finish(s: Session) {
        s.timeout?.let(handler::removeCallbacks)
        if (session === s) session = null
    }

    private fun fail(s: Session, reason: String) {
        if (session !== s) return
        Rlog.w(tag, "USSD failed: $reason")
        finish(s)
        s.listener.onUssdFailed(reason)
    }

    private companion object {
        const val ANSWER_RETRY_MS = 500L
        const val ANSWER_RETRY_LIMIT_MS = 4_000L
        const val INVITE_TIMEOUT_MS = 20_000L
        const val CANCEL_TIMEOUT_MS = 5_000L
        const val DIALOG_TIMEOUT_MS = 120_000L
        const val NOTIFY_ACK_DELAY_MS = 300L
    }
}
