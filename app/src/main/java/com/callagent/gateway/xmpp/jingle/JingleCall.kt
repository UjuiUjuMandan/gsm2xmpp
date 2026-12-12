// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * gsm2xmpp — XMPP component SMS bridge for the GSM gateway.
 * Copyright (C) 2026 gsm2xmpp contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 */
package com.callagent.gateway.xmpp.jingle

import android.content.Context
import android.telecom.Call
import com.callagent.gateway.rtp.DtmfDetector
import com.callagent.gateway.rtp.RtpPacket
import com.callagent.gateway.rtp.RtpSession
import com.callagent.gateway.rtp.SrtpContext
import com.callagent.gateway.xmpp.XmlEl
import com.callagent.gateway.xmpp.XmppTransport
import com.callagent.gateway.gsm.GsmCallManager
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** XML escaping for stanza building — the same rule the SIP builder uses,
 *  in one place for both classes of this file. */
internal fun esc(s: String): String = s
    .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    .replace("'", "&apos;").replace("\"", "&quot;")

/** XEP-0353 jingle-message, revision 0 — the namespace this
 *  Conversations fork's RtpCapability checks before it lets a call
 *  be proposed at all. */
internal const val jingleMessageNs = "urn:xmpp:jingle-message:0"


/**
 * Jingle (XEP-0166/0167/0176/0320) calls bridged into the GSM network —
 * the piece that retires the SIP call path.
 *
 * Two directions, one machine:
 *
 *  Inbound:  a GSM call rings; the gateway offers it to the owner as
 *            session-initiate from the caller's number-JID; Conversations
 *            rings; on session-accept the GSM call is answered and the
 *            media stack — ICE, DTLS-SRTP, the same RtpSession the SIP
 *            path uses — comes up under it.
 *
 *  Outbound: the owner calls a number-JID; session-initiate arrives;
 *            the gateway dials the number over GSM; when the handset
 *            answers, session-accept goes back and media flows the other
 *            way round.
 *
 * The signalling is answered iq-by-iq rather than kept in a session
 * store: one call at a time is all a GSM radio has, so one call is all
 * this keeps.  Everything the remote needs to check us — ufrag, pwd,
 * fingerprint, candidates — travels in initiate/accept with candidates
 * trickled by transport-info when the TURN allocation lands late.
 */
class JingleManager(
    private val context: Context,
    private val transport: () -> XmppTransport?,
    private val owner: () -> String,
    /** TURN as (host, port, secret), or null for a LAN-only gateway. */
    private val turn: () -> Triple<String, Int, String>?,
    private val logFn: (String) -> Unit
) {
    @Volatile var active: JingleCall? = null
        private set

    private val gsmListener = object : GsmCallManager.Listener {
        override fun onIncomingGsmCall(call: Call, number: String) {
            val cur = active
            if (cur != null && cur.phase != JingleCall.Phase.ENDED) {
                log("JINGLE: GSM call from $number while a Jingle call is active — rejecting GSM")
                GsmCallManager.rejectCall(call)
                return
            }
            // The number as it will appear in the component's JID space:
            // digits only, so the JID is +<digits>@domain however the
            // carrier writes the caller ID.
            val digits = number.filter { it.isDigit() }
            val c = JingleCall(this@JingleManager, JingleCall.Direction.GSM_IN, digits,
                UUID.randomUUID().toString())
            active = c
            c.startIncoming(call)
        }

        override fun onGsmCallActive(call: Call) {
            active?.onGsmActive(call)
        }

        override fun onGsmCallStateChanged(call: Call, state: Int) {
            active?.onGsmStateChanged(call, state)
        }

        override fun onGsmCallEnded(call: Call) {
            active?.onGsmEnded(call)
        }
    }

    @Volatile private var attached = false

    fun start() {
        attached = true
        DtlsSrtp.initialize(context)
        GsmCallManager.listener = gsmListener
        log("JINGLE: call bridge armed — GSM calls now ring Conversations")
    }

    fun stop() {
        attached = false
        active?.endRemote("success", "bridge stopped")
        active = null
        if (GsmCallManager.listener === gsmListener) GsmCallManager.listener = null
    }

    /** One iq carrying a <jingle> element, already routed here by the
     *  service's stanza dispatch.  Returns the XML of the iq result to
     *  write back, or null when the iq needs no answer. */
    fun onJingleIq(iq: XmlEl): String? {
        val jingle = iq.childAnyNs("jingle") ?: return null
        val action = jingle.attr("action") ?: return errorResult(iq, "bad-request")
        val sid = jingle.attr("sid") ?: return errorResult(iq, "bad-request")
        log("JINGLE: iq action=$action from=${iq.attr("from") ?: "?"} sid=$sid")

        when (action) {
            "session-initiate" -> {
                val toMe = iq.attr("to") ?: ""
                val cur = active
                if (cur != null && cur.sid == sid && cur.jmi) {
                    // The JMI dance created this call at propose time;
                    // the initiate is the caller's half arriving after
                    // our proceed, and the call answers it itself.
                    return cur.onJmiInitiate(iq, jingle)
                }
                if (cur != null && cur.phase != JingleCall.Phase.ENDED) {
                    // Another call is up; the only honest answer is busy.
                    sendTerminateStanza(toMe, sid, "busy")
                    return errorResult(iq, "cancel")
                }
                // The called address is our own JID: +number@domain.
                val number = toMe.substringBefore('@').removePrefix("+")
                if (number.length < 3 || number.any { !it.isDigit() }) {
                    sendTerminateStanza(toMe, sid, "unsupported-applications")
                    return errorResult(iq, "cancel")
                }
                val c = JingleCall(this, JingleCall.Direction.OWNER_OUT, number, sid)
                active = c
                val result = c.startOutgoing(iq, jingle)
                return result
            }
            "session-accept" -> {
                val c = active
                if (c == null || c.sid != sid || c.direction != JingleCall.Direction.GSM_IN) {
                    sendTerminateStanza(iq.attr("to") ?: domain(), sid, "unknown-session")
                    return errorResult(iq, "cancel")
                }
                return c.onRemoteAccept(iq, jingle)
            }
            "transport-info" -> {
                active?.takeIf { it.sid == sid }?.onTransportInfo(jingle)
                return resultOf(iq)
            }
            "session-terminate" -> {
                active?.takeIf { it.sid == sid }?.let { it.onRemoteTerminate(jingle) }
                return resultOf(iq)
            }
            else -> return errorResult(iq, "feature-not-implemented")
        }
    }

    // ── iq plumbing ─────────────────────────────────────

    fun send(stanza: String): Boolean = transport()?.send(stanza) ?: false

    /** Fire an iq and learn its fate: the callback receives the answer
     *  stanza, or null when no answer arrived in time. */
    fun sendIq(
        to: String, payload: String, type: String,
        timeoutMs: Long, from: String? = null,
        callback: (XmlEl?) -> Unit
    ) {
        val t = transport()
        if (t == null) callback(null)
        else t.sendIq(to, payload, type, timeoutMs, from, callback)
    }

    fun resultOf(iq: XmlEl): String {
        val id = iq.attr("id") ?: ""
        val from = iq.attr("from") ?: ""
        val to = iq.attr("to") ?: ""
        return "<iq type='result' id='${esc(id)}' from='${esc(to)}' to='${esc(from)}'/>"
    }

    private fun errorResult(iq: XmlEl, condition: String): String {
        val id = iq.attr("id") ?: ""
        val from = iq.attr("to") ?: ""
        val to = iq.attr("from") ?: ""
        return "<iq type='error' id='${esc(id)}' from='${esc(from)}' to='${esc(to)}'>" +
            "<error type='cancel'><${esc(condition)} xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>" +
            "</error></iq>"
    }

    /** A terminate for a session that never got a call object — the
     *  remote learns the attempt is dead, addressed from the JID it
     *  dialled. */
    private fun sendTerminateStanza(fromJid: String, sid: String, reason: String) {
        send("<iq type='set' id='${UUID.randomUUID()}' from='${esc(fromJid)}' to='${esc(ownerJid())}'>" +
            "<jingle xmlns='urn:xmpp:jingle:1' action='session-terminate' sid='$sid'>" +
            "<reason><$reason xmlns='urn:xmpp:jingle:1'/></reason></jingle></iq>")
    }

    /** A <message> carrying a jingle-message child (XEP-0353): the
     *  owner placing a call at a number-JID, or taking one back.  The
     *  propose is the entire invitation — nothing is addressed to us
     *  over iq until the owner's client has seen our proceed — so the
     *  gateway's half of an outgoing call starts in a message, not a
     *  Jingle stanza.
     *
     *  This Conversations fork speaks the revision where the accepting
     *  side answers with <proceed> and the CALLER then sends the
     *  session-initiate: after our proceed we are the callee of an
     *  ordinary Jingle offer, answered like the SIP world answers an
     *  INVITE. */
    fun onJingleMessage(msg: XmlEl) {
        val jmi = msg.children.firstOrNull { it.ns == jingleMessageNs } ?: return
        val sid = jmi.attr("id") ?: return
        val from = msg.attr("from") ?: return
        val to = msg.attr("to") ?: return
        when (jmi.name) {
            "propose" -> onPropose(from, to, sid, jmi)
            "retract", "reject" -> {
                val c = active ?: return
                if (c.sid != sid || !c.jmi) return
                c.onJmiWithdraw(jmi.name)
            }
            else -> log("JINGLE: jingle-message '${jmi.name}' from $from — ignored")
        }
    }

    /** The owner tapped call on a number chat.  Only audio is offered;
     *  anything else is declined before anything starts ringing. */
    private fun onPropose(from: String, to: String, sid: String, propose: XmlEl) {
        val number = to.substringBefore('@').removePrefix("+")
        val media = propose.children
            .filter { it.name == "description" }
            .mapNotNull { it.attr("media") }
        val cur = active
        if (media.isEmpty() || media.any { it != "audio" }) {
            log("JINGLE: propose sid=$sid declined (media=$media)")
            sendJmi(to, from, "reject", sid)
            return
        }
        if (number.length < 3 || number.any { !it.isDigit() }) {
            log("JINGLE: propose sid=$sid declined (not a number: $to)")
            sendJmi(to, from, "reject", sid)
            return
        }
        if (cur != null && cur.phase != JingleCall.Phase.ENDED) {
            log("JINGLE: propose sid=$sid declined — a call is already up")
            sendJmi(to, from, "reject", sid)
            return
        }
        val c = JingleCall(this, JingleCall.Direction.OWNER_OUT, number, sid, jmi = true)
        active = c
        c.startFromPropose(from)
    }

    /** One jingle-message element as a chat message — the wire form this
     *  fork sends its ringing and reject in, and the form it watches
     *  for when it proposed.  The store hint says the caller's server
     *  may keep it: a propose that outlives our process should not
     *  ring again from an archive replay. */
    fun sendJmi(fromJid: String, toJid: String, element: String, sid: String) {
        send(
            "<message type='chat' id='${UUID.randomUUID()}' from='${esc(fromJid)}' " +
            "to='${esc(toJid)}'><$element xmlns='$jingleMessageNs' id='${esc(sid)}'/>" +
            "<store xmlns='urn:xmpp:hints'/></message>"
        )
    }

    fun clearActive(call: JingleCall) {
        if (active === call) active = null
    }

    fun ownerJid(): String = owner()
    fun turnServer(): Triple<String, Int, String>? = turn()
    fun context(): Context = context
    fun domain(): String = transport()?.domain ?: ""
    fun log(msg: String) { logFn(msg) }

}

/**
 * One call.  Everything here runs on whichever thread delivered the * event; the only cross-thread contract is [phase], volatile and
 * monotonic, and the media bring-up thread that waits for ICE to
 * connect and then runs the DTLS handshake in the background.
 */
class JingleCall internal constructor(
    private val mgr: JingleManager,
    val direction: Direction,
    /** Digits of the far number — the GSM side of the call. */
    val number: String,
    val sid: String,
    /** True when the call arrived as a XEP-0353 propose, in which case
     *  the GSM leg starts before any Jingle stanza exists and the
     *  session-initiate will arrive after our proceed. */
    val jmi: Boolean = false
) {
    enum class Direction { GSM_IN, OWNER_OUT }
    enum class Phase { DIALING, OFFERING, PROPOSED, ACCEPTED, MEDIA, ENDED }

    @Volatile var phase = Phase.DIALING
        private set

    // Our transport description.
    private val localUfrag = randomIce(8)
    private val localPwd = randomIce(22)

    // The remote's, taken from its initiate/accept.
    @Volatile private var remoteUfrag = ""
    @Volatile private var remotePwd = ""
    @Volatile private var remoteFingerprint: Pair<String, String>? = null
    @Volatile private var remoteDtlsSetup = "actpass"
    @Volatile private var negotiatedPt = RtpPacket.PT_G722
    @Volatile private var telephonePt = RtpPacket.PT_TELEPHONE_EVENT
    /** True once a description from the far side carried opus — the only
     *  codec a modern libwebrtc offers or accepts, so anything short of
     *  it is the legacy fallback. */
    @Volatile private var codecIsOpus = false
    /** The payload-type attributes exactly as the far end stated them,
     *  echoed back in the answer: an answer that renames the clock rate
     *  or channel count of a dynamic PT is describing a different codec. */
    @Volatile private var negotiatedAttrs = "name='G722' clockrate='8000' channels='1'"
    @Volatile private var telephoneAttrs = "name='telephone-event' clockrate='8000' channels='1'"
    /** The telephone-event clock as offered, for the DTMF detector: their
     *  libwebrtc runs it at 48000, and durations read against the wrong
     *  clock come out six times too short. */
    @Volatile private var telephoneClock = 8000
    /** The content name the far end used in its description.  Their SDP
     *  layer matches answer m-lines to the offer by this name — a
     *  libwebrtc offer calls the m-line '0', and answering 'audio' to an
     *  offer of '0' is rejected outright as an m-line mismatch. */
    @Volatile private var remoteContentName = "audio"

    // The media stack.
    private var ice: IceLite? = null
    private var dtls: DtlsSrtp? = null
    private var rtp: RtpSession? = null
    private var gsmCall: Call? = null
    @Volatile private var gsmDialed = false

    /** The SSRC our RTP will carry.  Fixed at session start so the
     *  <source> element in session-accept/initiate and the packets on the
     *  wire are the same number — the far end builds its receive stream
     *  around exactly this ssrc. */
    private val rtpSsrc = (Math.random() * 0xFFFFFFFFL).toLong()

    /** The far end of the GSM leg actually answered at least once — the
     *  90 s dead-dial guard must not fire on a call that connected late. */
    @Volatile private var gsmEverActive = false

    /** Their session-initiate after our proceed; without it there is no
     *  session to terminate, only the JMI proposal to reject. */
    @Volatile private var initiateSeen = false

    /** The owner's full JID as seen in their propose — the address
     *  every JMI answer and every Jingle stanza of this call goes to.
     *  Their resource can change between our restarts, so the live one
     *  wins over the persisted default. */
    @Volatile private var proposeFrom: String = ""

    private val timers = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "jingle-${sid.take(4)}")
    }

    fun log(msg: String) = mgr.log(msg)

    // ── inbound: GSM rang first ─────────────────────────

    fun startIncoming(call: Call) {
        phase = Phase.OFFERING
        gsmCall = call
        val ice = newIce()
        ice.start()
        sendInitiate()

        // GSM rings for about half a minute and then the network gives up;
        // the offer dies with it, or the call ends up never answerable.
        timers.schedule({
            if (phase == Phase.OFFERING) {
                log("JINGLE: no accept within the GSM ring window — rejecting")
                GsmCallManager.rejectCall(call)
                endRemote("timeout", "ring timeout")
            }
        }, 35, TimeUnit.SECONDS)
    }

    private fun sendInitiate() {
        val (fpHash, fpHex) = DtlsSrtp.localFingerprint()
        val candidates = iceCandidatesXml()
        val payload =
            "<jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' " +
            "initiator='${esc(ourJid())}' sid='$sid'>" +
            "<content creator='initiator' name='audio' senders='both'>" +
            "<description xmlns='urn:xmpp:jingle:apps:rtp:1' media='audio'>" +
            // Opus first: a modern libwebrtc answers with the first codec
            // it supports from the offer, and opus is the only audio codec
            // it has — offering it is what lets the owner's Conversations
            // answer an inbound GSM call at all.  G.722 and PCMA stay for
            // any peer that still speaks the telephony pair.
            "<payload-type id='111' name='opus' clockrate='48000' channels='2'/>" +
            "<payload-type id='9' name='G722' clockrate='8000' channels='1'/>" +
            "<payload-type id='8' name='PCMA' clockrate='8000' channels='1'/>" +
            "<payload-type id='101' name='telephone-event' clockrate='8000' channels='1'/>" +
            // Same two essentials as the accept: rtcp-mux or the far end
            // never reaches ready-to-send, and a signalled ssrc or its
            // receive stream has nothing to attach to.
            "<rtcp-mux/>" +
            "<source xmlns='urn:xmpp:jingle:apps:rtp:ssma:0' ssrc='$rtpSsrc'>" +
            "<parameter name='cname' value='gsm2xmpp-$sid'/></source>" +
            "</description>" +
            "<transport xmlns='urn:xmpp:jingle:transports:ice-udp:1' " +
            "ufrag='$localUfrag' pwd='$localPwd'>" +
            "<fingerprint xmlns='urn:xmpp:jingle:apps:dtls:0' hash='$fpHash' setup='actpass'>$fpHex</fingerprint>" +
            candidates +
            "</transport></content></jingle>"
        // Sent as a tracked iq rather than a blind write: the result or
        // error is the only receipt a Jingle offer ever gets, and without
        // it a lost initiate is indistinguishable from an ignored one.
        mgr.sendIq(mgr.ownerJid(), payload, "set", 30_000, from = ourJid()) { answer ->
            when {
                answer == null ->
                    log("JINGLE: initiate fate unknown — no iq answer in 30s")
                answer.attr("type") == "result" ->
                    log("JINGLE: initiate delivered to ${mgr.ownerJid()}")
                else ->
                    log("JINGLE: initiate refused: ${errorTextOf(answer)}")
            }
        }
        log("JINGLE: offering GSM call from $number to ${mgr.ownerJid()}")
    }

    /** The <error/> of a refusal, or the type when there is none.  The
     *  sender and the human-readable <text> say more than the condition
     *  ever does — "service-unavailable" from the owner's server and
     *  from the owner's client are different failures. */
    private fun errorTextOf(iq: XmlEl): String {
        val err = iq.children.firstOrNull { it.name == "error" }
            ?: return "from=${iq.attr("from")} (${iq.attr("type")})"
        val textEl = err.children.firstOrNull { it.name == "text" }
        val conditions = err.children.filter { it.name != "text" }
            .joinToString(" ") { it.name }
        return "from=${iq.attr("from")} type=${err.attr("type")} " +
            "$conditions ${textEl?.text?.toString()?.trim() ?: ""}".trim()
    }

    // ── outbound: the owner called a number-JID ─────────

    /** The XEP-0353 path: ringing goes out before anything dials, so
     *  their UI settles on "ringing" while the radio wakes, and the
     *  far handset's ring IS the ringback story — the owner waits on
     *  a real call that is already leaving the gateway.  The proceed is
     *  sent only when the far end answers ([onGsmActive]); until then
     *  a retract ([onJmiWithdraw]) or a dead dial ([onGsmEnded]) is
     *  answered with a reject and costs nothing on the Jingle side. */
    fun startFromPropose(fromFull: String) {
        proposeFrom = fromFull
        phase = Phase.PROPOSED
        // ICE and the TURN allocation start now: by the time the far
        // end answers and their initiate arrives, the relay candidate
        // is ready to ride inside session-accept instead of trickling.
        val ice = newIce()
        ice.start()
        mgr.sendJmi("+$number@${mgr.domain()}", fromFull, "ringing", sid)
        if (!GsmCallManager.makeCall(mgr.context(), "+$number")) {
            log("JINGLE: GSM refused to dial +$number")
            sendJmiReject()
            endLocal("GSM dial refused")
            return
        }
        gsmDialed = true
        log("JINGLE: proposal for +$number accepted — dialling over GSM")
        // Early proceed, Linphone-style: the media session comes up while
        // the GSM call is still dialing, so whatever the network plays on
        // the way in — real ringback, or a carrier's intercept machine —
        // is heard live by the owner once ICE and DTLS complete, instead
        // of looping out of the gateway's speaker while their phone sits
        // on a fake ringtone.  If the far end answers, the audio path is
        // already bridged and the switch is seamless; if the call turns
        // out dead, the guard below ends it.
        phase = Phase.ACCEPTED
        log("JINGLE: early proceed — bridging while the GSM call dials")
        mgr.sendJmi("+$number@${mgr.domain()}", proposeFrom, "proceed", sid)
        timers.schedule({
            // A dead dial: the GSM leg never answered — no initiate ever
            // arrived either, or the session bridged the early media and
            // (measured: the Unicom intercept) the network loops its
            // announcement forever instead of releasing.  Either way the
            // call has no future; without this guard it rings on both
            // sides until the owner gives up.  A late answer inside the
            // window sets gsmEverActive and spares the call.
            if (phase != Phase.ENDED && !gsmEverActive) {
                log("JINGLE: GSM call never connected — ending call")
                GsmCallManager.hangupCall()
                if (initiateSeen) endRemote("timeout", "GSM call never connected")
                else { sendJmiReject(); endLocal("GSM never connected") }
            }
        }, 90, TimeUnit.SECONDS)
    }

    /** Their session-initiate, which only exists after our proceed.
     *  The dial is already under way, so this is purely the answer
     *  half: parse, accept, media. */
    fun onJmiInitiate(iq: XmlEl, jingle: XmlEl): String {
        if (phase != Phase.ACCEPTED) return mgr.resultOf(iq)
        initiateSeen = true
        parseRemoteTransport(jingle)
        parseRemoteDescription(jingle)
        log("JINGLE: caller's initiate parsed — sending session-accept")
        sendAccept()
        bringUpMedia(weAreDtlsClient = true)
        return mgr.resultOf(iq)
    }

    /** The caller took the proposal back — retract before the proceed,
     *  or their client's idea of a cancel.  Nothing answers this on the
     *  wire; their UI has already closed. */
    fun onJmiWithdraw(element: String) {
        if (phase == Phase.ENDED) return
        log("JINGLE: caller $element the proposal")
        if (gsmDialed) GsmCallManager.hangupCall()
        endLocal("caller $element the proposal")
    }

    private fun sendJmiReject() {
        if (proposeFrom.isEmpty()) return
        mgr.sendJmi("+$number@${mgr.domain()}", proposeFrom, "reject", sid)
    }

    fun startOutgoing(iq: XmlEl, jingle: XmlEl): String {
        phase = Phase.DIALING
        // The transport parser hands credentials and candidates straight
        // to the ICE agent, so the agent must exist first — parsing before
        // it did silently dropped every candidate the initiate carried,
        // which starts to matter the moment the remote stops trickling
        // and embeds them instead.
        val ice = newIce()
        ice.start()
        parseRemoteTransport(jingle)
        parseRemoteDescription(jingle)

        if (!GsmCallManager.makeCall(mgr.context(), "+$number")) {
            log("JINGLE: GSM refused to dial +$number")
            endRemote("failed-application", "GSM dial refused")
            return mgr.resultOf(iq)
        }
        gsmDialed = true
        log("JINGLE: dialling +$number over GSM")

        // A GSM call that never connects ends by itself in ~30s; the timer
        // here only tidies the Jingle side when that happens.
        timers.schedule({
            if (phase == Phase.DIALING) endRemote("timeout", "GSM call never connected")
        }, 60, TimeUnit.SECONDS)
        return mgr.resultOf(iq)
    }

    // ── signalling from the remote ──────────────────────

    fun onRemoteAccept(iq: XmlEl, jingle: XmlEl): String {
        if (phase != Phase.OFFERING) return mgr.resultOf(iq)
        phase = Phase.ACCEPTED
        parseRemoteTransport(jingle)
        parseRemoteDescription(jingle)

        // The remote accepted: answer the GSM leg and bring media up.
        log("JINGLE: remote accepted — answering GSM")
        GsmCallManager.answerCall(gsmCall)
        bringUpMedia(weAreDtlsClient = remoteDtlsSetup.equals("passive", true))
        return mgr.resultOf(iq)
    }

    fun onTransportInfo(jingle: XmlEl) {
        parseRemoteTransport(jingle)
    }

    fun onRemoteTerminate(jingle: XmlEl) {
        val reason = jingle.childAnyNs("reason")?.childrenOf("busy")?.let { "busy" }
            ?: jingle.childAnyNs("reason")?.childrenOf("timeout")?.let { "timeout" }
            ?: jingle.childAnyNs("reason")?.childrenOf("success")?.let { "success" }
            ?: "gone"
        log("JINGLE: remote terminated ($reason)")
        endLocal("remote ended the session")
    }

    // ── GSM events ─────────────────────────────────────

    fun onGsmActive(call: Call) {
        gsmCall = call
        gsmEverActive = true
        if (direction == Direction.OWNER_OUT && jmi && phase == Phase.PROPOSED) {
            // The far handset answered: that acceptance is what JMI
            // calls ours, and the proceed tells their client to send
            // the session-initiate the call will answer.
            phase = Phase.ACCEPTED
            log("JINGLE: GSM call answered — sending JMI proceed")
            mgr.sendJmi("+$number@${mgr.domain()}", proposeFrom, "proceed", sid)
            return
        }
        if (direction == Direction.OWNER_OUT && phase == Phase.DIALING) {
            phase = Phase.ACCEPTED
            log("JINGLE: GSM call answered — sending session-accept")
            sendAccept()
            bringUpMedia(weAreDtlsClient = true)
        }
        if (direction == Direction.OWNER_OUT && jmi && phase == Phase.ACCEPTED && !initiateSeen) {
            // The early proceed went out, the far end answered, and their
            // client never sent the session-initiate the proceed asks for —
            // nothing to bridge to, so the GSM leg only holds a dead line
            // open at the owner's expense.
            log("JINGLE: GSM answered but no session-initiate ever arrived — ending")
            GsmCallManager.hangupCall()
            sendJmiReject()
            endLocal("no session-initiate")
        }
    }

    fun onGsmStateChanged(call: Call, state: Int) {
        if (state == Call.STATE_DISCONNECTING || state == Call.STATE_DISCONNECTED) {
            // The radio's view of an end arrives here first; treat both
            // as the end, and let onGsmCallEnded finish the tidying.
            if (phase != Phase.ENDED) {
                if (jmi && !initiateSeen) {
                    // No Jingle session exists — not yet, or the early
                    // proceed is still in flight — so a session-terminate
                    // would name a session their client never opened and
                    // leave it stuck on "Connecting".  Reject is the only
                    // wire form that tells a JMI caller the call died.
                    // (Non-JMI calls have a session from the initiate on,
                    // so they always take the terminate below.)
                    sendJmiReject()
                    endLocal("GSM call ended before the caller's initiate")
                } else {
                    // A session exists: session-terminate is what closes
                    // the owner's call UI.  endLocal here would strand it.
                    endRemote("success", "GSM call ended")
                }
            }
        }
    }

    fun onGsmEnded(call: Call) {
        // onGsmStateChanged reports the radio's view first; this is the
        // telecom confirmation.  Both run the same branch so whichever
        // arrives first ends the call exactly once, with the same wire
        // form for the same phase.
        if (phase != Phase.ENDED) {
            if (jmi && !initiateSeen) {
                sendJmiReject()
                endLocal("GSM call ended before the caller's initiate")
            } else {
                endRemote("success", "GSM call ended")
            }
        }
    }

    // ── media bring-up ──────────────────────────────────

    /**
     * ICE selected-pair wait, DTLS handshake, SRTP keys, RTP session —
     * in that order, on one background thread per call.  The DTLS role
     * comes from the negotiated setup attribute; whichever side is
     * active initiates toward the other.
     */
    private fun bringUpMedia(weAreDtlsClient: Boolean) {
        val iceNow = ice ?: return
        val dtlsNow = DtlsSrtp(iceNow) { log(it) }
        remoteFingerprint?.let { dtlsNow.expectedFingerprint = it }
        dtls = dtlsNow

        thread(name = "jingle-media-$sid") {
            try {
                // The remote's checks come as soon as it has our
                // candidates and a working path; ten seconds is generous
                // for a home network and thin for a relay round trip.
                val connected = waitFor(iceNow, 15_000) { it.connected }
                if (!connected) {
                    log("JINGLE: ICE never connected — ending call")
                    endRemote("connectivity-error", "ICE failed")
                    GsmCallManager.hangupCall()
                    return@thread
                }
                val handshake = dtlsNow.run(asClient = weAreDtlsClient)
                val (clientKeys, serverKeys) = dtlsNow.srtpKeys(handshake)
                log("JINGLE: DTLS-SRTP up, profile AES_128_CM_HMAC_SHA1_80")

                val session = RtpSession(
                    mgr.context(),
                    iceNow.localPort(), "selected-pair", 0,
                    negotiatedPt,
                    opus = codecIsOpus,
                    ssrc = rtpSsrc
                )
                session.transport = object : RtpSession.MediaTransport {
                    override fun send(data: ByteArray) = iceNow.sendRtp(data)
                    override fun receive(buf: ByteArray, timeoutMs: Int): Int {
                        val p = iceNow.rtpQueue.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
                            ?: return -1
                        val n = minOf(p.size, buf.size)
                        System.arraycopy(p, 0, buf, 0, n)
                        return n
                    }
                }
                session.srtpSend = SrtpContext(if (weAreDtlsClient) clientKeys else serverKeys)
                session.srtpRecv = SrtpContext(if (weAreDtlsClient) serverKeys else clientKeys)
                session.telephoneEventPts = setOf(telephonePt, RtpPacket.PT_TELEPHONE_EVENT)
                session.dtmfDetector = DtmfDetector(
                    onBegin = { digit -> GsmCallManager.dtmfRelay.begin(digit) },
                    onEnd = { digit, _ -> GsmCallManager.dtmfRelay.end(digit) },
                    clockRate = telephoneClock
                )
                session.listener = object : RtpSession.Listener {
                    override fun onRtpStarted() {
                        phase = Phase.MEDIA
                        log("JINGLE: media flowing (pt=$negotiatedPt)")
                    }
                    override fun onRtpStopped() { endRemote("success", "RTP stopped") }
                    override fun onRtpError(error: String) { endRemote("connectivity-error", error) }
                    override fun onRtpTimeout() {
                        // Thirty seconds of silence on the wire.  Most often
                        // the far end died without a session-terminate —
                        // measured twice: Conversations crashed on the
                        // owner's phone the moment they hung up, so the
                        // terminate never left it, and nothing else on this
                        // side ever noticed.  Without this the GSM leg stays
                        // up forever, looping the carrier's announcement out
                        // of the speaker until the owner toggles airplane
                        // mode by hand.  teardown() hangs up the GSM call.
                        endRemote("connectivity-error", "RTP timeout")
                    }
                }
                rtp = session
                session.start()
            } catch (e: Exception) {
                log("JINGLE: media bring-up failed: ${e.message}")
                endRemote("connectivity-error", e.message ?: "media error")
                GsmCallManager.hangupCall()
            }
        }
    }

    /** Where the far end of the signalling lives: the full JID the
     *  owner proposed from when this call is theirs, the persisted one
     *  otherwise. */
    private fun peerFullJid(): String = proposeFrom.ifEmpty { mgr.ownerJid() }

    private fun sendAccept() {
        val (fpHash, fpHex) = DtlsSrtp.localFingerprint()
        // The content name is the far end's, verbatim: their SDP layer
        // matches m-lines between offer and answer by this name, and a
        // libwebrtc offer names its audio m-line '0'.  The payload list
        // is the negotiated PT with the attrs the offer used.
        val stanza = "<iq type='set' id='${UUID.randomUUID()}' " +
            "from='${esc(ourJid())}' to='${esc(peerFullJid())}'>" +
            "<jingle xmlns='urn:xmpp:jingle:1' action='session-accept' " +
            "responder='${esc(ourJid())}' sid='$sid'>" +
            "<content creator='initiator' name='${esc(remoteContentName)}' senders='both'>" +
            "<description xmlns='urn:xmpp:jingle:apps:rtp:1' media='audio'>" +
            "<payload-type id='$negotiatedPt' $negotiatedAttrs/>" +
            "<payload-type id='$telephonePt' $telephoneAttrs/>" +
            // libwebrtc cannot run an m-line without rtcp-mux: with the
            // attribute missing from the answer it opens a second RTCP ICE
            // channel, no component-2 candidate ever arrives, and its
            // RtpTransport never reports ready-to-send — measured: the
            // peer finished DTLS, answered every consent check, and still
            // sent zero RTP for forty seconds while showing Connecting.
            "<rtcp-mux/>" +
            // XEP-0339: the receive stream on the far end is built around
            // this ssrc; without it incoming media has no sink and is
            // silently dropped.  Conversations requires the source
            // element to carry at least one parameter with a value.
            "<source xmlns='urn:xmpp:jingle:apps:rtp:ssma:0' ssrc='$rtpSsrc'>" +
            "<parameter name='cname' value='gsm2xmpp-$sid'/></source>" +
            "</description>" +
            "<transport xmlns='urn:xmpp:jingle:transports:ice-udp:1' " +
            "ufrag='$localUfrag' pwd='$localPwd'>" +
            "<fingerprint xmlns='urn:xmpp:jingle:apps:dtls:0' hash='$fpHash' setup='active'>$fpHex</fingerprint>" +
            iceCandidatesXml() +
            "</transport></content></jingle></iq>"
        if (!mgr.send(stanza)) log("JINGLE: session-accept could not be written")
    }

    /** Candidates as they stand; the relay one, when it lands later, is
     *  pushed by [trickleRelay]. */
    private fun iceCandidatesXml(): String = ice?.candidates?.joinToString("") { c ->
        "<candidate ${c.component()}/>"
    } ?: ""

    /** Called by the manager when the TURN allocation finishes after the
     *  accept/initiate already went out. */
    internal fun trickleRelay(c: IceLite.Candidate) {
        val stanza = "<iq type='set' id='${UUID.randomUUID()}' " +
            "from='${esc(ourJid())}' to='${esc(peerFullJid())}'>" +
            "<jingle xmlns='urn:xmpp:jingle:1' action='transport-info' sid='$sid'>" +
            "<content creator='initiator' name='${esc(remoteContentName)}'>" +
            "<transport xmlns='urn:xmpp:jingle:transports:ice-udp:1' " +
            "ufrag='$localUfrag' pwd='$localPwd'>" +
            "<candidate ${c.component()}/>" +
            "</transport></content></jingle></iq>"
        mgr.send(stanza)
    }

    private fun newIce(): IceLite {
        val t = mgr.turnServer()
        val ice = IceLite(
            port = 0,
            localUfrag = localUfrag,
            localPwd = localPwd,
            turnHost = t?.first,
            turnPort = t?.second ?: 3478,
            turnSecret = t?.third,
            log = { log(it) }
        )
        ice.listener = object : IceLite.Listener {
            override fun onCandidate(c: IceLite.Candidate) {
                // Trickle anything that was not in the first description.
                // PROPOSED is the exception: no Jingle session exists at
                // their end yet, so candidates that land while the GSM
                // leg is still ringing ride inside session-accept
                // instead — transport-info for an unknown sid is noise.
                if (phase != Phase.DIALING && phase != Phase.ENDED &&
                    phase != Phase.PROPOSED) trickleRelay(c)
            }
        }
        this.ice = ice
        return ice
    }

    // ── parsing the remote's description ───────────────

    private fun parseRemoteTransport(jingle: XmlEl) {
        val content = jingle.childAnyNs("content") ?: return
        content.attr("name")?.let { remoteContentName = it }
        val transport = content.childAnyNs("transport") ?: return
        transport.attr("ufrag")?.let { remoteUfrag = it }
        transport.attr("pwd")?.let { remotePwd = it }
        transport.childAnyNs("fingerprint")?.let { fp ->
            val hash = fp.attr("hash") ?: "SHA-256"
            remoteFingerprint = hash to fp.content()
            fp.attr("setup")?.let { remoteDtlsSetup = it }
        }
        ice?.onRemoteCredentials(remoteUfrag, remotePwd)
        for (cand in transport.childrenOf("candidate")) {
            val ip = cand.attr("ip") ?: continue
            val port = cand.attr("port")?.toIntOrNull() ?: continue
            try {
                ice?.onRemoteCandidate(java.net.InetAddress.getByName(ip), port)
            } catch (_: Exception) {}
        }
    }

    private fun parseRemoteDescription(jingle: XmlEl) {
        val content = jingle.childAnyNs("content") ?: return
        content.attr("name")?.let { remoteContentName = it }
        val desc = content.childAnyNs("description") ?: return
        // The far end lists what it can send or receive; the answer picks
        // from that list.  Opus outranks the telephony codecs because a
        // modern libwebrtc offers nothing else — where opus is present the
        // call will be an opus call — and among the legacy pair G.722
        // sounds better than G.711.
        val rank = mapOf("opus" to 4, "g722" to 3, "pcma" to 2, "pcmu" to 1)
        var bestRank = 0
        for (pt in desc.childrenOf("payload-type")) {
            val id = pt.attr("id")?.toIntOrNull() ?: continue
            val name = pt.attr("name")?.lowercase(Locale.ROOT)
            if (name == "telephone-event") {
                telephonePt = id
                telephoneAttrs = attrsExceptId(pt)
                pt.attr("clockrate")?.toIntOrNull()?.let { telephoneClock = it }
                continue
            }
            val r = rank[name] ?: continue
            if (r > bestRank) {
                bestRank = r
                negotiatedPt = id
                codecIsOpus = name == "opus"
                negotiatedAttrs = attrsExceptId(pt).ifEmpty {
                    if (name == "opus") "name='opus' clockrate='48000' channels='2'"
                    else "name='${name?.uppercase(Locale.ROOT)}' clockrate='8000' channels='1'"
                }
            }
        }
    }

    /** The attributes of a payload-type as the far end wrote them, minus
     *  the id — the answer re-states the id it negotiated, everything else
     *  verbatim. */
    private fun attrsExceptId(pt: XmlEl): String = pt.attrs.entries
        .filter { it.key != "id" }
        .joinToString(" ") { "${it.key}='${esc(it.value)}'" }

    // ── teardown ────────────────────────────────────────

    /**
     * End the call on the wire: send session-terminate with a reason and
     * stop everything local.  Idempotent, called from every direction.
     */
    fun endRemote(reason: String, why: String) {
        if (phase == Phase.ENDED) return
        phase = Phase.ENDED
        log("JINGLE: ending session ($reason: $why)")
        sendTerminate(reason, notify = true)
        teardown()
    }

    /** End without notifying the remote — it already knows. */
    fun endLocal(why: String) {
        if (phase == Phase.ENDED) return
        phase = Phase.ENDED
        log("JINGLE: session over ($why)")
        teardown()
    }

    private fun sendTerminate(reason: String, notify: Boolean) {
        if (!notify) return
        val stanza = "<iq type='set' id='${UUID.randomUUID()}' " +
            "from='${esc(ourJid())}' to='${esc(peerFullJid())}'>" +
            "<jingle xmlns='urn:xmpp:jingle:1' action='session-terminate' sid='$sid'>" +
            "<reason><$reason xmlns='urn:xmpp:jingle:1'/></reason></jingle></iq>"
        mgr.send(stanza)
    }

    private fun teardown() {
        runCatching { timers.shutdownNow() }
        runCatching { rtp?.stop() }
        runCatching { ice?.stop() }
        // The GSM leg must never outlive the session.  Every local end
        // path that knows about the call hangs up on its own, but the
        // remote ones — the owner cancelling a bridged call, rejecting
        // an inbound one — arrive as bare session-terminate, and the
        // Unicom intercept will happily loop its announcement out of
        // the speaker forever unless the call is dropped here.
        runCatching { GsmCallManager.hangupCall() }
        rtp = null
        ice = null
        mgr.clearActive(this)
    }

    // ── small pieces ────────────────────────────────────

    private fun ourJid(): String =
        if (direction == Direction.GSM_IN) "+${number}@${mgr.domain()}" else "+${number}@${mgr.domain()}"

    private fun waitFor(ice: IceLite, timeoutMs: Long, cond: (IceLite) -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cond(ice)) return true
            Thread.sleep(200)
        }
        return cond(ice)
    }

    companion object {
        fun randomIce(len: Int): String {
            // ice-chars: alphanumerics plus +/, which the base64 alphabet
            // already covers; ufrag and pwd draw from it.
            val chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            return buildString {
                repeat(len) { append(chars[SecureRandomIndex.next(chars.length)]) }
            }
        }

        private object SecureRandomIndex {
            private val r = java.security.SecureRandom()
            fun next(n: Int) = r.nextInt(n)
        }
    }
}
