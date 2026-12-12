package com.callagent.gateway.xmpp

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.BufferedWriter
import java.io.IOException
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import kotlin.concurrent.thread

/**
 * A connection to the XMPP server as an external component (XEP-0114).
 *
 * Hand-rolled, like the SIP stack next door, for the same reasons: the
 * component protocol is one XML stream with one digest handshake, and a
 * library that can do it brings along an opinion about every other XMPP
 * feature we do not use.  The gateway is a component rather than a client
 * account so it owns a whole domain: every number that ever sends an SMS
 * becomes its own address, +4917098765432@jabber.example.org, and a
 * reply to that address is a reply to that sender.  A client account has
 * exactly one address, which would collapse every conversation into a
 * single thread.
 *
 * What this class does not do is XMPP: no presence, no roster, no MAM,
 * no SASL.  It connects, authenticates by digest, keeps the stream open
 * with whitespace keepalives, parses <message> stanzas out of the
 * stream, and writes stanzas back.  The bridge semantics live in the
 * service, exactly as the SIP ones do in SipClient's caller.
 *
 * The handshake digest is SHA-1 of the stream id followed by the secret
 * (XEP-0114 §3) — that order, not the other way round, a distinction a
 * live test on the server side has already caught once.
 */
class XmppTransport(
    /** Public so the service can tell a living connection from one that
     *  needs rebuilding after a settings change — [secret] stays private. */
    val host: String,
    val port: Int,
    val domain: String,
    private val secret: String,
    private val listener: Listener,
    private val log: (String) -> Unit = {}
) {
    /** One inbound message, already pulled apart.  [body] is null when the
     *  stanza carried no body — a delivery receipt, say — and such stanzas
     *  are reported so the caller can ignore them rather than wonder. */
    interface Listener {
        fun onMessage(from: String, to: String, type: String, id: String, body: String?, requestsReceipt: Boolean)
        fun onOnline(online: Boolean)
    }

    @Volatile private var stopped = false
    @Volatile private var socket: Socket? = null
    @Volatile private var writer: BufferedWriter? = null
    @Volatile private var generation = 0

    /** Only true after the handshake completed; writes before that fail. */
    @Volatile var online = false
        private set

    private val lock = Object()

    /** Backoff between reconnects, reset by a session that got as far as
     *  the handshake: a server that keeps dropping pre-handshake TCP wants
     *  retrying politely, one that drops mid-session deserves the fast
     *  path again. */
    @Volatile private var backoffMs = 2000L

    fun start() {
        stopped = false
        generation++
        val gen = generation
        thread(name = "xmpp-conn-$gen") { supervise(gen) }
    }

    fun stop() {
        stopped = true
        generation++
        runCatching { socket?.close() }
        if (online) {
            online = false
            listener.onOnline(false)
        }
    }

    fun retryNow() {
        backoffMs = 2000L
        // Closing the socket wakes the reader thread whatever it was
        // blocked on; the supervisor then reconnects immediately.
        runCatching { socket?.close() }
    }

    /** Write one complete stanza.  Falsy return means "not delivered" —
     *  not connected, or the write failed — and the caller should keep
     *  whatever it was trying to send.  There is no acknowledgement to
     *  wait for: ejabberd owns delivery once the bytes are on the wire,
     *  queueing for the recipient server-side, which is the same
     *  contract the SIP path got from a 202. */
    fun send(stanza: String): Boolean {
        val w = writer ?: return false
        return synchronized(lock) {
            try {
                w.write(stanza)
                w.write("\n")
                w.flush()
                true
            } catch (e: Exception) {
                log("XMPP: write failed: ${e.message}")
                runCatching { socket?.close() }
                false
            }
        }
    }

    // ── session plumbing ───────────────────────────────

    private fun supervise(gen: Int) {
        while (!stopped && gen == generation) {
            try {
                if (runSession(gen)) backoffMs = 2000L
            } catch (e: Exception) {
                if (!stopped && gen == generation) log("XMPP: ${e.message}")
            }
            if (stopped || gen != generation) break
            val delay = backoffMs
            backoffMs = (backoffMs * 2).coerceAtMost(60_000L)
            try {
                Thread.sleep(delay)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    /** Connect, handshake, then read until the stream dies.  Returns true
     *  if the session got past the handshake — see [backoffMs]. */
    private fun runSession(gen: Int): Boolean {
        val s = Socket()
        socket = s
        s.tcpNoDelay = true
        s.connect(InetSocketAddress(host, port), 10_000)
        s.soTimeout = 0    // the reader blocks indefinitely; keepalive owns liveness
        val w = BufferedWriter(OutputStreamWriter(s.getOutputStream(), Charsets.UTF_8))
        writer = w

        // Send the opening stream header before handing the input stream to
        // the parser.  KXmlParser.setInput(InputStream, charset) peeks one
        // character for a BOM even with the charset given, which on a socket
        // blocks until the first byte arrives — and ejabberd sends nothing
        // until it has seen our header.  Parser first = deadlock; header
        // first = the parser's peek lands on the reply it is waiting for.
        w.write("<?xml version='1.0'?><stream:stream " +
            "xmlns='jabber:component:accept' " +
            "xmlns:stream='http://etherx.jabber.org/streams' to='$domain'>\n")
        w.flush()

        val parser = Xml.newPullParser()
        parser.setInput(s.getInputStream(), "UTF-8")

        // Stream header back, carrying the id the digest is keyed on.
        var sid: String? = null
        while (sid == null) {
            when (parser.next()) {
                XmlPullParser.START_TAG ->
                    if (parser.name == "stream") {
                        sid = parser.getAttributeValue(null, "id")
                    }
                XmlPullParser.END_DOCUMENT ->
                    throw IOException("stream closed before header")
                else -> {}
            }
        }
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((sid + secret).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        w.write("<handshake>$digest</handshake>\n")
        w.flush()

        // The server answers with an empty <handshake/> on success or a
        // stream error on failure; only the former starts the session.
        var authenticated = false
        while (!authenticated) {
            when (parser.next()) {
                XmlPullParser.START_TAG ->
                    if (parser.name == "handshake") authenticated = true
                XmlPullParser.END_DOCUMENT ->
                    throw IOException("stream closed during handshake")
                else -> {}
            }
        }
        online = true
        log("XMPP: connected as component for $domain")
        listener.onOnline(true)

        thread(name = "xmpp-keepalive-$gen") {
            while (online && gen == generation) {
                Thread.sleep(25_000)
                if (!online || gen != generation) return@thread
                // A single space is a legal XML blank between stanzas and
                // the smallest thing that still proves the TCP path alive.
                synchronized(lock) {
                    runCatching {
                        w.write(" ")
                        w.flush()
                    }.onFailure { runCatching { s.close() } }
                }
            }
        }

        readLoop(parser, gen)
        return true
    }

    /** Pull <message> stanzas out of the stream and hand them over.
     *  Everything else — iq, presence, stream errors — is skipped: this
     *  gateway has no use for any of it, and an unhandled iq just times
     *  out harmlessly at the sender.  The parser maintains its own depth,
     *  with the stream header at 1 and stanzas at 2, so children of a
     *  stanza are identified by depth rather than by tracking a stack. */
    private fun readLoop(parser: XmlPullParser, gen: Int) {
        var msgFrom = ""; var msgTo = ""; var msgType = ""; var msgId = ""
        var inBody = false
        var body: StringBuilder? = null
        var requestsReceipt = false

        while (online && gen == generation) {
            when (parser.next()) {
                XmlPullParser.START_TAG ->
                    when {
                        parser.name == "message" && parser.depth == 2 -> {
                            msgFrom = parser.getAttributeValue(null, "from") ?: ""
                            msgTo = parser.getAttributeValue(null, "to") ?: ""
                            msgType = parser.getAttributeValue(null, "type") ?: "normal"
                            msgId = parser.getAttributeValue(null, "id") ?: ""
                            body = null
                            requestsReceipt = false
                        }
                        parser.name == "body" && parser.depth == 3 -> inBody = true
                        parser.name == "request" &&
                            parser.namespace == "urn:xmpp:receipts" -> requestsReceipt = true
                        else -> {}
                    }
                XmlPullParser.TEXT ->
                    if (inBody) (body ?: StringBuilder().also { body = it }).append(parser.text)
                XmlPullParser.END_TAG ->
                    when {
                        parser.name == "body" -> inBody = false
                        // KXmlParser reports the closing element's own depth
                        // at END_TAG (the decrement happens on the *next*
                        // call), so a stanza closing is at 2, not 1 — a live
                        // probe against the real parser class proved it, the
                        // hard way, after every inbound owner message had
                        // been parsed correctly and then dropped here.
                        parser.name == "message" && parser.depth == 2 -> {
                            val b = body?.toString()
                            if (b != null) {
                                listener.onMessage(msgFrom, msgTo, msgType, msgId, b, requestsReceipt)
                            }
                            body = null
                        }
                        else -> {}
                    }
                XmlPullParser.END_DOCUMENT -> throw IOException("stream ended")
                else -> {}
            }
        }
    }
}
