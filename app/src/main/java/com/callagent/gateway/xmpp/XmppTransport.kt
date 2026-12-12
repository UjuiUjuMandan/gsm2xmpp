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
package com.callagent.gateway.xmpp

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.BufferedWriter
import java.io.IOException
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * A connection to the XMPP server as an external component (XEP-0114).
 *
 * Hand-rolled, like the SIP stack next door, for the same reasons: the
 * component protocol is one XML stream with one digest handshake, and a
 * library that can do it brings along an opinion about every other XMPP
 * feature we do not use.  The gateway is a component rather than a client
 * account so it owns a whole domain: every phone number that ever sends
 * an SMS becomes its own address, +4917098765432@jabber.example.org, and
 * a reply to that address is a reply to that sender.  A client account has
 * exactly one address, which would collapse every conversation into a
 * single thread.
 *
 * What this class does not do is XMPP semantics: no presence, no roster, no
 * MAM, no SASL.  It connects, authenticates by digest, keeps the stream
 * open with whitespace keepalives, parses whole stanzas out of the stream
 * into [XmlEl] trees, and writes stanzas back — the bridge semantics, the
 * OMEMO answering included, live in the service.
 *
 * The handshake digest is SHA-1 of the stream id followed by the secret
 * (XEP-0114 §3) — that order, not the other way round, a distinction a
 * live test on the server side has already caught once.
 *
 * Two parser facts, both paid for in the field.  KXmlParser's
 * setInput(InputStream, encoding) peeks a byte even with the encoding
 * given, so it must not be set before our own stream header is written or
 * the handshake deadlocks.  And at END_TAG the reported depth is the
 * closing element's own (the decrement lands on the next next()) —
 * stanzas are recognisable at START by depth 2, at END by depth 2.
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
    /** Everything the reader pulls a stanza apart into, and the hook for
     *  our own iq round trips. */
    interface Listener {
        /** One complete stanza — message, iq or presence — as a tree.
         *  Called on the reader thread; anything slow goes elsewhere. */
        fun onStanza(root: XmlEl)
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

    // ── our own iq round trips ──────────────────────────

    private class Pending(val callback: (XmlEl?) -> Unit, val deadline: Long)

    private val pendingIq = ConcurrentHashMap<String, Pending>()
    private var iqSeq = 0

    /**
     * One iq of ours: minted id, registered callback, written to the
     * stream.  The callback fires with the result/error stanza, or with
     * null when the answer never comes — timeout, disconnect, send
     * failure — the distinction the caller cannot act on anyway.
     */
    fun sendIq(to: String, payload: String, timeoutMs: Long = 10_000, callback: (XmlEl?) -> Unit) {
        sendIq(to, payload, "get", timeoutMs, null, callback)
    }

    /** Same, with the iq type chosen by the caller — session-initiate is
     *  a 'set', and its result or error is the only delivery receipt a
     *  Jingle offer ever gets.  [from] overrides the component domain,
     *  which a Jingle stanza needs: it must appear to come from the
     *  number-JID the owner is talking to, not from the bare domain. */
    fun sendIq(
        to: String, payload: String, type: String,
        timeoutMs: Long = 10_000, from: String? = null,
        callback: (XmlEl?) -> Unit
    ) {
        val id = "g${iqSeq++}"
        val sender = (from ?: domain).replace("&", "&amp;").replace("'", "&apos;")
        val stanza = "<iq type='$type' id='$id' from='$sender' to='${to.replace("&", "&amp;").replace("'", "&apos;")}'>" +
            payload + "</iq>"
        pendingIq[id] = Pending(callback, System.currentTimeMillis() + timeoutMs)
        if (!send(stanza)) {
            pendingIq.remove(id)?.callback?.invoke(null)
        }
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
        failAllPending()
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

        // Our header goes out before the parser touches the input: see the
        // class comment for the peek-ahead trap this order dodges.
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
                    if (parser.name == "stream") sid = parser.getAttributeValue(null, "id")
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
                // The sweep rides the keepalive tick: iq answers are rare,
                // so no point keeping a timer thread of their own.
                sweepPending()
            }
        }

        readLoop(parser, gen)
        failAllPending()   // answers to our iq cannot arrive on a dead stream
        return true
    }

    /**
     * Build an [XmlEl] tree per stanza and hand it over.  The stream header
     * is depth 1; a stanza closes when the stack drains back to it.  Every
     * stanza the component has an opinion about — message, iq — is routed
     * by the service on name; whatever else appears is dropped here, after
     * a look at pending iq round trips of our own.
     */
    private fun readLoop(parser: XmlPullParser, gen: Int) {
        val stack = ArrayList<XmlEl>()

        while (online && gen == generation) {
            when (parser.next()) {
                XmlPullParser.START_TAG -> {
                    val el = XmlEl(parser.name, parser.namespace)
                    for (i in 0 until parser.attributeCount) {
                        el.attrs[parser.getAttributeName(i)] = parser.getAttributeValue(i)
                    }
                    stack.lastOrNull()?.children?.add(el)
                    stack.add(el)
                }
                XmlPullParser.TEXT ->
                    stack.lastOrNull()?.text?.append(parser.text)
                XmlPullParser.END_TAG -> {
                    if (stack.isNotEmpty()) {
                        val el = stack.removeAt(stack.size - 1)
                        if (stack.isEmpty()) dispatch(el)
                    }
                }
                XmlPullParser.END_DOCUMENT -> throw IOException("stream ended")
                else -> {}
            }
        }
    }

    private fun dispatch(el: XmlEl) {
        // Our own iq round trips first: a result or error carrying a
        // pending id completes it, and nothing else in the bridge sees it.
        if (el.name == "iq") {
            val id = el.attr("id")
            val type = el.attr("type")
            if (id != null && (type == "result" || type == "error")) {
                val p = pendingIq.remove(id)
                if (p != null) {
                    p.callback(el)
                    return
                }
            }
        }
        listener.onStanza(el)
    }

    private fun sweepPending() {
        val now = System.currentTimeMillis()
        for ((id, p) in pendingIq) {
            if (p.deadline < now) pendingIq.remove(id)?.callback?.invoke(null)
        }
    }

    private fun failAllPending() {
        for ((_, p) in pendingIq) p.callback.invoke(null)
        pendingIq.clear()
    }
}
