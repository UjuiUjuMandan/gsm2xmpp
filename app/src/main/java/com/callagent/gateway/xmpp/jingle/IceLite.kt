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

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import kotlin.concurrent.thread

/**
 * ICE-lite (RFC 5245 §4.2) for one call, plus the TURN client (RFC 5766)
 * that gives the gateway a candidate reachable from outside the home LAN.
 *
 * Lite means: no connectivity checks of our own, no candidate gathering
 * beyond what a socket and a TURN allocation produce, no aggressive
 * nomination.  The full ICE peer — Conversations, libwebrtc — checks us,
 * and the first valid check to arrive fixes the pair everything is sent
 * to.  That is the entire role of a lite endpoint, and it is why this
 * file is a socket demuxer and not an engine.
 *
 * One UDP socket carries STUN, DTLS and SRTP together, told apart by the
 * first byte alone (RFC 5764 §5.1: 0-3 and 0x40-0x7F STUN/TURN, 20-63
 * DTLS, 128-191 RTP).  Splitting them into queues here is what lets the
 * DTLS stack and the RTP session below share a port without knowing
 * about each other.
 */
class IceLite(
    private val port: Int,
    private val localUfrag: String,
    private val localPwd: String,
    /** TURN server address, or null when the call is to run LAN-only. */
    private val turnHost: String?,
    private val turnPort: Int,
    private val turnSecret: String?,
    private val log: (String) -> Unit
) {
    interface Listener {
        /** A candidate appeared; the caller sends it as transport-info.
         *  Called on the reader/allocator threads. */
        fun onCandidate(c: Candidate)
    }

    class Candidate(
        val type: String,       // "host" | "relay"
        val ip: String,
        val port: Int,
        val foundation: Int,
        val priority: Long,
        val id: String = UUID.randomUUID().toString().substring(0, 8)
    ) {
        fun component(): String =
            "component='1' foundation='$foundation' generation='0' id='$id' " +
                "ip='$ip' port='$port' priority='$priority' protocol='udp' type='$type'"
    }

    @Volatile var listener: Listener? = null

    private var socket = DatagramSocket(null)
    @Volatile private var running = false

    /** DTLS records from the peer, drained by the DTLS stack. */
    val dtlsQueue = LinkedBlockingQueue<ByteArray>(64)
    /** SRTP packets from the peer, drained by the RTP session. */
    val rtpQueue = LinkedBlockingQueue<ByteArray>(256)

    // ── selected pair ──────────────────────────────────
    /** The remote the first valid check came from; everything goes there. */
    @Volatile private var selectedAddr: InetAddress? = null
    @Volatile private var selectedPort = 0
    /** True when the pair's path is through the TURN relay. */
    @Volatile private var selectedViaRelay = false
    /** Set once the first check is authenticated — the pair is live. */
    @Volatile var connected = false
        private set

    // ── TURN state ────────────────────────────────────
    private var turnAuth: Triple<String, String, String>? = null  // user, pass, realm
    private var turnNonce: ByteArray? = null
    @Volatile private var relayAddr: InetAddress? = null
    @Volatile private var relayPort = 0
    private val permissions = java.util.concurrent.ConcurrentHashMap.newKeySet<InetAddress>()

    // One permission dance at a time: parallel dances share the single
    // response queue and steal each other's replies, which once read as
    // "no answer" what was really a 441 landing in the wrong thread.
    private val permLock = Any()
    @Volatile private var refreshThread: Thread? = null
    /** Responses to our own TURN requests, fished out by [receiveStun]. */
    private val turnResponses = LinkedBlockingQueue<Stun.Message>(32)
    @Volatile private var turnServer: InetAddress? = null

    val candidates: List<Candidate>
        get() = buildList {
            val hostIp = localHostIp()
            // The advertised port is the one the kernel actually bound,
            // not the constructor's [port] (0 = "pick one") — a host
            // candidate with port 0 is a candidate nobody can dial.
            val hostPort = if (running) localPort() else port
            if (hostIp != null && hostPort > 0)
                add(Candidate("host", hostIp, hostPort, 1, 2130706431L))
            if (relayAddr != null && relayPort != 0)
                add(Candidate("relay", relayAddr!!.hostAddress, relayPort, 2, 1694498815L))
        }

    // ── credentials from the remote's session-accept ───
    @Volatile var remoteUfrag = ""
    @Volatile var remotePwd = ""

    fun start() {
        socket.reuseAddress = true
        socket.bind(InetSocketAddress(port))
        socket.soTimeout = 500
        running = true
        if (turnHost != null && !turnSecret.isNullOrEmpty()) {
            runCatching { turnServer = InetAddress.getByName(turnHost) }
        }

        spawn("ice-reader") { readLoop() }
        if (turnServer != null) {
            spawn("ice-turn-alloc") { allocate() }
        }
    }

    fun stop() {
        running = false
        runCatching { socket.close() }
        refreshThread?.interrupt()
    }

    /** The port the kernel picked; only meaningful after [start]. */
    fun localPort(): Int = socket.localPort

    /** Remote candidates arrived (session-accept or transport-info):
     *  remember the credentials and let the relay hear from them. */
    fun onRemoteCredentials(ufrag: String, pwd: String) {
        remoteUfrag = ufrag
        remotePwd = pwd
    }

    fun onRemoteCandidate(ip: InetAddress, port: Int) {
        // Candidates can beat the TURN allocation: the remote answers
        // while our allocate is still in its 401 round trip.  Remembering
        // them unconditionally and letting createPermission wait for the
        // relay keeps that race from dropping a peer for good — once cost
        // a call its only working path.
        if (turnServer == null) return
        if (permissions.add(ip)) {
            spawn("ice-turn-perm") { createPermission(ip) }
        }
    }

    // ── inbound demux ─────────────────────────────────

    /** Android kills the whole process on any uncaught exception in any
     *  thread — one interrupted sleep in the TURN refresher crashed the
     *  gateway at every call end, which took the XMPP component offline
     *  mid-session and left the owner's server eating host-unknown
     *  rejections until its s2s went into long backoff.  Housekeeping
     *  threads must never be able to take the app down with them. */
    private fun spawn(name: String, body: () -> Unit): Thread =
        thread(name = name) {
            try {
                body()
            } catch (_: InterruptedException) {
                // stop() interrupts the refresher on purpose
            } catch (e: Throwable) {
                log("ICE: $name died: ${e.message}")
            }
        }

    private fun readLoop() {
        val buf = ByteArray(4096)
        while (running) {
            val n = try {
                val p = DatagramPacket(buf, buf.size)
                socket.receive(p)
                handleRaw(buf, p.length, p.address, p.port)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (e: Exception) {
                if (running) log("ICE: reader stopped: ${e.message}")
                return
            }
        }
    }

    /** One datagram, split by its first byte into the queue it belongs to. */
    private fun handleRaw(buf: ByteArray, len: Int, from: InetAddress, fromPort: Int) {
        val first = buf[0].toInt() and 0xff
        when {
            Stun.isStun(first) -> handleStun(buf, len, from, fromPort)
            Stun.isDtls(first) -> dtlsQueue.offer(buf.copyOf(len))
            Stun.isRtp(first) -> rtpQueue.offer(buf.copyOf(len))
            else -> {}   // unknown first byte: ICE drops it, so do we
        }
    }

    private fun handleStun(buf: ByteArray, len: Int, from: InetAddress, fromPort: Int) {
        val m = Stun.Message.parse(buf, len) ?: return
        // Responses to our own TURN traffic come from the server and are
        // consumed by whoever is waiting on [turnResponses]; indications
        // carrying peer packets are handled here.
        if (from == turnServer && m.msgType in 0x0100..0x01FF) {
            turnResponses.offer(m)
            return
        }
        when (m.msgType) {
            Stun.BINDING_REQUEST -> respondBinding(m, buf, len, from, fromPort, viaRelay = false)
            Stun.DATA_INDICATION -> {
                // The peer sent to our relayed address; the server wraps
                // it here.  What came off the wire to us is from the TURN
                // server, the real peer is inside.
                val peer = m.attrXorAddress(Stun.ATTR_XOR_PEER) ?: return
                val data = m.attrBytes(Stun.ATTR_DATA) ?: return
                val firstByte = data[0].toInt() and 0xff
                if (Stun.isStun(firstByte)) {
                    val inner = Stun.Message.parse(data, data.size)
                    if (inner?.msgType == Stun.BINDING_REQUEST)
                        respondBinding(inner, data, data.size, peer.first, peer.second, viaRelay = true)
                } else if (Stun.isDtls(firstByte)) dtlsQueue.offer(data)
                else if (Stun.isRtp(firstByte)) rtpQueue.offer(data)
            }
            Stun.SEND_INDICATION -> {}
            else -> {}
        }
    }

    /**
     * The heart of being a lite endpoint: answer a check, and on the
     * first valid one, fix the pair.  USERNAME must start with our ufrag
     * and the MESSAGE-INTEGRITY must be over our password; anything else
     * is not ICE, and gets no answer at all.
     */
    private fun respondBinding(
        m: Stun.Message, raw: ByteArray, rawLen: Int,
        from: InetAddress, fromPort: Int, viaRelay: Boolean
    ) {
        val username = m.attrString(Stun.ATTR_USERNAME) ?: return
        if (!username.startsWith("$localUfrag:")) return
        if (!Stun.verifyIntegrity(raw, rawLen, localPwd.toByteArray())) return

        val resp = Stun.Message(Stun.BINDING_SUCCESS).apply {
            txId = m.txId
            attrAddress(Stun.ATTR_XOR_MAPPED, from, fromPort)
        }
        sendRaw(resp.encode(localPwd.toByteArray(), addFingerprint = true), from, fromPort, viaRelay)

        if (!connected) {
            selectedAddr = from
            selectedPort = fromPort
            selectedViaRelay = viaRelay
            connected = true
            log("ICE: pair selected ${from.hostAddress}:$fromPort${if (viaRelay) " (relay)" else ""}")
        }
    }

    // ── outbound media ─────────────────────────────────

    /** Send RTP/SRTP to the selected pair, wrapped for the relay if that
     *  is the path.  Before a pair exists the packet goes nowhere: sending
     *  blind towards a full-ICE peer would only confuse its far side. */
    fun sendRtp(data: ByteArray) {
        val a = selectedAddr ?: return
        sendRaw(data, a, selectedPort, selectedViaRelay)
    }

    /** DTLS records ride the same socket and the same selected pair. */
    fun sendDtls(data: ByteArray) {
        val a = selectedAddr ?: return
        sendRaw(data, a, selectedPort, selectedViaRelay)
    }

    private fun sendRaw(data: ByteArray, to: InetAddress, toPort: Int, viaRelay: Boolean) {
        if (!running) return
        if (viaRelay) {
            // turnServer is resolved once in start(); falling back to a
            // fresh lookup here would run DNS on every relayed packet —
            // fifty times a second of RTP.
            val srv = turnServer ?: return
            val ind = Stun.Message(Stun.SEND_INDICATION).apply {
                attrAddress(Stun.ATTR_XOR_PEER, to, toPort)
                attr(Stun.ATTR_DATA, data)
            }
            val bytes = ind.encode()
            socket.send(DatagramPacket(bytes, bytes.size, srv, turnPort))
        } else {
            socket.send(DatagramPacket(data, data.size, to, toPort))
        }
    }

    // ── TURN client ────────────────────────────────────

    /**
     * Allocate a relay with REST credentials.  coturn answers the first
     * attempt with a 401 carrying its realm and nonce; the retry is
     * signed with the long-term-credential key derived from the REST
     * pair.  On success the relayed address becomes a candidate and every
     * permitted peer can be relayed through it.
     */
    private fun allocate() {
        try {
            log("ICE: TURN allocate on $turnHost:$turnPort")
            val (user, pass) = Stun.restCredentials(turnSecret!!, 3600)
            val server = InetAddress.getByName(turnHost)
            var realm = ""
            var nonce: ByteArray? = null
            var relay: Pair<InetAddress, Int>? = null

            for (attempt in 1..5) {
                val req = Stun.Message(Stun.ALLOCATE).apply {
                    // REQUESTED-TRANSPORT is not an integer attribute: the
                    // protocol number leads the value, then three zero
                    // bytes (RFC 5766 §6.2).  Writing 17 as a big-endian
                    // u32 puts the protocol byte last, and coturn answers
                    // that with 400 Bad Request.
                    attr(Stun.ATTR_REQUESTED_TRANSPORT, byteArrayOf(17, 0, 0, 0))
                    if (nonce != null) {
                        attrString(Stun.ATTR_USERNAME, user)
                        attrString(Stun.ATTR_REALM, realm)
                        attr(Stun.ATTR_NONCE, nonce!!)
                    }
                }
                // The first attempt carries no integrity at all — coturn
                // answers it with the 401 that hands over the realm and
                // nonce the signed retry is built on.  An empty-key
                // MESSAGE-INTEGRITY would be a signature, not an absence
                // of one.
                val encoded = if (nonce != null) req.encode(Stun.ltcKey(user, realm, pass), false)
                    else req.encode()
                socket.send(DatagramPacket(encoded, encoded.size, server, turnPort))

                // A reply lost over the transpacific hop is routine, not
                // fatal: start the whole challenge cycle over rather than
                // dropping the relay — one lost packet once cost the call
                // its entire TURN path, with two attempts left unused.
                val resp = receiveStun(mutableSetOf(Stun.ALLOCATE_SUCCESS, Stun.ALLOCATE_ERROR))
                if (resp == null) {
                    log("ICE: TURN attempt $attempt — no reply in 4s, restarting challenge cycle")
                    nonce = null
                    continue
                }
                log("ICE: TURN attempt $attempt → 0x${resp.msgType.toString(16)} err=${resp.error()}")
                if (resp.msgType == Stun.ALLOCATE_SUCCESS) {
                    relay = resp.attrXorAddress(Stun.ATTR_XOR_RELAYED)
                    break
                }
                when (resp.error()) {
                    401 -> {
                        realm = resp.attrString(Stun.ATTR_REALM) ?: ""
                        nonce = resp.attrBytes(Stun.ATTR_NONCE)
                        if (nonce == null) throw IOException("TURN: 401 without nonce")
                        // Pin the credentials here: every later transaction
                        // on this allocation must carry this same username,
                        // or coturn answers 441 Wrong Credentials.
                        turnAuth = Triple(user, pass, realm)
                        turnNonce = nonce
                    }
                    else -> throw IOException("TURN: allocate error ${resp.error()}")
                }
            }
            if (relay == null) throw IOException("TURN: no relayed address")

            relayAddr = relay!!.first
            relayPort = relay!!.second
            // No permission is minted for the server itself: coturn never
            // answers one, and holding the permission lock through three
            // futile challenge cycles starved every real peer permission
            // at call start.  A peer that relays through this same server
            // shows up in the Data Indication's XOR-PEER as its own
            // relayed address, which the candidate list already covers.
            log("ICE: TURN relay ${relayAddr!!.hostAddress}:$relayPort")
            listener?.onCandidate(candidates.last { it.type == "relay" })

            refreshThread = spawn("ice-turn-refresh") {
                while (running && relayAddr != null) {
                    Thread.sleep(240_000)
                    if (!running || relayAddr == null) return@spawn
                    // The allocation's own credentials — a fresh REST mint
                    // is a different username and earns 441 Wrong
                    // Credentials from coturn on refresh just the same.
                    val t = turnAuth ?: run { relayAddr = null; return@spawn }
                    val u2 = t.first
                    val p2 = t.second
                    val r = Stun.Message(Stun.REFRESH).apply {
                        attrInt(Stun.ATTR_LIFETIME, 600)
                        attrString(Stun.ATTR_USERNAME, u2)
                        attrString(Stun.ATTR_REALM, realm)
                        attr(Stun.ATTR_NONCE, nonce!!)
                    }
                    val encoded = r.encode(Stun.ltcKey(u2, realm, p2), false)
                    socket.send(DatagramPacket(encoded, encoded.size, server, turnPort))
                    when (val resp = receiveStun(mutableSetOf(Stun.REFRESH_SUCCESS, Stun.REFRESH_ERROR))) {
                        null -> { log("ICE: TURN refresh unanswered"); relayAddr = null; return@spawn }
                        else -> if (resp.msgType == Stun.REFRESH_ERROR) {
                            log("ICE: TURN refresh error ${resp.error()}")
                            relayAddr = null
                            return@spawn
                        }
                    }
                }
            }
        } catch (e: Exception) {
            if (running) log("ICE: TURN unavailable — ${e.message}; relay path lost")
        }
    }

    /** Allow one peer IP to send through the relay. */
    private fun createPermission(ip: InetAddress) {
        // The allocation may still be mid-flight; without a relay there is
        // nothing to permit on, but the candidate that asked for this is
        // not going away — wait for the allocation instead of giving up.
        val deadline = System.currentTimeMillis() + 15_000
        while (relayAddr == null && running) {
            if (System.currentTimeMillis() > deadline) return
            Thread.sleep(200)
        }
        if (!running) return
        synchronized(permLock) {
        try {
            val server = turnServer ?: InetAddress.getByName(turnHost)
            // Same transpacific loss math as Allocate: one dropped reply
            // must not cost the peer its relay path for the whole call,
            // so the whole challenge cycle is retried, not just the send.
            for (attempt in 1..3) {
                // The allocation's own username, not a fresh REST mint:
                // coturn answers a CreatePermission signed by anybody
                // else — even a newer timestamp of the same secret —
                // with 441 Wrong Credentials.
                val auth = turnAuth ?: return
                val user = auth.first
                val pass = auth.second
                val req = Stun.Message(Stun.CREATE_PERMISSION).apply {
                    attrAddress(Stun.ATTR_XOR_PEER, ip, 0)
                    attrString(Stun.ATTR_USERNAME, user)
                }
                // Permissions are cheap and unsigned-at-first-attempt works
                // the same as Allocate: 401, then the signed retry.
                val bytes = req.encode()
                socket.send(DatagramPacket(bytes, bytes.size, server, turnPort))
                val resp401 = receiveStun(mutableSetOf(Stun.PERMISSION_SUCCESS, Stun.errorTypeOf(Stun.CREATE_PERMISSION)))
                if (resp401 == null) {
                    log("ICE: permission $attempt for ${ip.hostAddress} unanswered, retrying")
                    continue
                }
                if (resp401.msgType != Stun.errorTypeOf(Stun.CREATE_PERMISSION)) return
                val realm = resp401.attrString(Stun.ATTR_REALM) ?: ""
                val nonce = resp401.attrBytes(Stun.ATTR_NONCE) ?: return
                val req2 = Stun.Message(Stun.CREATE_PERMISSION).apply {
                    attrAddress(Stun.ATTR_XOR_PEER, ip, 0)
                    attrString(Stun.ATTR_USERNAME, user)
                    attrString(Stun.ATTR_REALM, realm)
                    attr(Stun.ATTR_NONCE, nonce)
                }
                val enc = req2.encode(Stun.ltcKey(user, realm, pass), false)
                socket.send(DatagramPacket(enc, enc.size, server, turnPort))
                val resp2 = receiveStun(mutableSetOf(Stun.PERMISSION_SUCCESS, Stun.errorTypeOf(Stun.CREATE_PERMISSION)))
                if (resp2 == null) {
                    log("ICE: signed permission $attempt for ${ip.hostAddress} unanswered, retrying")
                    continue
                }
                if (resp2.msgType != Stun.errorTypeOf(Stun.CREATE_PERMISSION)) return
                // A real error answer (438 stale nonce and friends) — a
                // fresh challenge cycle is exactly what it asks for.
            }
        } catch (e: Exception) {
            if (running) log("ICE: permission for ${ip.hostAddress} failed: ${e.message}")
        }
        }
    }

    /** Pull one of our own request responses out of the reader's
     *  [turnResponses] queue; the reader is the only thread touching the
     *  socket for receive, which removes the race this function used to
     *  have with itself. */
    private fun receiveStun(want: MutableSet<Int>): Stun.Message? {
        val deadline = System.currentTimeMillis() + 4000
        while (System.currentTimeMillis() < deadline && running) {
            val m = turnResponses.poll(500, java.util.concurrent.TimeUnit.MILLISECONDS) ?: continue
            if (m.msgType in want) return m
        }
        return null
    }

    private fun localHostIp(): String? {
        // The LAN address of this phone: enumerate, skip loopback, take the
        // first site-local IPv4.
        val nifs = try {
            java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())
        } catch (_: Exception) {
            emptyList()
        }
        for (nif in nifs) {
            if (!nif.isUp || nif.isLoopback) continue
            val addr = java.util.Collections.list(nif.inetAddresses)
                .firstOrNull { it is java.net.Inet4Address && !it.isLoopbackAddress }
            if (addr != null) return addr.hostAddress
        }
        return null
    }
}
