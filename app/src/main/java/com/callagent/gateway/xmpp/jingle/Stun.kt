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

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * STUN (RFC 5389) and TURN (RFC 5766) message encoding, the minimum an
 * ICE-lite endpoint and a TURN client need — hand-rolled like the SIP and
 * XMPP stacks, because the useful part of STUN is two header formats and
 * a dozen attributes, and a library that knows the whole protocol brings
 * an event loop and an opinion about threading we do not want inside a
 * call.
 *
 * Layout never varies: type, length, magic cookie, 12-byte transaction id,
 * then attributes of type, length, value, padded to a word.  Everything
 * about ICE and TURN that matters to a call fits on this page.
 */
object Stun {

    const val MAGIC = 0x2112A442

    // Message types (request, then success/error of the same family).
    const val BINDING_REQUEST = 0x0001
    const val BINDING_SUCCESS = 0x0101
    const val BINDING_ERROR = 0x0111
    const val ALLOCATE = 0x0003
    const val ALLOCATE_SUCCESS = 0x0103
    const val ALLOCATE_ERROR = 0x0113
    const val REFRESH = 0x0004
    const val REFRESH_SUCCESS = 0x0104
    const val REFRESH_ERROR = 0x0114
    const val CREATE_PERMISSION = 0x0008
    const val PERMISSION_SUCCESS = 0x0108
    const val CHANNEL_BIND = 0x0009
    const val CHANNEL_BIND_SUCCESS = 0x0109
    // RFC 5766 §9.3/§10.4: the values were once written as 0x0006/0x0007 —
    // attribute-type numbers, not message types — which made every Data
    // Indication fall into the unknown-message branch, so relayed ICE
    // checks arrived by the hundred and were answered never.
    const val SEND_INDICATION = 0x0016
    const val DATA_INDICATION = 0x0017

    /** Error response of any request: request type | 0x0110. */
    fun errorTypeOf(requestType: Int): Int = requestType or 0x0110

    // Attributes.
    const val ATTR_MAPPED = 0x0001
    const val ATTR_USERNAME = 0x0006
    const val ATTR_MESSAGE_INTEGRITY = 0x0008
    const val ATTR_ERROR_CODE = 0x0009
    const val ATTR_CHANNEL_NUMBER = 0x000C
    const val ATTR_LIFETIME = 0x000D
    const val ATTR_XOR_PEER = 0x0012
    const val ATTR_DATA = 0x0013
    const val ATTR_REALM = 0x0014
    const val ATTR_NONCE = 0x0015
    const val ATTR_XOR_RELAYED = 0x0016
    const val ATTR_REQUESTED_TRANSPORT = 0x0019
    const val ATTR_XOR_MAPPED = 0x0020
    const val ATTR_PRIORITY = 0x0024
    const val ATTR_FINGERPRINT = 0x8028

    /** One STUN message in flight or in hand, key on the transaction id. */
    class Message(type: Int) {
        var msgType = type
        var txId = newTxId()
        val attrs = ArrayList<Pair<Int, ByteArray>>()

        fun attr(type: Int, value: ByteArray): Message {
            attrs.add(type to value)
            return this
        }

        fun attrInt(type: Int, v: Int): Message = attr(type, byteArrayOf(
            (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte()))

        fun attrString(type: Int, s: String): Message = attr(type, s.toByteArray(Charsets.US_ASCII))

        fun attrAddress(type: Int, ip: InetAddress, port: Int) {
            val a = ip.address
            require(a.size == 4) { "IPv6 addresses not carried by this gateway" }
            val xor = type == ATTR_XOR_MAPPED || type == ATTR_XOR_RELAYED || type == ATTR_XOR_PEER
            val encoded = if (xor) {
                // Family and the top bits of the port XOR with the cookie,
                // the address XORs with the cookie in full for IPv4.
                val p = port xor (MAGIC ushr 16)
                val x = be32(a, 0) xor MAGIC
                byteArrayOf(0, 1, (p ushr 8).toByte(), p.toByte(),
                    (x ushr 24).toByte(), (x ushr 16).toByte(), (x ushr 8).toByte(), x.toByte())
            } else {
                byteArrayOf(0, 1, (port ushr 8).toByte(), port.toByte(), a[0], a[1], a[2], a[3])
            }
            attr(type, encoded)
        }

        /** Encode without integrity — usable only where no key is expected. */
        fun encode(): ByteArray = encode(null, addFingerprint = false)

        /**
         * Encode with MESSAGE-INTEGRITY.  The MAC covers the message up to
         * this attribute with the header length pointing at the end of it,
         * per RFC 5389 §15.4 — the one detail every hand-rolled stack gets
         * wrong, so it lives in exactly one place.
         */
        fun encode(key: ByteArray?, addFingerprint: Boolean): ByteArray {
            val out = ByteArrayOutputStream(128)
            val body = ByteArrayOutputStream(128)
            for ((t, v) in attrs) {
                body.write(t shr 8); body.write(t)
                body.write(v.size shr 8); body.write(v.size)
                body.write(v)
                val pad = (4 - v.size % 4) % 4
                repeat(pad) { body.write(0) }
            }
            val bodyBytes = body.toByteArray()
            val integrity = key != null
            val fp = addFingerprint
            val length = bodyBytes.size + (if (integrity) 24 else 0) + (if (fp) 8 else 0)
            out.write(msgType shr 8); out.write(msgType)
            out.write(length shr 8); out.write(length)
            out.write(MAGIC shr 24); out.write(MAGIC shr 16); out.write(MAGIC shr 8); out.write(MAGIC)
            out.write(txId)
            out.write(bodyBytes)

            val base = out.toByteArray()
            if (integrity) {
                // The HMAC input is the message so far with its header
                // length rewritten to include the 24 bytes of this
                // attribute.
                val patched = base.clone().also {
                    it[2] = ((base.size + 24 - 20) shr 8).toByte()
                    it[3] = ((base.size + 24 - 20)).toByte()
                }
                val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(key, "HmacSHA1")) }
                    .doFinal(patched)
                out.write(ATTR_MESSAGE_INTEGRITY shr 8); out.write(ATTR_MESSAGE_INTEGRITY)
                out.write(0); out.write(20)
                out.write(mac)
            }
            if (fp) {
                val patched = out.toByteArray().also {
                    val len = (it.size + 8 - 20)
                    it[2] = (len shr 8).toByte(); it[3] = len.toByte()
                }
                // RFC 5389 §15.5: the CRC is XORed with 0x5354554E — the
                // ASCII of "STUN".  This was once written as the magic
                // cookie, which made every FINGERPRINT wrong while staying
                // self-consistent, so our own decode round-tripped but every
                // libwebrtc peer silently discarded all of our responses —
                // the exact wire bytes of their checks confirmed the real
                // constant.
                val crc = java.util.zip.CRC32().apply { update(patched) }.value.toInt() xor 0x5354554E
                out.write(ATTR_FINGERPRINT shr 8); out.write(ATTR_FINGERPRINT)
                out.write(0); out.write(4)
                out.write(crc shr 24); out.write(crc shr 16); out.write(crc shr 8); out.write(crc)
            }
            return out.toByteArray()
        }

        fun attrBytes(type: Int): ByteArray? =
            attrs.firstOrNull { it.first == type }?.second

        fun attrString(type: Int): String? =
            attrBytes(type)?.toString(Charsets.US_ASCII)

        fun error(): Int {
            val b = attrBytes(ATTR_ERROR_CODE) ?: return 0
            return if (b.size >= 4) ((b[2].toInt() and 0xff) * 100) + (b[3].toInt() and 0xff) else 0
        }

        /** The address of an XOR'd address attribute, un-XOR'd. */
        fun attrXorAddress(type: Int): Pair<InetAddress, Int>? {
            val b = attrBytes(type) ?: return null
            if (b.size < 8) return null
            val port = ((b[2].toInt() and 0xff) shl 8 or (b[3].toInt() and 0xff)) xor (MAGIC ushr 16)
            val x = be32(b, 4) xor MAGIC
            val ip = InetAddress.getByAddress(byteArrayOf(
                (x ushr 24).toByte(), (x ushr 16).toByte(), (x ushr 8).toByte(), x.toByte()))
            return ip to port
        }

        companion object {
            fun newTxId(): ByteArray =
                ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }

            /** Parse a datagram; null when it is not a STUN message at all. */
            fun parse(p: ByteArray, len: Int): Message? {
                if (len < 20) return null
                val t = ((p[0].toInt() and 0xff) shl 8) or (p[1].toInt() and 0xff)
                val bodyLen = ((p[2].toInt() and 0xff) shl 8) or (p[3].toInt() and 0xff)
                if (t and 0xC000 != 0) return null
                if (((p[4].toInt() and 0xff) shl 24) or ((p[5].toInt() and 0xff) shl 16) or
                    ((p[6].toInt() and 0xff) shl 8) or (p[7].toInt() and 0xff) != MAGIC) return null
                val m = Message(t)
                // The transaction id sits after the magic cookie:
                // type(2) len(2) cookie(4) then txid, bytes 8 through 20.
                // This was written as 4..16 once, which silently corrupts
                // every response this gateway ever sent — the cookie and
                // half the id instead of the id — so every ICE check the
                // peer made timed out unmatched.  Boundaries, not bytes.
                m.txId = p.copyOfRange(8, 20)
                var off = 20
                val end = minOf(20 + bodyLen, len)
                while (off + 4 <= end) {
                    val at = ((p[off].toInt() and 0xff) shl 8) or (p[off + 1].toInt() and 0xff)
                    val al = ((p[off + 2].toInt() and 0xff) shl 8) or (p[off + 3].toInt() and 0xff)
                    if (off + 4 + al > end) break
                    m.attrs.add(at to p.copyOfRange(off + 4, off + 4 + al))
                    off += 4 + al + ((4 - al % 4) % 4)
                }
                return m
            }
        }
    }

    /**
     * Verify a message's MESSAGE-INTEGRITY.  The key is the ICE password
     * of whoever the message was sent to — a check from the peer is
     * signed with ours, our responses to its checks are signed with
     * theirs, TURN is signed with the long-term-credential key.
     */
    fun verifyIntegrity(p: ByteArray, len: Int, key: ByteArray): Boolean {
        // Locate the attribute, then recompute over the message with the
        // header length the attribute itself implies.  The MAC input is
        // everything BEFORE this attribute — its own four header bytes are
        // excluded, the same way encode() signs before writing them.  An
        // earlier version hashed four bytes too many, which no peer's
        // check ever survived: our own TURN traffic still worked, because
        // encode() had it right all along, so the bug only ever surfaced
        // as silence in the face of inbound ICE.
        var off = 20
        while (off + 4 <= len) {
            val at = ((p[off].toInt() and 0xff) shl 8) or (p[off + 1].toInt() and 0xff)
            val al = ((p[off + 2].toInt() and 0xff) shl 8) or (p[off + 3].toInt() and 0xff)
            if (at == ATTR_MESSAGE_INTEGRITY) {
                if (off + 24 > len) return false
                val patched = p.copyOf(len).also {
                    val implied = off + 24 - 20
                    it[2] = (implied shr 8).toByte(); it[3] = implied.toByte()
                }
                val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(key, "HmacSHA1")) }
                    .doFinal(patched.copyOfRange(0, off))
                val given = p.copyOfRange(off + 4, off + 24)
                return mac.contentEquals(given)
            }
            off += 4 + al + ((4 - al % 4) % 4)
        }
        return false
    }

    /**
     * A TURN REST credential pair (draft-uberti-behave-turn-rest): the
     * username is the expiry as decimal epoch seconds, the password is the
     * shared secret HMAC'd over it.  coturn derives the same pair from its
     * static-auth-secret, so neither side ever stores a password.
     */
    fun restCredentials(secret: String, ttlSeconds: Long): Pair<String, String> {
        val username = (System.currentTimeMillis() / 1000 + ttlSeconds).toString()
        val mac = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(secret.toByteArray(), "HmacSHA1")) }
            .doFinal(username.toByteArray())
        return username to android.util.Base64.encodeToString(mac, android.util.Base64.NO_WRAP)
    }

    /** The long-term-credential key: MD5(user:realm:password), as the
     *  raw digest — RFC 5389 §15.4.  A hex rendering here once made the
     *  MESSAGE-INTEGRITY a signature of the right data with the wrong
     *  key, which no server will ever accept. */
    fun ltcKey(username: String, realm: String, password: String): ByteArray =
        MessageDigest.getInstance("MD5")
            .digest("$username:$realm:$password".toByteArray(Charsets.US_ASCII))

    /** The first-byte classification RFC 5764 §5.1 uses to split one socket. */
    fun isStun(b: Int): Boolean = b in 0..3 || b in 0x40..0x7F
    fun isDtls(b: Int): Boolean = b in 20..63
    fun isRtp(b: Int): Boolean = b in 128..191

    /** Big-endian u32. */
    private fun be32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or (b[off + 3].toInt() and 0xff)
}
