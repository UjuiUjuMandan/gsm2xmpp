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

import android.content.Context
import android.util.Base64
import org.whispersystems.libsignal.protocol.CiphertextMessage
import org.whispersystems.libsignal.protocol.PreKeySignalMessage
import org.whispersystems.libsignal.protocol.SignalMessage
import org.whispersystems.libsignal.SessionBuilder
import org.whispersystems.libsignal.SessionCipher
import org.whispersystems.libsignal.SignalProtocolAddress
import org.whispersystems.libsignal.ecc.Curve
import org.whispersystems.libsignal.IdentityKey
import org.whispersystems.libsignal.UntrustedIdentityException
import org.whispersystems.libsignal.state.PreKeyBundle
import org.whispersystems.libsignal.util.KeyHelper
import java.security.SecureRandom
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * OMEMO for the component bridge, in the Conversations dialect
 * (eu.siacs.conversations.axolotl) that the owner's client actually speaks.
 *
 * The gateway holds ONE OMEMO identity, shared by every per-number JID: the
 * owner verifies one fingerprint and it covers every conversation with the
 * bridge, which is what the bridge is — one device, many addresses.  In the
 * other direction there is exactly one peer worth encrypting to, the owner,
 * whose device list and bundles are fetched over s2s the way any OMEMO
 * client would fetch them, via PEP queries routed through our server.
 *
 * Why bother, when the SMS leg is plaintext on the carrier anyway: XMPP
 * hops are TLS but the servers terminate it, so without end-to-end
 * encryption the SMS text is readable at disroot (and anywhere between
 * s2s endpoints).  OMEMO ends the protected path at the gateway phone —
 * the device the owner physically holds — which is the correct seam: past
 * it, the message is a carrier SMS, by design.
 */
class OmemoBridge(
    context: Context,
    private val store: OmemoStore,
    private val log: (String) -> Unit
) {
    companion object {
        const val AXOLOTL = "eu.siacs.conversations.axolotl"
        const val NODE_DEVICES = "$AXOLOTL.devicelist"
        const val NODE_BUNDLES = "$AXOLOTL.bundles"
        const val NODE_VERIFICATION = "$AXOLOTL.verification"
        const val PUBSUB = "http://jabber.org/protocol/pubsub"
        const val DISCO_INFO = "http://jabber.org/protocol/disco#info"

        // One identity, one feature list, two consumers: the disco#info
        // answer below and the XEP-0115 caps hash in presence.  A
        // Conversations that sees an unknown caps ver in our presence
        // resolves it by querying our disco — and then re-hashes the
        // answer with its own EntityCapabilities.hash to check it
        // against the ver we advertised.  The two must therefore come
        // from the same source, or the client discards the answer as a
        // mismatch and the number-JIDs stay non-callable.
        const val DISCO_CATEGORY = "gateway"
        const val DISCO_TYPE = "sms"
        const val DISCO_NAME = "gsm2xmpp"
        const val CAPS_NODE = "gsm2xmpp"

        /** Features every number-JID speaks, callable or not: the OMEMO
         *  devicelist (what makes Conversations offer encryption to a
         *  JID at all) and SDP offer/answer, which the RTP paths assume. */
        private val BASE_FEATURES = listOf(
            "$NODE_DEVICES+notify",
            "urn:ietf:rfc:3264",
        )

        /** The jingle set is what makes a number-JID callable in the
         *  owner's UI: RtpCapability requires jingle, ice-udp, rtp and
         *  dtls plus the rtp:audio feature before the call button lights,
         *  and jingle-message:0 is checked before a call is proposed at
         *  all — without it the tap dies as "contact doesn't support
         *  calls".  Advertised only while the bridge is armed — an
         *  unarmed bridge answers every proposal with an instant
         *  reject, so it must not look callable either. */
        private val JINGLE_FEATURES = listOf(
            "urn:xmpp:jingle:1",
            "urn:xmpp:jingle:apps:rtp:1",
            "urn:xmpp:jingle:apps:rtp:audio",
            "urn:xmpp:jingle:transports:ice-udp:1",
            "urn:xmpp:jingle:apps:dtls:0",
            "urn:xmpp:jingle-message:0",
        )

        /** The feature set behind both the caps hash in presence and the
         *  disco#info answer — one source so the client's re-hash of our
         *  answer can never disagree with the ver we advertised. */
        fun discoFeatures(calls: Boolean): List<String> =
            if (calls) BASE_FEATURES + JINGLE_FEATURES else BASE_FEATURES

        /** The ver attribute for [capsXml] — hashed the way this
         *  Conversations fork re-hashes our disco answer, which is not
         *  the way the XEP itself prescribes: identities and features
         *  joined with '<' separators instead of newlines.  Matching
         *  the XEP here would make the check faithful and useless. */
        fun capsVer(calls: Boolean): String {
            fun clean(v: String) = v.replace("<", "&lt;")
            val s = StringBuilder()
            s.append(clean(DISCO_CATEGORY)).append('/')
                .append(clean(DISCO_TYPE)).append('/')
                // xml:lang, never set: the empty middle field their
                // blankNull turns into the second of two slashes.
                .append('/')
                .append(clean(DISCO_NAME)).append('<')
            for (f in discoFeatures(calls).sorted()) s.append(clean(f)).append('<')
            val sha1 = java.security.MessageDigest.getInstance("SHA-1")
                .digest(s.toString().toByteArray(Charsets.UTF_8))
            return java.util.Base64.getEncoder().encodeToString(sha1)
        }

        /** The caps element for our presence stanzas: what makes the
         *  owner's client ask about us in the first place.  The ver
         *  flips with the armed state, so a toggle flip makes the
         *  client re-resolve — that is how the call button retires. */
        fun capsXml(calls: Boolean): String =
            "<c xmlns='http://jabber.org/protocol/caps' hash='sha-1' " +
            "node='$CAPS_NODE' ver='${capsVer(calls)}'/>"
        private const val NUM_PREKEYS = 100
    }

    /** Set by the service once the transport exists; the fetch helpers
     *  below are dead until then. */
    @Volatile var transport: XmppTransport? = null

    /** Whether presence should currently carry the jingle caps.  The
     *  service keeps this in step with the armed Jingle bridge.  Plain
     *  disco#info queries (no caps node) are answered from it; caps-
     *  resolving queries are matched by the ver they name, which cannot
     *  drift even if the toggle flips between our presence and the
     *  query. */
    @Volatile var advertiseCalls: Boolean = false

    /** The owner's device ids, cached to keep inbound SMS latency off the
     *  s2s round trip.  Refreshed on TTL or on any send that failed. */
    @Volatile private var ownerDevices: List<Int>? = null
    @Volatile private var ownerDevicesAt = 0L
    private val devicesLock = Object()

    /** Sessions rebuilt from the peer's live bundle since this process
     *  started, per device.  A stored session says nothing about the
     *  peer's half of it: a crash storm here or a client reset there can
     *  leave the two ratchets out of step, and then every normal message
     *  we send lands as "Failed to decrypt OMEMO" forever, because the
     *  sender never learns of the failure.  So once per process — the
     *  window where a torn write or a peer reset could have slipped in —
     *  the first send rebuilds from the peer's current bundle, which
     *  makes that message a prekey one and re-bootstraps both sides. */
    private val rebuiltThisProcess =
        java.util.Collections.synchronizedSet(HashSet<SignalProtocolAddress>())

    // ── identity bootstrap ──────────────────────────────

    /**
     * Generate the identity on first boot: identity key, registration id,
     * a random device id, one signed prekey and a batch of one-time
     * prekeys.  Everything persists immediately — losing the identity key
     * after a peer has trusted it is the one unrecoverable mistake here.
     */
    fun bootstrap() {
        if (store.initialized()) {
            log("OMEMO: ready, device ${store.deviceId}, fingerprint ${store.fingerprint()}")
            return
        }
        val identity = KeyHelper.generateIdentityKeyPair()
        val spk = KeyHelper.generateSignedPreKey(identity, 1)
        val preKeys = KeyHelper.generatePreKeys(0, NUM_PREKEYS)
        synchronized(devicesLock) {
            store.identity = identity
            store.registrationId = KeyHelper.generateRegistrationId(false)
            store.deviceId = SecureRandom().nextInt(Int.MAX_VALUE - 1) + 1
            store.storeSignedPreKey(spk)
            store.storePreKeys(preKeys)
            // save() happens inside the store calls; the fields above are
            // plain, so flush once more to be sure all landed together.
            store.persist()
        }
        log("OMEMO: identity created, device ${store.deviceId}, fingerprint ${store.fingerprint()}")
    }

    // ── answering the owner's PEP queries ──────────────

    /**
     * Answer an iq addressed to one of our JIDs.  Returns the response
     * stanza to write, or null when the query is not ours — the caller then
     * answers service-unavailable, which lets the client conclude cleanly
     * instead of timing out.  Conversations times every unanswered iq out
     * with a "fetch failed" that looks like a fault; a clean refusal is a
     * courtesy the wire owes it.
     */
    fun answerIq(iq: XmlEl): String? {
        val id = iq.attr("id") ?: return null
        val to = iq.attr("to") ?: return null
        val from = iq.attr("from") ?: return null
        if (iq.attr("type") != "get") return null

        val pubsub = iq.child("pubsub", PUBSUB) ?: return answerDisco(iq)
        val items = pubsub.childAnyNs("items") ?: return null
        val node = items.attr("node") ?: return null

        return when {
            node == NODE_DEVICES -> deviceListAnswer(id, from, to, node)
            node.startsWith("$NODE_BUNDLES:") ->
                node.removePrefix("$NODE_BUNDLES:").toIntOrNull()
                    ?.let { bundleAnswer(id, from, to, node, it) }
            node.startsWith("$NODE_VERIFICATION:") ->
                // The verification node only carries Conversations' own
                // verification markers; an empty items result reads as
                // "nothing published", which is the truth.
                "<iq type='result' id='${esc(id)}' from='${esc(to)}' to='${esc(from)}'>" +
                    "<pubsub xmlns='$PUBSUB'><items node='${esc(node)}'/></pubsub></iq>"
            else -> null
        }
    }

    private fun answerDisco(iq: XmlEl): String? {
        val query = iq.child("query", DISCO_INFO) ?: return null
        val id = iq.attr("id") ?: return null
        val to = iq.attr("to") ?: return null
        val from = iq.attr("from") ?: return null
        // The devicelist+notify feature is what tells a Conversations that
        // this JID speaks its OMEMO dialect, the same signal its own
        // contacts' PEP publishes.  The jingle set rides along only
        // while the bridge is armed — an unarmed bridge must not look
        // callable.
        //
        // A caps-resolving query names our node#ver and the client
        // re-hashes our answer against it, so the answer's features
        // must match the ver ASKED, not today's armed state — a toggle
        // flip between our presence and this query must not read as a
        // mismatch and retire the JID's capabilities entirely.  Plain
        // queries get whatever presence currently advertises.
        val askedVer = query.attr("node")?.substringAfter('#', "")
        val features = when (askedVer) {
            capsVer(true) -> discoFeatures(true)
            capsVer(false) -> discoFeatures(false)
            else -> discoFeatures(advertiseCalls)
        }
        val sb = StringBuilder()
        sb.append("<iq type='result' id='").append(esc(id)).append("' from='")
            .append(esc(to)).append("' to='").append(esc(from)).append("'>")
            .append("<query xmlns='$DISCO_INFO'")
        // A caps-resolving query names our node+ver and rejects an
        // answer whose node is not the one it asked about.
        query.attr("node")?.let { sb.append(" node='").append(esc(it)).append("'") }
        sb.append('>')
        sb.append("<identity category='").append(esc(DISCO_CATEGORY))
            .append("' type='").append(esc(DISCO_TYPE))
            .append("' name='").append(esc(DISCO_NAME)).append("'/>")
        for (f in features) {
            sb.append("<feature var='").append(esc(f)).append("'/>")
        }
        sb.append("</query></iq>")
        return sb.toString()
    }

    private fun deviceListAnswer(id: String, from: String, to: String, node: String): String =
        "<iq type='result' id='${esc(id)}' from='${esc(to)}' to='${esc(from)}'>" +
            "<pubsub xmlns='$PUBSUB'><items node='${esc(node)}'><item id='current'>" +
            "<list xmlns='$AXOLOTL'><device id='${store.deviceId}'/></list>" +
            "</item></items></pubsub></iq>"

    private fun bundleAnswer(id: String, from: String, to: String, node: String, deviceId: Int): String? {
        if (deviceId != store.deviceId) return null
        val spk = store.getSignedPreKey() ?: return null
        val identity = store.identity ?: return null
        val sb = StringBuilder()
        sb.append("<iq type='result' id='").append(esc(id)).append("' from='").append(esc(to))
            .append("' to='").append(esc(from)).append("'>")
        sb.append("<pubsub xmlns='$PUBSUB'><items node='").append(esc(node)).append("'><item id='current'>")
        sb.append("<bundle xmlns='$AXOLOTL'>")
        sb.append("<signedPreKeyPublic signedPreKeyId='").append(spk.id).append("'>")
            .append(b64(spk.keyPair.publicKey.serialize())).append("</signedPreKeyPublic>")
        sb.append("<signedPreKeySignature>").append(b64(spk.signature)).append("</signedPreKeySignature>")
        sb.append("<identityKey>").append(b64(identity.publicKey.serialize())).append("</identityKey>")
        sb.append("<prekeys>")
        for (pk in store.allPreKeys()) {
            sb.append("<preKeyPublic preKeyId='").append(pk.id).append("'>")
                .append(b64(pk.keyPair.publicKey.serialize())).append("</preKeyPublic>")
        }
        sb.append("</prekeys></bundle></item></items></pubsub></iq>")
        return sb.toString()
    }

    // ── decrypting the owner's messages ────────────────

    /**
     * One inbound OMEMO message element → the SMS text it carries, "" for a
     * payload-less session-sync message, or null on any failure.  The
     * Conversations payload format: the <key> element holds
     * innerKey(16) || authTag(16) after Signal decryption, the <payload>
     * holds the GCM ciphertext with the auth tag stripped into the key.
     * A key of only 16 bytes is the old form with the tag left in the
     * payload; both are accepted.
     *
     * The key is decrypted BEFORE looking at the payload: a message with
     * no <payload> is a session-sync ratchet step, and skipping its
     * decryption would leave our session one counter behind — every
     * message after it would fail.  Found on the wire the hard way.
     */
    fun decryptMessage(encrypted: XmlEl, fromFull: String): String? {
        val bare = fromFull.substringBefore('/')
        val header = encrypted.childAnyNs("header") ?: return null
        val sid = header.attr("sid")?.toIntOrNull() ?: return null
        val ivEl = header.childAnyNs("iv") ?: return null
        val iv = b64d(ivEl.content())
        if (iv.size != 12 && iv.size != 16) return null
        val keyEl = header.childrenOf("key")
            .firstOrNull { it.attr("rid")?.toIntOrNull() == store.deviceId } ?: return null
        val keyBytes = b64d(keyEl.content())

        val addr = SignalProtocolAddress(bare, sid)
        val cipher = SessionCipher(store, addr)
        val flaggedPrekey = keyEl.attr("prekey")?.let { it == "true" || it == "1" } ?: false
        val material = tryDecrypt(cipher, keyBytes, flaggedPrekey) ?: return null
        store.persist()

        val payloadEl = encrypted.childAnyNs("payload")
            ?: return ""    // session sync only: ratcheted, nothing to say
        val payload = b64d(payloadEl.content())
        if (material.size < 16) return null
        val innerKey = material.copyOfRange(0, 16)
        val ciphertext = if (material.size >= 32)
            payload + material.copyOfRange(16, material.size)
        else
            payload
        return try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(innerKey, "AES"), GCMParameterSpec(128, iv))
            String(c.doFinal(ciphertext))
        } catch (e: Exception) {
            log("OMEMO: payload decrypt failed: ${e.message}")
            null
        }
    }

    private fun tryDecrypt(cipher: SessionCipher, keyBytes: ByteArray, flaggedPrekey: Boolean): ByteArray? {
        // The prekey attribute is how the sender says "this is a PreKey
        // SignalMessage", but it has been wrong in the wild; the message's
        // own version byte is authoritative, so fall through to the other
        // constructor when the flagged attempt rejects the bytes.
        val flagged: Result<ByteArray> = runCatching {
            if (flaggedPrekey) cipher.decrypt(PreKeySignalMessage(keyBytes))
            else cipher.decrypt(SignalMessage(keyBytes))
        }
        flagged.getOrNull()?.let { return it }
        return runCatching {
            if (flaggedPrekey) cipher.decrypt(SignalMessage(keyBytes))
            else cipher.decrypt(PreKeySignalMessage(keyBytes))
        }.getOrNull()
    }

    // ── encrypting inbound SMS to the owner ────────────

    /**
     * The <encrypted> element carrying [text] to every current device of
     * [userJid], or null when encryption is not possible right now — no
     * reachable device list, no bundle, no session.  The caller falls back
     * to plaintext then, which still delivers: an SMS the owner can read
     * beats a lock icon with nothing under it.
     *
     * [text] == null builds the payload-less form: a key-only stanza that
     * carries no content and exists purely to hand the peer a prekey
     * session.  Conversations digests it as a session sync without
     * showing anything — the bootstrap kick that makes the next message
     * in that conversation lockable even though the client's PEP fetch
     * path to this domain has never worked.
     *
     * Blocking, on the flush thread's head: the first message to a device
     * costs an s2s round trip for the bundle; afterwards the session makes
     * it local.  The device list is cached so ordinary traffic never waits
     * on disroot.
     */
    fun encryptForUser(text: String?, userJid: String): String? {
        if (!store.initialized()) return null
        val devices = ownerDevices(userJid) ?: return null
        if (devices.isEmpty()) return null

        val addrs = devices.map { SignalProtocolAddress(userJid, it) }
        for (a in addrs) {
            if (!store.containsSession(a) || a !in rebuiltThisProcess) {
                val bundle = fetchBundle(userJid, a.deviceId) ?: continue
                try {
                    SessionBuilder(store, a).process(bundle)
                    rebuiltThisProcess.add(a)
                    log("OMEMO: built session to $userJid device ${a.deviceId}")
                } catch (e: UntrustedIdentityException) {
                    log("OMEMO: identity conflict with $userJid device ${a.deviceId}: ${e.message}")
                } catch (e: Exception) {
                    log("OMEMO: session build to $userJid/${a.deviceId} failed: ${e.message}")
                }
            }
        }

        val keyMaterial: ByteArray
        var ctBody: ByteArray? = null
        val iv: ByteArray
        val rng = SecureRandom()
        if (text == null) {
            // Kick: random key, nothing to decrypt, never used for content.
            keyMaterial = ByteArray(32).also { rng.nextBytes(it) }
            iv = ByteArray(12).also { rng.nextBytes(it) }
        } else {
            val inner = ByteArray(16).also { rng.nextBytes(it) }
            iv = ByteArray(12).also { rng.nextBytes(it) }
            val (body, tag) = try {
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(inner, "AES"), GCMParameterSpec(128, iv))
                val ct = c.doFinal(text.toByteArray(Charsets.UTF_8))
                // Conversations' PUT_AUTH_TAG_INTO_KEY form: the auth tag
                // travels inside the Signal-encrypted key material, the
                // payload without it.
                ct.copyOfRange(0, ct.size - 16) to ct.copyOfRange(ct.size - 16, ct.size)
            } catch (e: Exception) {
                log("OMEMO: payload encrypt failed: ${e.message}")
                return null
            }
            keyMaterial = inner + tag
            ctBody = body
        }

        val sb = StringBuilder()
        var encryptedDevices = 0
        for (a in addrs) {
            try {
                val msg = SessionCipher(store, a).encrypt(keyMaterial)
                val prekey = msg.type == CiphertextMessage.PREKEY_TYPE
                sb.append("<key rid='").append(a.deviceId).append('\'')
                if (prekey) sb.append(" prekey='true'")
                sb.append('>').append(b64(msg.serialize())).append("</key>")
                encryptedDevices++
            } catch (e: Exception) {
                // One device failing must not drop the message for the
                // others; a stale session heals on the next bundle fetch.
                log("OMEMO: encrypt to $userJid/${a.deviceId} failed: ${e.message}")
            }
        }
        if (encryptedDevices == 0) {
            ownerDevices = null    // force a refresh next time
            return null
        }
        sb.append("<iv>").append(b64(iv)).append("</iv>")
        val body = ctBody
        return "<encrypted xmlns='$AXOLOTL'><header sid='${store.deviceId}'>" +
            sb.toString() + "</header>" +
            (if (body != null) "<payload>" + b64(body) + "</payload>" else "") +
            "</encrypted>"
    }

    // ── PEP fetches toward the owner's server ──────────

    private fun ownerDevices(userJid: String): List<Int>? {
        val cached = ownerDevices
        if (cached != null && System.currentTimeMillis() - ownerDevicesAt < 10 * 60_000)
            return cached
        synchronized(devicesLock) {
            val again = ownerDevices
            if (again != null && System.currentTimeMillis() - ownerDevicesAt < 10 * 60_000)
                return again
            val iq = fetchItems(userJid, NODE_DEVICES, 10_000) ?: run {
                log("OMEMO: devicelist fetch for $userJid failed")
                return null
            }
            val devices = ArrayList<Int>()
            for (item in iq.pubsubItems()) {
                val list = item.childAnyNs("list") ?: continue
                for (device in list.childrenOf("device")) {
                    device.attr("id")?.toIntOrNull()?.let { devices.add(it) }
                }
            }
            ownerDevices = devices
            ownerDevicesAt = System.currentTimeMillis()
            return devices
        }
    }

    private fun fetchBundle(userJid: String, deviceId: Int): PreKeyBundle? {
        val iq = fetchItems(userJid, "$NODE_BUNDLES:$deviceId", 10_000) ?: return null
        val item = iq.pubsubItems().firstOrNull() ?: return null
        val bundle = item.childAnyNs("bundle") ?: return null
        return parseBundle(bundle, deviceId)
    }

    private fun parseBundle(bundle: XmlEl, deviceId: Int): PreKeyBundle? {
        try {
            val spkEl = bundle.childAnyNs("signedPreKeyPublic") ?: return null
            val spkId = spkEl.attr("signedPreKeyId")?.toIntOrNull() ?: return null
            val spkSig = bundle.childAnyNs("signedPreKeySignature")?.let { b64d(it.content()) } ?: return null
            val ik = bundle.childAnyNs("identityKey")?.let { IdentityKey(b64d(it.content()), 0) } ?: return null
            val spk = Curve.decodePoint(b64d(spkEl.content()), 0)

            // The sender's prekeys are a menu, not a mandate: any one of
            // them seeds the session, so pick at random like every client.
            val pkEl = bundle.childAnyNs("prekeys")?.childrenOf("preKeyPublic")?.randomOrNull()
            val pkId = pkEl?.attr("preKeyId")?.toIntOrNull()
            val pk = pkEl?.let { Curve.decodePoint(b64d(it.content()), 0) }
            return PreKeyBundle(0, deviceId, pkId ?: 0, pk, spkId, spk, spkSig, ik)
        } catch (e: Exception) {
            log("OMEMO: bad bundle from owner: ${e.message}")
            return null
        }
    }

    /** One pubsub items query, blocking on the result — the transport's
     *  callback model wrapped in a future for these call sites, all of
     *  which are already off the reader thread. */
    private fun fetchItems(to: String, node: String, timeoutMs: Long): XmlEl? {
        val t = transport ?: return null
        val fut = CompletableFuture<XmlEl?>()
        t.sendIq(to, "<pubsub xmlns='$PUBSUB'><items node='${esc(node)}'/></pubsub>", timeoutMs) { fut.complete(it) }
        return try {
            fut.get(timeoutMs + 2_000, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            null
        }
    }

    private fun XmlEl.pubsubItems(): List<XmlEl> =
        child("pubsub", PUBSUB)?.childAnyNs("items")?.childrenOf("item") ?: emptyList()

    // ── small helpers ───────────────────────────────────

    private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun b64d(s: String): ByteArray = Base64.decode(s.trim(), Base64.NO_WRAP)
    private fun esc(s: String): String = s
        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("'", "&apos;").replace("\"", "&quot;")
}

private fun <T> List<T>.randomOrNull(): T? = if (isEmpty()) null else this[SecureRandom().nextInt(size)]
