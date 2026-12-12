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
import com.callagent.gateway.Storage
import org.json.JSONArray
import org.json.JSONObject
import org.whispersystems.libsignal.IdentityKey
import org.whispersystems.libsignal.IdentityKeyPair
import org.whispersystems.libsignal.InvalidKeyIdException
import org.whispersystems.libsignal.SignalProtocolAddress
import org.whispersystems.libsignal.state.IdentityKeyStore
import org.whispersystems.libsignal.state.PreKeyRecord
import org.whispersystems.libsignal.state.PreKeyStore
import org.whispersystems.libsignal.state.SessionRecord
import org.whispersystems.libsignal.state.SessionStore
import org.whispersystems.libsignal.state.SignalProtocolStore
import org.whispersystems.libsignal.state.SignedPreKeyRecord
import org.whispersystems.libsignal.state.SignedPreKeyStore
import java.io.File

/**
 * The gateway's whole Signal-protocol state — one identity, its prekeys, and
 * a session per (peer JID, peer device) — persisted as one JSON file in
 * device-protected storage so it survives reboots before the first unlock,
 * like everything else the gateway needs at LOCKED_BOOT_COMPLETED.
 *
 * Identity handling is deliberately simple: trust on first use, and keep
 * trusting until a mismatch is seen — the same policy Conversations applies
 * to a fresh contact.  A mismatch ([isTrustedIdentity] returning false) makes
 * libsignal refuse the message rather than silently ratchet onto a stranger,
 * which is the correct failure: the owner then re-verifies the fingerprint
 * instead of the gateway pretending all was well.
 *
 * The gateway has exactly one peer worth protecting — the owner's JID — so a
 * single trust table keyed by address name is plenty.
 */
class OmemoStore(context: Context) : SignalProtocolStore {

    private val file = File(Storage.filesDir(context), "omemo-store.json")
    private val lock = Object()

    // ── identity ────────────────────────────────────────
    // Named `identity` rather than `identityKeyPair`: the property getter
    // would otherwise clash on the JVM with the SignalProtocolStore method
    // of the same name.
    var identity: IdentityKeyPair? = null
    var registrationId: Int = 0
    var deviceId: Int = 0

    // name → identity key the peer first presented.
    private val identities = HashMap<String, ByteArray>()

    // (name, deviceId) → session.
    private val sessions = HashMap<Pair<String, Int>, ByteArray>()
    private val preKeys = HashMap<Int, ByteArray>()
    private var signedPreKey: SignedPreKeyRecord? = null

    fun initialized(): Boolean = identity != null

    /** The fingerprint Conversations shows for verification, hex without
     *  colons — the form its UI displays, byte for byte. */
    fun fingerprint(): String? =
        identity?.publicKey?.serialize()
            ?.joinToString("") { "%02x".format(it) }

    fun storeSignedPreKey(record: SignedPreKeyRecord) {
        synchronized(lock) {
            signedPreKey = record
            save()
        }
    }

    fun getSignedPreKey(): SignedPreKeyRecord? = synchronized(lock) { signedPreKey }

    fun storePreKeys(records: List<PreKeyRecord>) {
        synchronized(lock) {
            for (r in records) preKeys[r.id] = r.serialize()
            save()
        }
    }

    /** All unconsumed one-time prekeys, for the bundle answer. */
    fun allPreKeys(): List<PreKeyRecord> = synchronized(lock) {
        preKeys.values.map { PreKeyRecord(it) }
    }

    /** Called after any libsignal operation that may have mutated state —
     *  a decrypt that consumed a prekey, a session that ratcheted. */
    fun persist() = synchronized(lock) { save() }

    fun load() {
        synchronized(lock) {
            if (!file.exists()) return
            try {
                val root = JSONObject(file.readText())
                identity = IdentityKeyPair(b64d(root.getString("identity")))
                registrationId = root.getInt("registrationId")
                deviceId = root.getInt("deviceId")
                val ids = root.getJSONObject("identities")
                for (k in ids.keys()) identities[k] = b64d(ids.getString(k))
                val ses = root.getJSONArray("sessions")
                for (i in 0 until ses.length()) {
                    val o = ses.getJSONObject(i)
                    sessions[o.getString("name") to o.getInt("device")] = b64d(o.getString("record"))
                }
                val pk = root.getJSONObject("preKeys")
                for (k in pk.keys()) preKeys[k.toInt()] = b64d(pk.getString(k))
                if (root.has("signedPreKey")) {
                    signedPreKey = SignedPreKeyRecord(b64d(root.getString("signedPreKey")))
                } else {
                    signedPreKey = null
                }
            } catch (e: Exception) {
                // A corrupt store is worse than an absent one: crypto state
                // half-loaded fails in ways no log explains.  Start over;
                // peers rebuild sessions from our republished bundle.
                file.delete()
            }
        }
    }

    private fun save() {
        try {
            val root = JSONObject()
            root.put("identity", b64(identity!!.serialize()))
            root.put("registrationId", registrationId)
            root.put("deviceId", deviceId)
            val ids = JSONObject()
            for ((k, v) in identities) ids.put(k, b64(v))
            root.put("identities", ids)
            val ses = JSONArray()
            for ((k, v) in sessions) ses.put(JSONObject().put("name", k.first).put("device", k.second).put("record", b64(v)))
            root.put("sessions", ses)
            val pk = JSONObject()
            for ((k, v) in preKeys) pk.put(k.toString(), b64(v))
            root.put("preKeys", pk)
            signedPreKey?.let { root.put("signedPreKey", b64(it.serialize())) }
            file.parentFile?.mkdirs()
            file.writeText(root.toString())
        } catch (e: Exception) {
            // Persistence failing must not drop the message being processed;
            // the in-memory state is still consistent for this session.
        }
    }

    private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun b64d(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)

    // ── IdentityKeyStore ───────────────────────────────

    override fun getIdentityKeyPair(): IdentityKeyPair =
        identity ?: throw IllegalStateException("identity not generated yet")

    override fun getLocalRegistrationId(): Int = registrationId

    override fun saveIdentity(address: SignalProtocolAddress, identityKey: IdentityKey): Boolean {
        synchronized(lock) {
            val known = identities[address.name]
            identities[address.name] = identityKey.serialize()
            save()
            return known == null
        }
    }

    override fun isTrustedIdentity(
        address: SignalProtocolAddress,
        identityKey: IdentityKey,
        direction: IdentityKeyStore.Direction
    ): Boolean {
        val known = identities[address.name] ?: return true    // trust on first use
        return known.contentEquals(identityKey.serialize())
    }

    // ── SessionStore ────────────────────────────────────

    private fun key(address: SignalProtocolAddress) = address.name to address.deviceId

    override fun loadSession(address: SignalProtocolAddress): SessionRecord =
        synchronized(lock) {
            sessions[key(address)]?.let { SessionRecord(it) } ?: SessionRecord()
        }

    override fun getSubDeviceSessions(name: String): List<Int> = synchronized(lock) {
        sessions.keys.filter { it.first == name }.map { it.second }
    }

    override fun storeSession(address: SignalProtocolAddress, record: SessionRecord) {
        synchronized(lock) {
            sessions[key(address)] = record.serialize()
            save()
        }
    }

    override fun containsSession(address: SignalProtocolAddress): Boolean = synchronized(lock) {
        val rec = sessions[key(address)] ?: return false
        // hasSessionState() in this libsignal version wants the peer's
        // identity bytes, which the store contract does not hand us here;
        // a record that deserialises is one the builder wrote, and records
        // are only ever written with state in them.
        try {
            SessionRecord(rec)
            true
        } catch (e: Exception) {
            false
        }
    }

    override fun deleteSession(address: SignalProtocolAddress) {
        synchronized(lock) {
            sessions.remove(key(address))
            save()
        }
    }

    override fun deleteAllSessions(name: String) {
        synchronized(lock) {
            sessions.keys.removeAll { it.first == name }
            save()
        }
    }

    // ── PreKeyStore ────────────────────────────────────

    override fun loadPreKey(preKeyId: Int): PreKeyRecord = synchronized(lock) {
        preKeys[preKeyId]?.let { PreKeyRecord(it) }
            ?: throw InvalidKeyIdException("no prekey $preKeyId")
    }

    override fun storePreKey(preKeyId: Int, record: PreKeyRecord) {
        synchronized(lock) {
            preKeys[preKeyId] = record.serialize()
            save()
        }
    }

    override fun containsPreKey(preKeyId: Int): Boolean = synchronized(lock) { preKeys.containsKey(preKeyId) }

    override fun removePreKey(preKeyId: Int) {
        synchronized(lock) {
            preKeys.remove(preKeyId)
            save()
        }
    }

    // ── SignedPreKeyStore ──────────────────────────────

    override fun loadSignedPreKey(signedPreKeyId: Int): SignedPreKeyRecord = synchronized(lock) {
        val rec = signedPreKey
        if (rec == null || rec.id != signedPreKeyId) throw InvalidKeyIdException("no signed prekey $signedPreKeyId")
        rec
    }

    override fun loadSignedPreKeys(): List<SignedPreKeyRecord> = synchronized(lock) {
        signedPreKey?.let { listOf(it) } ?: emptyList()
    }

    override fun storeSignedPreKey(signedPreKeyId: Int, record: SignedPreKeyRecord) {
        synchronized(lock) {
            signedPreKey = record
            save()
        }
    }

    override fun containsSignedPreKey(signedPreKeyId: Int): Boolean = synchronized(lock) {
        signedPreKey?.id == signedPreKeyId
    }

    override fun removeSignedPreKey(signedPreKeyId: Int) {
        synchronized(lock) {
            signedPreKey = null
            save()
        }
    }
}
