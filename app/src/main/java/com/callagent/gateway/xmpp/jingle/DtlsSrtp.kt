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
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.tls.AbstractTlsClient
import org.bouncycastle.tls.Certificate
import org.bouncycastle.tls.CertificateEntry
import org.bouncycastle.tls.CertificateRequest
import org.bouncycastle.tls.CipherSuite
import org.bouncycastle.tls.DTLSClientProtocol
import org.bouncycastle.tls.DTLSServerProtocol
import org.bouncycastle.tls.DefaultTlsServer
import org.bouncycastle.tls.DatagramTransport
import org.bouncycastle.tls.HashAlgorithm
import org.bouncycastle.tls.ProtocolVersion
import org.bouncycastle.tls.SignatureAlgorithm
import org.bouncycastle.tls.SignatureAndHashAlgorithm
import org.bouncycastle.tls.SRTPProtectionProfile
import org.bouncycastle.tls.TlsAuthentication
import org.bouncycastle.tls.TlsClientContext
import org.bouncycastle.tls.TlsCredentials
import org.bouncycastle.tls.TlsContext
import org.bouncycastle.tls.TlsServerCertificate
import org.bouncycastle.tls.TlsServerContext
import org.bouncycastle.tls.TlsSRTPUtils
import org.bouncycastle.tls.UseSRTPData
import org.bouncycastle.tls.crypto.TlsCryptoParameters
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCertificate
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.SocketTimeoutException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.Hashtable
import java.util.concurrent.TimeUnit

/**
 * DTLS-SRTP (XEP-0320, RFC 5764) for one call, over the ICE-lite socket.
 *
 * Conversations requires DTLS-SRTP and cannot be talked into SDES, so the
 * audio keys are agreed by a DTLS 1.2 handshake whose certificate is
 * checked against the fingerprint signalled in the Jingle transport —
 * that check is what makes the exchange man-in-the-middle-proof, not the
 * certificate's issuer, which is ourselves.  The BouncyCastle stack
 * carries the use_srtp hello extension and implements the RFC 5705
 * exporter, which is exactly how RFC 5764 §4.2 says SRTP keys are
 * derived, so no library internals are pried open.
 *
 * One identity per gateway, generated once and kept in the same private
 * storage as the OMEMO one: every conversation with the gateway then
 * shows the same fingerprint, which is a feature — verify it once, trust
 * every number it bridges.
 */
object DtlsIdentity {

    @Volatile private var loaded: Triple<PrivateKey, X509Certificate, String>? = null

    /**
     * The persistent self-signed ECDSA P-256 certificate and its SHA-256
     * fingerprint, colon-separated lowercase hex — the exact string that
     * travels in the <fingerprint> element.
     */
    fun keyAndCertificate(context: Context): Triple<PrivateKey, X509Certificate, String> {
        loaded?.let { return it }
        synchronized(this) {
            loaded?.let { return it }
            val file = File(context.filesDir, "dtls-identity.p12")
            val pass = CharArray(0)
            val alias = "gateway-dtls"
            if (file.exists()) {
                try {
                    val store = KeyStore.getInstance("PKCS12").apply {
                        file.inputStream().use { load(it, pass) }
                    }
                    val cert = store.getCertificate(alias) as? X509Certificate
                    val key = store.getKey(alias, pass) as? PrivateKey
                    if (cert != null && key != null) {
                        loaded = Triple(key, cert, fingerprintOf(cert))
                        return loaded!!
                    }
                } catch (_: Exception) {
                    // A broken store is regenerated, not mourned.
                }
            }
            val kp = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            }.generateKeyPair()
            val now = Date()
            val holder = JcaX509v3CertificateBuilder(
                X500Name("CN=gsm2xmpp gateway"),
                BigInteger(64, SecureRandom()),
                now,
                Date(now.time + 3650L * 24 * 3600 * 1000),
                X500Name("CN=gsm2xmpp gateway"),
                kp.public
            ).build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private))
            val cert = JcaX509CertificateConverter().getCertificate(holder)
            val store = KeyStore.getInstance("PKCS12").apply { load(null, pass) }
            store.setKeyEntry(alias, kp.private, pass, arrayOf(cert))
            file.parentFile?.mkdirs()
            file.outputStream().use { store.store(it, pass) }
            loaded = Triple(kp.private, cert, fingerprintOf(cert))
            return loaded!!
        }
    }

    fun fingerprintOf(cert: X509Certificate): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            .joinToString(":") { "%02x".format(it) }
}

/**
 * One call's DTLS handshake.  Runs either role: when the gateway offers
 * (incoming GSM call) the remote answers active and initiates DTLS, so
 * the gateway is the TLS server; when the gateway answers (outgoing
 * call) it is the client.  The DTLS role is the setup: attribute of the
 * transport description, exactly as in the SDP mapping.
 */
class DtlsSrtp(private val ice: IceLite, private val log: (String) -> Unit) {

    class HandshakeResult(val context: TlsContext)

    /** We offer exactly one profile: the mandatory AES_128_CM_HMAC_SHA1_80,
     *  which libwebrtc always carries.  Offering one makes the choice
     *  self-evident — the remote either echoes it or the handshake dies. */
    private val offeredProfiles = intArrayOf(SRTPProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80)

    /** Remote cert fingerprint from the Jingle transport, (hash, hex). */
    var expectedFingerprint: Pair<String, String>? = null

    /** RFC 5764 §4.2's sixty exporter bytes, captured inside
     *  notifyHandshakeComplete: bctls destroys every secret on the
     *  security parameters the moment DTLSClientProtocol.connect returns
     *  (verified in the 1.78.1 bytecode: clientHandshake, then
     *  SecurityParameters.clear(), then return), so an exporter called
     *  after the handshake API returns can only throw.  The callback is
     *  the one window the keys exist in. */
    @Volatile private var exportedMaterial: ByteArray? = null

    private fun exportInsideHandshakeComplete(context: org.bouncycastle.tls.TlsContext) {
        exportedMaterial =
            context.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, 60)
    }

    fun run(asClient: Boolean): HandshakeResult {
        val transport = IceTransport(ice)
        return if (asClient) {
            var ctx: TlsClientContext? = null
            val client = object : AbstractTlsClient(crypto()) {
                override fun getSupportedCipherSuites(): IntArray =
                    intArrayOf(CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)

                override fun getSupportedVersions(): Array<ProtocolVersion> =
                    arrayOf(ProtocolVersion.DTLSv12)

                override fun getClientExtensions(): Hashtable<Any?, Any?>? {
                    @Suppress("UNCHECKED_CAST")
                    val ext = (super.getClientExtensions()
                        ?: Hashtable<Any, Any>()) as Hashtable<Any, Any>
                    TlsSRTPUtils.addUseSRTPExtension(ext,
                        UseSRTPData(offeredProfiles, ByteArray(0)))
                    @Suppress("UNCHECKED_CAST")
                    return ext as Hashtable<Any?, Any?>
                }

                override fun getAuthentication(): TlsAuthentication =
                    object : TlsAuthentication {
                        override fun notifyServerCertificate(
                            serverCertificate: TlsServerCertificate
                        ) = verify(serverCertificate)

                        override fun getClientCredentials(
                            request: CertificateRequest?
                        ): TlsCredentials {
                            // WebRTC's DTLS is mutual: the far side's server
                            // asks for this cert to check it against the
                            // fingerprint our session-accept signalled.
                            // Answering null once sent an empty Certificate
                            // message, and every libwebrtc peer — which
                            // refuses an unattributable client — answered
                            // handshake_failure(40) right after its own
                            // certificate verified clean.
                            val (key, cert, _) = identity()
                            val tlsCert = JcaTlsCertificate(crypto(), cert)
                            val chain = Certificate(null, arrayOf(CertificateEntry(tlsCert, null)))
                            return JcaDefaultTlsCredentialedSigner(
                                TlsCryptoParameters(context),
                                crypto(), key, chain,
                                SignatureAndHashAlgorithm.getInstance(
                                    HashAlgorithm.sha256, SignatureAlgorithm.ecdsa))
                        }
                    }

                override fun notifyHandshakeComplete() {
                    super.notifyHandshakeComplete()
                    exportInsideHandshakeComplete(context)
                    ctx = context
                }
            }
            DTLSClientProtocol().connect(client, transport)
            HandshakeResult(ctx ?: throw IOException("handshake completed without a context"))
        } else {
            var ctx: TlsServerContext? = null
            val server = object : DefaultTlsServer(crypto()) {
                private var clientProfiles: UseSRTPData? = null

                override fun processClientExtensions(clientExtensions: Hashtable<*, *>?) {
                    super.processClientExtensions(clientExtensions)
                    clientProfiles = clientExtensions?.let { TlsSRTPUtils.getUseSRTPExtension(it) }
                }

                override fun getServerExtensions(): Hashtable<Any?, Any?>? {
                    val offered = clientProfiles ?: return super.getServerExtensions()
                    val chosen = offered.protectionProfiles.firstOrNull { it in offeredProfiles }
                        ?: throw IOException("no shared SRTP protection profile")
                    val ext = (super.getServerExtensions() as? Hashtable<Any, Any>) ?: Hashtable()
                    TlsSRTPUtils.addUseSRTPExtension(ext,
                        UseSRTPData(intArrayOf(chosen), ByteArray(0)))
                    return ext as Hashtable<Any?, Any?>
                }

                override fun getCredentials(): TlsCredentials {
                    val (key, cert, _) = identity()
                    val tlsCert = JcaTlsCertificate(crypto(), cert)
                    val chain = Certificate(null, arrayOf(CertificateEntry(tlsCert, null)))
                    return JcaDefaultTlsCredentialedSigner(
                        TlsCryptoParameters(context),
                        crypto(), key, chain,
                        SignatureAndHashAlgorithm.getInstance(
                            HashAlgorithm.sha256, SignatureAlgorithm.ecdsa))
                }

                override fun getSupportedVersions(): Array<ProtocolVersion> =
                    arrayOf(ProtocolVersion.DTLSv12)

                override fun notifyHandshakeComplete() {
                    super.notifyHandshakeComplete()
                    exportInsideHandshakeComplete(context)
                    ctx = context
                }
            }
            DTLSServerProtocol().accept(server, transport)
            HandshakeResult(ctx ?: throw IOException("handshake completed without a context"))
        }
    }

    /**
     * RFC 5764 §4.2: the key block is the RFC 5705 exporter under the
     * label EXTRACTOR-dtls_srtp, laid out client key, server key, client
     * salt, server salt — sixty bytes for AES_128_CM_HMAC_SHA1_80.
     */
    fun srtpKeys(result: HandshakeResult):
        Pair<com.callagent.gateway.rtp.SrtpKeys, com.callagent.gateway.rtp.SrtpKeys> {
        val material = exportedMaterial
            ?: throw IOException("SRTP key material was not exported during the handshake")
        val suite = com.callagent.gateway.rtp.SrtpCryptoSuite.byName("AES_CM_128_HMAC_SHA1_80")
            ?: throw IOException("SRTP suite missing")
        val client = com.callagent.gateway.rtp.SrtpKeys(
            suite, material.copyOfRange(0, 16), material.copyOfRange(32, 46))
        val server = com.callagent.gateway.rtp.SrtpKeys(
            suite, material.copyOfRange(16, 32), material.copyOfRange(46, 60))
        return client to server
    }

    /** The peer's certificate must hash to what the signalling promised;
     *  that promise is the only anchor DTLS-SRTP has. */
    private fun verify(serverCertificate: TlsServerCertificate) {
        val (hash, hex) = expectedFingerprint ?: return
        val first = serverCertificate.certificate.getCertificateList().firstOrNull()
            ?: throw IOException("empty certificate chain")
        val der = first.getEncoded()
        val digest = when (hash.lowercase().replace("-", "")) {
            "sha256" -> java.security.MessageDigest.getInstance("SHA-256")
            "sha1" -> java.security.MessageDigest.getInstance("SHA-1")
            else -> throw IOException("unsupported fingerprint hash $hash")
        }
        val actual = digest.digest(der).joinToString(":") { "%02x".format(it) }
        if (!actual.equals(hex.replace(" ", ""), ignoreCase = true)) {
            log("DTLS: fingerprint MISMATCH — signalled $hex, presented $actual")
            throw IOException("DTLS fingerprint mismatch")
        }
        log("DTLS: peer certificate matches the signalled fingerprint")
    }

    /**
     * BC's transport interface mapped onto the ICE demux: DTLS records
     * come off the socket's queue and go back out through the selected
     * pair, wrapped for the relay when that is the path.
     */
    private class IceTransport(private val ice: IceLite) : DatagramTransport {
        override fun getReceiveLimit() = 4096
        override fun getSendLimit() = 4096

        override fun receive(buf: ByteArray, off: Int, len: Int, waitMillis: Int): Int {
            val pkt = ice.dtlsQueue.poll(waitMillis.toLong(), TimeUnit.MILLISECONDS)
                ?: throw SocketTimeoutException("dtls receive timeout")
            val n = minOf(pkt.size, len)
            System.arraycopy(pkt, 0, buf, off, n)
            return n
        }

        override fun send(buf: ByteArray, off: Int, len: Int) {
            ice.sendDtls(buf.copyOfRange(off, off + len))
        }

        override fun close() {}
    }

    companion object {
        @Volatile private var identityStore: Triple<PrivateKey, X509Certificate, String>? = null
        @Volatile private var cryptoInstance: JcaTlsCrypto? = null

        fun initialize(context: Context) {
            identityStore = DtlsIdentity.keyAndCertificate(context)
        }

        fun identity(): Triple<PrivateKey, X509Certificate, String> =
            identityStore ?: throw IllegalStateException("DtlsSrtp.initialize not called")

        fun crypto(): JcaTlsCrypto {
            cryptoInstance?.let { return it }
            synchronized(this) {
                val c = cryptoInstance ?: JcaTlsCryptoProvider().create(SecureRandom())
                cryptoInstance = c
                return c
            }
        }

        /** The fingerprint to put in our transport descriptions. */
        fun localFingerprint(): Pair<String, String> =
            "SHA-256" to identity().third
    }
}
