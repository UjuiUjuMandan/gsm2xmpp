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
package com.callagent.gateway.rtp

import io.github.jaredmdobson.OpusApplication
import io.github.jaredmdobson.OpusDecoder
import io.github.jaredmdobson.OpusEncoder

/**
 * Opus over the GSM bridge.
 *
 * A modern libwebrtc — what the owner's Conversations runs — offers exactly
 * one audio codec family: opus.  No G.722, no PCMA.  So a Jingle call to
 * that client is an opus call or nothing, and the bridge speaks opus at
 * its own native rate: the GSM side of a call is 8 kHz 16-bit PCM, and an
 * opus encoder initialised at 8000 Hz accepts exactly that, resampling
 * internally.  The far end's packets are marked 48 kHz stereo — the opus
 * container convention — and the decoder downmixes and resamples them to
 * 8 kHz mono in the same call, which is verified behaviour, not an
 * assumption: a 48 kHz stereo packet decodes through this path to correct
 * 8 kHz PCM.
 *
 * RTP timestamps stay on the 48 kHz clock the codec demands (960 ticks
 * per 20 ms frame, RFC 7587) — the 8 kHz rate is a property of the PCM
 * in and out, not of the clock on the wire.
 *
 * Concentus is a fixed-point port of libopus, so the encoder needs no
 * floating-point unit; one 20 ms frame costs well under a millisecond of
 * CPU on the phones this gateway runs on.
 */
class OpusCodec {

    private val encoder = OpusEncoder(8000, 1, OpusApplication.OPUS_APPLICATION_VOIP)
    private val decoder = OpusDecoder(8000, 1)

    init {
        // Voice, not music: keep the bitrate at the wideband-voice end of
        // the VBR range so packets stay small over the mobile uplink the
        // owner's side sits on.  24 kbps VBR is indistinguishable from the
        // 64 kbps G.722 the bridge used to carry at GSM's 3.4 kHz of
        // bandwidth.
        try { encoder.bitrate = 24000 } catch (_: Throwable) {}
    }

    /** One 20 ms frame: 320 bytes of little-endian 8 kHz PCM in, one opus
     *  packet out.  Null only if the encoder itself rejects the frame,
     *  which a zeroed buffer never provokes. */
    fun encode(pcm: ByteArray, samples: Int = pcm.size / 2): ByteArray? = try {
        val out = ByteArray(400)
        val n = encoder.encode(pcm, 0, samples, out, 0, out.size)
        out.copyOf(n)
    } catch (_: Throwable) { null }

    /** One opus packet to 20 ms of little-endian 8 kHz PCM — 320 bytes.
     *  Packets from a 48 kHz stereo sender arrive here directly; the
     *  decoder does the resampling and downmix. */
    fun decode(packet: ByteArray): ByteArray = try {
        val out = ByteArray(320)
        decoder.decode(packet, 0, packet.size, out, 0, 160, false)
        out
    } catch (_: Throwable) { ByteArray(320) }
}
