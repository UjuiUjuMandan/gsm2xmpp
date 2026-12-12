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
package com.callagent.gateway

import android.app.Application
import com.callagent.gateway.BuildConfig
import android.os.StrictMode
import android.util.Log

class GatewayApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Allow network on main thread — this is a headless gateway service,
        // not a UI app.  GSM callbacks arrive on the main thread and need to
        // trigger short UDP sends (SIP INVITE / BYE).
        StrictMode.setThreadPolicy(
            StrictMode.ThreadPolicy.Builder().permitAll().build()
        )
        Log.i("GatewayApp", "SIP-GSM Gateway v${BuildConfig.VERSION_NAME} started")
        // Settings live in device-protected storage so the gateway can run
        // before the first unlock; carry over what an older build left in CE.
        Storage.migrate(this)
    }
}
