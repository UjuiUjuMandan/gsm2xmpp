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
package com.callagent.gateway.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.graphics.drawable.Icon
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.telephony.TelephonyManager
import com.callagent.gateway.sms.OutboundSms
import com.callagent.gateway.sms.PendingSms
import com.callagent.gateway.sms.SmsOutbox
import com.callagent.gateway.sms.SmsSender
import com.callagent.gateway.sms.SmsStore
import android.util.Log
import com.callagent.gateway.BuildConfig
import com.callagent.gateway.GatewayApp
import com.callagent.gateway.MainActivity
import com.callagent.gateway.R
import com.callagent.gateway.RootShell
import com.callagent.gateway.bridge.CallOrchestrator
import com.callagent.gateway.gsm.GsmCallManager
import com.callagent.gateway.net.StunClient
import com.callagent.gateway.sip.SipClient
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Foreground service: keeps the SIP client registered 24/7.
 *
 * Holds a WiFi lock and wake lock to prevent the device from
 * sleeping and dropping the SIP registration.
 */
class GatewayService : Service() {

    private var sipClient: SipClient? = null
    private var orchestrator: CallOrchestrator? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    /** Saved config for reconnect */
    private var cfgServer = ""
    private var cfgPort = 5060
    private var cfgUser = ""

    // ── XMPP (gsm2xmpp) ─────────────────────────────────
    // SMS travels as XMPP chat messages when this is configured, the
    // gateway connected to its server as an external component
    // (XEP-0114) so that every phone number is its own JID.  Calls stay
    // on SIP until the Jingle bridge exists; the two live side by side
    // and the SMS paths branch on cfgXmppEnabled, never both at once:
    // a message delivered over one channel and retried over the other
    // would arrive twice.
    private var cfgXmppEnabled = false
    private var cfgXmppHost = ""
    private var cfgXmppPort = 5347
    private var cfgXmppDomain = ""
    private var cfgXmppSecret = ""
    private var cfgXmppOwner = ""

    /** The owner's most recent full JID, resource included — learned from
     *  their own stanzas, because Jingle iqs addressed to the bare JID
     *  die at their server with "No module is handling this query".
     *  Seeded from storage so a restart between their messages still
     *  knows where to call. */
    @Volatile private var ownerFullJid = ""

    @Volatile private var xmppClient: com.callagent.gateway.xmpp.XmppTransport? = null

    /** The Jingle call bridge; armed only when the owner has asked for
     *  calls over XMPP, which is also the moment SIP stops being the
     *  bridge for anything but history. */
    @Volatile private var jingleManager: com.callagent.gateway.xmpp.jingle.JingleManager? = null

    // One Signal-protocol identity for the whole bridge (see OmemoBridge):
    // loaded once, shared by every transport generation, so the owner's
    // verified fingerprint survives reconnects.
    private var omemoStore: com.callagent.gateway.xmpp.OmemoStore? = null
    private var omemo: com.callagent.gateway.xmpp.OmemoBridge? = null
    private var cfgPass = ""
    private var currentLocalIp = ""

    // ── Call tracking ───────────────────────────────────
    private var onlineSince = 0L
    private var incomingCalls = 0
    private var incomingDurationSec = 0L
    private var outgoingCalls = 0
    private var outgoingDurationSec = 0L
    private var currentCallStart = 0L
    private var currentCallIncoming = true
    private var currentCallNumber = ""

    /** When the call first appeared, bridged or not.
     *
     *  currentCallStart only becomes non-zero once the bridge reaches BRIDGED,
     *  so every attempt that failed before that — an inbound call the SIP side
     *  rejected, an outbound number that never connected, a caller who hung up
     *  while it was ringing — used to leave no trace in the log at all.  Those
     *  are the calls most worth having a record of. */
    private var currentAttemptStart = 0L

    /** Prevents concurrent startGateway / reconnect threads */
    private val initializing = AtomicBoolean(false)

    /**
     * Bumped on every bring-up.  A SIP init is slow — Magisk `su` can take
     * seconds, STUN can take seconds more — and the stale-init recovery
     * releases [initializing] after 90s whether or not that thread has
     * finished.  Without a generation the late thread published its own
     * SipClient over the newer one and the older client was never stopped:
     * it kept its socket on :5060 (SO_REUSEADDR lets several bind), kept its
     * monitor loop, and every REGISTER it sent timed out because the kernel
     * delivered the response to one socket only.  Each timeout escalated the
     * process-wide REGISTER backoff, so a healthy client ended up held off
     * for five minutes at a time.  The device had four live SipClients.
     */
    private val initGeneration = java.util.concurrent.atomic.AtomicInteger(0)

    /** When [initializing] was last set, so a stuck flag can be detected.
     *
     *  If the init thread dies or hangs, this flag stays true forever, and then
     *  nothing can ever bring the gateway back: reconnect()'s compareAndSet
     *  always fails and startGateway()'s guard always skips.  The gateway sits
     *  silent — no REGISTER at all — until someone restarts the app by hand. */
    @Volatile private var initializingSince = 0L

    /** Whether the speaker monitor is on, for the notification's action label. */
    @Volatile private var monitorOn = false

    /** Whether the agent is muted towards the caller. */
    @Volatile private var agentMuted = false

    // ── Network change detection ────────────────────────
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /** Last transport we logged, so the constant capability churn does not
     *  fill the log with identical lines. */
    private var lastTransport = ""

    /**
     * Describe the network actually carrying our traffic — "WiFi", "LTE",
     * "5G" — and log it when it changes.  A WiFi drop that hands over to
     * cellular, or an LTE re-attach, is exactly the kind of event that
     * explains a re-REGISTER after the fact, and none of it was visible:
     * transport changes only ever reached logcat.
     */
    private fun logTransportIfChanged() {
        val desc = try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            when {
                caps == null -> "none"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WiFi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> mobileGeneration()
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                else -> "other"
            }
        } catch (e: Exception) {
            "unknown (${e.message})"
        }
        if (desc == lastTransport) return
        val previous = lastTransport
        lastTransport = desc
        // First observation is the baseline, not a transition.
        if (previous.isEmpty()) broadcastLog("NET: on $desc")
        else broadcastLog("NET: $previous → $desc")
    }

    /** LTE / 5G / 3G for the data connection, mirroring the home view's label. */
    private fun mobileGeneration(): String = try {
        val tm = getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        when (tm.dataNetworkType) {
            TelephonyManager.NETWORK_TYPE_NR -> "5G"
            TelephonyManager.NETWORK_TYPE_LTE -> "LTE"
            TelephonyManager.NETWORK_TYPE_HSPAP,
            TelephonyManager.NETWORK_TYPE_HSPA,
            TelephonyManager.NETWORK_TYPE_UMTS -> "3G"
            TelephonyManager.NETWORK_TYPE_EDGE,
            TelephonyManager.NETWORK_TYPE_GPRS -> "2G"
            else -> "Mobile"
        }
    } catch (_: SecurityException) {
        "Mobile"
    } catch (_: Exception) {
        "Mobile"
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                Log.i(TAG, "Network available")
                logTransportIfChanged()
                checkNetworkChanged()
            }
            override fun onLost(network: Network) {
                Log.i(TAG, "Network lost")
                // During an active GSM call, cellular data goes SUSPENDED which
                // fires onLost.  This is normal Android behavior — do NOT tear
                // down the bridge.  WiFi still carries SIP/RTP traffic.
                val busy = orchestrator?.bridgeState?.let {
                    it != CallOrchestrator.BridgeState.IDLE
                } ?: false
                if (busy) {
                    Log.i(TAG, "Skipping reconnect — call in progress (${orchestrator?.bridgeState})")
                    broadcastLog("NET: lost (ignored — call active)")
                    return
                }
                logTransportIfChanged()
                // Don't reconnect on the strength of onLost alone.  This
                // fires whenever any network goes away — cellular settling
                // after boot, mobile data dropping while WiFi carries the
                // registration perfectly well — and each one rebuilt the
                // socket and sent a fresh REGISTER for nothing.
                // checkNetworkChanged() reconnects only if the local IP
                // actually moved or the registration is genuinely gone.
                checkNetworkChanged()
                scheduleScreenOffRescue()
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                logTransportIfChanged()
                checkNetworkChanged()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        cm.registerNetworkCallback(request, cb)
        networkCallback = cb
    }

    private val rescueHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var rescueScheduled = false

    /**
     * Wake the screen briefly when the gateway has been left with no network
     * while it is off.  Some phones never search for Wi-Fi with the screen
     * off: Android 9 leaves that to hardware network offload (PNO), which
     * older chips such as the S4 Mini's do not have.  It dropped Wi-Fi at
     * 22:59 and sat offline for 22 minutes, until someone picked it up; every
     * call in between was missed.  Turning the screen on for a moment is
     * what makes the framework scan and reconnect.  Repeats every minute
     * while the network stays gone.
     */
    private fun scheduleScreenOffRescue() {
        if (rescueScheduled) return
        rescueScheduled = true
        rescueHandler.postDelayed({
            rescueScheduled = false
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val online = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
                ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            if (online) { rescueFirst = true; return@postDelayed }
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            if (!pm.isInteractive) {
                broadcastLog("NET: no network with the screen off — waking it to rescan")
                @Suppress("DEPRECATION")
                pm.newWakeLock(
                    PowerManager.SCREEN_DIM_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
                    "gateway:rescan"
                ).acquire(15_000)
            }
            scheduleScreenOffRescue()
        }, if (rescueFirst) 20_000L else 60_000L)
        rescueFirst = false
    }
    private var rescueFirst = true

    private fun unregisterNetworkCallback() {
        networkCallback?.let {
            try {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
        networkCallback = null
    }

    /** True when the signalling channel that carries SMS and calls is up:
     *  XMPP when it is enabled — the only mode this gateway ships in — or
     *  the legacy SIP registration otherwise.  Everything that used to ask
     *  `sipClient.registered` (notification text, reconnect decisions, the
     *  "online" extra the Activity keys its pill on) must ask this instead:
     *  in an XMPP deployment SIP never registers, and those callers kept
     *  reading "offline, connecting" forever while SMS flowed fine. */
    private fun channelUp(): Boolean =
        if (cfgXmppEnabled) xmppClient?.online == true
        else sipClient?.registered == true

    private fun checkNetworkChanged() {
        // Skip if no prior IP (first start handles its own init)
        if (currentLocalIp.isEmpty()) return
        if (cfgServer.isEmpty()) return
        // During an active call, skip network checks — cellular SUSPENDED
        // is normal and WiFi handles SIP/RTP traffic.
        val busy = orchestrator?.bridgeState?.let {
            it != CallOrchestrator.BridgeState.IDLE
        } ?: false
        if (busy) return
        val newIp = getLocalIp()
        if (newIp == "0.0.0.0") return
        val ipChanged = newIp != currentLocalIp
        // In XMPP mode the SIP registration is irrelevant (and, with the
        // Asterisk side decommissioned, permanently down) — only a real IP
        // change warrants a reconnect here.  XMPP re-establishes itself.
        val notRegistered = if (cfgXmppEnabled) false else sipClient?.registered != true
        if (ipChanged || notRegistered) {
            if (ipChanged) broadcastLog("NET: IP changed $currentLocalIp → $newIp, reconnecting")
            else broadcastLog("NET: registration lost, reconnecting")
            reconnect()
        }
    }

    private fun reconnect() {
        if (stopped || cfgServer.isEmpty()) return
        clearStaleInitializing()
        if (!initializing.compareAndSet(false, true)) {
            Log.i(TAG, "Reconnect skipped — already initializing")
            return
        }
        initializingSince = System.currentTimeMillis()
        onlineSince = 0L
        broadcastLog("SIP: reconnecting")
        broadcastStatus("STARTING", "Reconnecting...")
        updateNotification(NotifState.WARN, "Connecting")

        // Tear down existing client
        orchestrator?.stop()
        sipClient?.stop()
        orchestrator = null
        sipClient = null

        // XMPP rides along: its lifecycle follows the service, not the
        // SIP client, because it has its own reachability and its own
        // retry.  startXmpp() is idempotent — a live connection with the
        // same config is left alone, a changed config replaces it.
        startXmpp()

        val gen = initGeneration.incrementAndGet()
        thread(name = "gateway-reconnect") {
            try {
                initSipClient(gen)
            } finally {
                initializing.set(false)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        running = true
        instance = this
        startedBeforeUnlock =
            getSystemService(android.os.UserManager::class.java)?.isUserUnlocked == false
        createNotificationChannel()
        registerNetworkCallback()
        RootShell.init()
        thread(name = "notif-setup") {
            applyNotificationVisibility()
            silenceDefaultSmsApp()
        }
        Log.i(TAG, "GatewayService created")
    }

    /**
     * Report whether the gateway still holds the default-dialer role.
     *
     * Losing it is silent and total: Telecom stops binding GsmCallService, so
     * no incoming GSM call is ever seen, while SIP stays registered and the
     * app looks perfectly healthy.  Checked at every bring-up so the log
     * carries the answer without anyone having to go looking for it.
     */
    private fun checkDefaultDialer(): Boolean {
        return try {
            val tm = getSystemService(Context.TELECOM_SERVICE) as android.telecom.TelecomManager
            val holder = tm.defaultDialerPackage
            val held = holder == packageName
            if (held) {
                broadcastLog("Default dialer: yes")
            } else {
                broadcastLog(
                    "WARNING: not the default dialer (${holder ?: "none"}) — " +
                        "incoming GSM calls will not reach the gateway"
                )
            }
            held
        } catch (e: Exception) {
            broadcastLog("Default dialer check failed: ${e.message}")
            false
        }
    }

    /**
     * Report whether incoming SMS can reach us at all.
     *
     * Without RECEIVE_SMS the broadcast is simply never delivered — no error,
     * no receiver call, nothing to notice — so the gateway would forward calls
     * perfectly while quietly dropping every message.
     */
    private fun checkSmsPermission() {
        // Self-heal with root, the way RECORD_AUDIO's appop is forced.  The
        // Magisk module's grant loop runs before PackageManager is up, so a
        // newly added permission never takes there — and the failure is
        // invisible: incoming SMS is simply never delivered, outgoing is
        // refused.
        if (!hasReceiveSms()) grantViaRoot("android.permission.RECEIVE_SMS")
        if (!hasSendSms()) grantViaRoot("android.permission.SEND_SMS")

        val queued = SmsStore.pending(this).size
        if (hasReceiveSms()) {
            broadcastLog("SMS receive: ready${if (queued > 0) " ($queued queued)" else ""}")
        } else {
            broadcastLog("WARNING: RECEIVE_SMS not granted — incoming SMS will be dropped")
        }
        if (hasSendSms()) {
            broadcastLog("SMS send: ready")
        } else {
            broadcastLog("WARNING: SEND_SMS not granted — send requests will be refused")
        }
    }

    private fun grantViaRoot(permission: String) {
        broadcastLog("$permission not granted — granting via root")
        try {
            RootShell.exec("pm grant $packageName $permission", 8000)
        } catch (e: Exception) {
            Log.w(TAG, "pm grant $permission failed: ${e.message}")
        }
    }

    private fun hasReceiveSms(): Boolean =
        checkSelfPermission(android.Manifest.permission.RECEIVE_SMS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED

    /** Release the init flag if it has been held implausibly long. */
    private fun clearStaleInitializing() {
        if (initializing.get() &&
            System.currentTimeMillis() - initializingSince > INIT_STALE_MS
        ) {
            val heldFor = (System.currentTimeMillis() - initializingSince) / 1000
            Log.w(TAG, "init flag held ${heldFor}s — treating as stale and clearing")
            broadcastLog("Recovering from stuck initialisation (${heldFor}s)")
            initializing.set(false)
        }
    }

    /** Foreground-service types currently held; 0 before the first call. */
    @Volatile private var fgsTypes = 0

    /**
     * Enter (or stay in) the foreground with the call types if Android allows
     * it, else as systemExempted.
     *
     * Android 15+ refuses phoneCall/microphone foreground services started
     * from a boot receiver, and before the first unlock there is no UI to
     * start from instead.  The gateway only needs to stay alive and
     * registered until a call comes in; [promoteForCall] retries the call
     * types then, when Telecom has bound our InCallService (an exempt start).
     */
    private fun goForeground(n: Notification, promote: Boolean = false) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            startForeground(activeNotificationId(), n)
            return
        }
        for (types in fgsTypesToTry(fgsTypes, promote, Build.VERSION.SDK_INT)) {
            try {
                startForeground(activeNotificationId(), n, types)
                if (types != fgsTypes) {
                    Log.i(TAG, "Foreground service types now 0x${Integer.toHexString(types)}")
                    broadcastLog("Foreground: ${fgsTypesName(types)}")
                }
                fgsTypes = types
                return
            } catch (e: Exception) {
                Log.w(TAG, "startForeground(${fgsTypesName(types)}) refused: ${e.message}")
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        clearStaleInitializing()
        when (intent?.action) {
            ACTION_START -> startGateway(intent)
            ACTION_STOP -> stopGateway()
            ACTION_RELOAD_STATS -> reloadStats()
            ACTION_STATUS -> broadcastCurrentStatus()
            ACTION_RECONNECT -> {
                // Tapping the offline pill should act immediately.  If there is
                // a client, ask it to register now; if there is not, the
                // gateway is down and needs bringing up.
                val sip = sipClient
                broadcastStatus("STARTING", "Retrying…")
                if (sip != null && !stopped) {
                    sip.retryNow()
                } else {
                    // No client — a previous reconnect nulled it and never
                    // finished.  Force a fresh one rather than letting the
                    // init guard swallow the request.
                    initializing.set(false)
                    stopped = false
                    reconnect()
                }
            }
            ACTION_APPLY_CONFIG -> applyConfigChange()
            ACTION_PROMOTE -> if (fgsTypes != 0 && fgsTypes != CALL_FGS_TYPES) {
                goForeground(buildNotification(notifState), promote = true)
            }
            ACTION_SMS_SEND -> {
                goForeground(buildNotification(notifState))
                dispatchOutbox()
            }
            ACTION_SMS_REPORT -> {
                goForeground(buildNotification(notifState))
                reportOutbox(intent.getStringExtra(EXTRA_SMS_ID))
            }
            ACTION_SMS_FLUSH -> {
                // Started with startForegroundService() from the SMS receiver,
                // so the foreground promise has to be honoured — with the
                // notification it already has, not a new one.
                goForeground(buildNotification(notifState))
                flushSmsQueue("received")
            }
            ACTION_DIAL -> dialFromDialler(intent)
            ACTION_MUTE_AGENT -> {
                agentMuted = if (intent.hasExtra(EXTRA_MUTE_ON)) {
                    intent.getBooleanExtra(EXTRA_MUTE_ON, false)
                } else {
                    !agentMuted
                }
                orchestrator?.setAgentMuted(agentMuted)
                broadcastStatus(
                    orchestrator?.bridgeState?.name ?: "IDLE",
                    if (agentMuted) "Agent muted" else "Agent unmuted"
                )
            }
            ACTION_MONITOR -> {
                // No extra means "toggle", which is what the notification
                // action sends; the in-call screen passes an explicit value.
                // Toggle from the call's real state, not a copy kept here:
                // Call monitor switches Snoop on without going through this.
                monitorOn = if (intent.hasExtra(EXTRA_MONITOR_ON)) {
                    intent.getBooleanExtra(EXTRA_MONITOR_ON, false)
                } else {
                    !(orchestrator?.isMonitoring ?: monitorOn)
                }
                orchestrator?.setMonitorEnabled(monitorOn)
                updateNotification(NotifState.OK)
            }
            else -> startGateway(intent)
        }
        return START_STICKY
    }

    /**
     * Re-read the saved configuration and rebuild the SIP client with it.
     *
     * ACTION_RECONNECT deliberately only asks the *existing* client to
     * register again, which is right for the status pill but wrong for a
     * settings save: server, port, credentials and the STUN choice are all
     * read once at bring-up, so editing them and pressing SAVE changed
     * nothing until the next restart.
     */
    private fun applyConfigChange() {
        val prefs = com.callagent.gateway.Storage.prefs(this)
        // Battery protection is independent of SIP validity, so refresh it
        // before checking whether the SIP fields are complete.
        // Re-post first, so toggling the status bar setting takes effect now
        // rather than at the next restart -- the channel is chosen when the
        // notification is built.  Done before the validity check below, since
        // the setting is independent of whether SIP is configured.
        // Remove before re-posting.  A notification's channel is fixed when it
        // is first posted: re-posting the same id on a different channel is
        // silently ignored, so toggling the status bar setting appeared to do
        // nothing until the service happened to restart.  Measured both ways
        // -- quiet to normal and back -- and neither moved without this.
        runCatching {
            goForeground(buildNotification(notifState))
            cancelStaleNotification()
        }.onFailure { Log.w(TAG, "Could not re-post notification: ${it.message}") }
        thread(name = "notif-visibility") {
            applyNotificationVisibility()
            silenceDefaultSmsApp()
        }
        cfgServer = prefs.getString("server", "") ?: ""
        cfgPort = prefs.getInt("port", 5060)
        cfgUser = prefs.getString("user", "") ?: ""
        cfgPass = prefs.getString("pass", "") ?: ""
        if (cfgServer.isEmpty() || cfgUser.isEmpty()) {
            broadcastLog("ERROR: Missing server or username")
            broadcastStatus("ERROR", "Missing SIP configuration")
            return
        }
        broadcastLog("Config changed — rebuilding SIP client")
        // A save is an explicit instruction, so it outranks a bring-up that
        // is already in flight; the generation counter makes discarding that
        // one safe.
        stopped = false
        initializing.set(false)
        reconnect()
    }

    // ── Received SMS → SIP ──────────────────────────────

    /** One flush at a time: arrival, registration and the retry timer can all
     *  fire at once, and sending the same message twice is worse than late. */
    private val smsFlushing = AtomicBoolean(false)
    @Volatile private var smsRetryScheduled = false

    /**
     * Hand every queued SMS to the server over the registration that is
     * already up, oldest first.
     *
     * A message leaves the queue only on a 2xx.  Anything else — no response,
     * a 4xx, SIP not registered — leaves it on disk for the next attempt,
     * because the broadcast that delivered it is not repeatable.
     */
    private fun flushSmsQueue(reason: String) {
        if (!smsFlushing.compareAndSet(false, true)) return
        thread(name = "sms-flush") {
            try {
                val queue = SmsStore.pending(this)
                if (queue.isEmpty()) return@thread
                // Which channel carries SMS: XMPP when it is configured
                // (see startXmpp), SIP otherwise.  Never both — a message
                // that left over one and was retried over the other would
                // arrive twice.
                val xmpp = if (cfgXmppEnabled) xmppClient else null
                val sip = if (xmpp == null) sipClient else null
                val channelUp = if (xmpp != null) xmpp.online else sip?.registered == true
                if (!channelUp) {
                    broadcastLog(
                        "SMS: ${queue.size} queued, waiting for " +
                            (if (cfgXmppEnabled) "XMPP" else "registration")
                    )
                    scheduleSmsRetry()
                    return@thread
                }
                broadcastLog("SMS: forwarding ${queue.size} message(s) [$reason]")
                // The default SMS app keeps its own copy and shows it unread.
                // Nobody reads this screen, so an unread badge just
                // accumulates for ever.  Done here rather than in the
                // receiver: the default app writes its row when it handles
                // SMS_DELIVER, which may not have happened yet at that point.
                markInboxRead()
                var failed = false
                for (sms in queue) {
                    val ok = if (xmpp != null) {
                        sendSmsOverXmpp(xmpp, sms)
                    } else {
                        val code = sendSmsOverSip(sip!!, sms)
                        code == 200 || code == 202
                    }
                    if (ok) {
                        SmsStore.remove(this, sms.id)
                        broadcastLog("SMS: ${sms.id} from ${sms.from} accepted")
                    } else {
                        SmsStore.markAttempt(this, sms.id)
                        broadcastLog("SMS: ${sms.id} from ${sms.from} not accepted — queued")
                        failed = true
                        break   // keep order; a later one is no more likely to land
                    }
                }
                if (failed) scheduleSmsRetry()
            } catch (e: Exception) {
                Log.e(TAG, "SMS flush failed: ${e.message}", e)
                scheduleSmsRetry()
            } finally {
                smsFlushing.set(false)
            }
        }
    }

    private fun scheduleSmsRetry() {
        if (smsRetryScheduled) return
        smsRetryScheduled = true
        thread(name = "sms-retry") {
            try {
                Thread.sleep(SMS_RETRY_MS)
            } catch (_: InterruptedException) {
                return@thread
            } finally {
                smsRetryScheduled = false
            }
            if (stopped) return@thread
            flushSmsQueue("retry")
            sweepOutboxReports()
        }
    }

    /**
     * The wire format, in one place so it can be read against the server's
     * dialplan.  Request-URI addresses the SIM's own number where the SIM
     * reports one, falling back to the configured own number and then to the
     * SIP account — the same routing key an inbound *call* uses, so the server
     * can map an SMS to an assistant exactly as it maps a call.
     */
    private fun sendSmsOverSip(sip: SipClient, sms: PendingSms): Int {
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val configuredOwn = ownNumberForSub(sms.subId)
        val target = sms.to.ifEmpty { configuredOwn }.ifEmpty { cfgUser }
        val targetUri = "sip:$target@$cfgServer"
        val headers = mutableListOf(
            "X-SMS-Id: ${sms.id}",
            "X-SMS-From: ${sms.from}",
            "X-SMS-To: $target",
            "X-SMS-Received: ${smsTimeFormat.format(java.util.Date(sms.receivedAt))}",
            "X-SMS-Parts: ${sms.parts}"
        )
        if (sms.subId >= 0) headers += "X-SMS-Sim-Sub: ${sms.subId}"
        if (sms.slot >= 0) headers += "X-SMS-Sim-Slot: ${sms.slot}"
        if (sms.carrier.isNotEmpty()) headers += "X-SMS-Sim-Carrier: ${sms.carrier}"
        if (sms.attempts > 0) headers += "X-SMS-Attempt: ${sms.attempts + 1}"
        return sip.sendSipMessage(
            targetUri = targetUri,
            fromUser = sms.from.ifEmpty { "unknown" },
            body = sms.text,
            extraHeaders = headers
        )
    }

    // ── SIP → SMS ───────────────────────────────────────

    /**
     * A MESSAGE from the server asking us to send an SMS.
     *
     * Runs on the SIP receive thread, so it does nothing slow: the request is
     * validated, written to the outbox and answered.  Answering 202 is a
     * promise that the message is now ours to deliver and report on, so
     * nothing is answered 202 until it is safely on disk.
     */
    fun onSmsSendRequest(msg: com.callagent.gateway.sip.SipMessage): Pair<Int, List<String>> {
        val type = msg.contentType?.lowercase().orEmpty()
        if (type.isNotEmpty() && !type.startsWith("text/plain")) {
            broadcastLog("SMS send refused: unsupported Content-Type '$type'")
            return 415 to emptyList()
        }
        val target = (msg.header("x-sms-to")
            ?: msg.requestUri?.let { msg.extractUser(it) }
            ?: msg.to?.let { msg.extractUser(it) })
            ?.trim().orEmpty()
        // Reduce to ASCII before anything measures or stores the text, so the
        // part count, the encoding and the log all describe what actually
        // goes out rather than what the server sent.
        //
        // Only where that is possible, though: text in a script the 7-bit
        // alphabet does not have goes out as UCS-2 whatever we do, and UCS-2
        // is not what the modem mis-decodes.  Folding it would turn a Russian,
        // Hebrew or Arabic message that would have arrived intact into a row
        // of '?', so it is sent through unchanged even with the setting on.
        // Without an X-SMS-Id, key the message on its SIP transaction instead
        // of minting a fresh id.  Over UDP a MESSAGE whose 202 is slow to
        // arrive is retransmitted (0.5 s, 1 s, 2 s...) with the same Call-ID
        // and CSeq; a fresh id per copy made every retransmission a new SMS —
        // three texts arrived as seven from a phone on Wi-Fi power save.
        val id = msg.header("x-sms-id")?.trim().takeUnless { it.isNullOrEmpty() }
            ?: msg.callId?.trim()?.takeIf { it.isNotEmpty() }
                ?.let { callId -> "sip-" + UUID.nameUUIDFromBytes("$callId ${msg.cseq}".toByteArray()) }

        val res = acceptOutboundSms(
            id, target, msg.body,
            msg.header("x-sms-sim-sub")?.trim()?.toIntOrNull(),
            msg.header("x-sms-sim-slot")?.trim()?.toIntOrNull()
        )
        return when (res.refuse) {
            "missing" -> 400 to emptyList()
            "permission" -> 503 to emptyList()
            else -> 202 to res.cost
        }
    }

    /** What [acceptOutboundSms] decided and, when accepted, what the
     *  message costs — the SIP caller turns that into 202 headers, the
     *  XMPP caller has nowhere to put it and only logs it. */
    private class SmsAccept(
        val accepted: Boolean,
        val refuse: String = "",
        val cost: List<String> = emptyList()
    )

    /**
     * The wire-format-independent half of an SMS send request, shared by
     * the SIP MESSAGE and the XMPP chat-message paths: transliteration,
     * validation, the permission check, the idempotency key, the outbox
     * row, the call-log entry and the dispatch.  Nothing here knows
     * which transport the request arrived on — the id is the caller's,
     * minted here only when it came without one, because both callers
     * can retransmit, and a retransmission must map to one SMS.
     */
    private fun acceptOutboundSms(
        id: String?, target: String, rawText: String, subIdIn: Int?, slot: Int?
    ): SmsAccept {
        // Reduce to ASCII before anything measures or stores the text, so the
        // part count, the encoding and the log all describe what actually
        // goes out rather than what the server sent.
        //
        // Only where that is possible, though: text in a script the 7-bit
        // alphabet does not have goes out as UCS-2 whatever we do, and UCS-2
        // is not what the modem mis-decodes.  Folding it would turn a Russian,
        // Hebrew or Arabic message that would have arrived intact into a row
        // of '?', so it is sent through unchanged even with the setting on.
        val foldToAscii = com.callagent.gateway.Storage.prefs(this)
            .getBoolean("translit_ascii", false)
        val folded =
            if (foldToAscii) com.callagent.gateway.sms.Transliterate.toAsciiOrNull(rawText) else null
        val text = folded ?: rawText
        if (folded != null && folded != rawText) {
            broadcastLog("SMS send: transliterated to ASCII (${rawText.length} -> ${text.length} chars)")
        } else if (foldToAscii && folded == null) {
            broadcastLog("SMS send: no ASCII spelling for this text — sending it unchanged as UCS-2")
        }
        if (target.isEmpty() || text.isEmpty()) {
            broadcastLog("SMS send refused: missing recipient or body")
            return SmsAccept(false, "missing")
        }
        if (!hasSendSms()) {
            // Refused as transient rather than permanent: the sender
            // should try this one again once the permission is in place,
            // not give up on it.
            broadcastLog("SMS send refused: SEND_SMS not granted")
            return SmsAccept(false, "permission")
        }

        // What this message will actually cost, answered up front rather
        // than after the fact: one character outside GSM-7 forces the whole
        // message to UCS-2, which halves a part from 160 characters to 70 —
        // an 88-character reply that would have been one part becomes two.
        // The sender can only act on that if it is told before it commits.
        val cost = measure(text)

        val rid = id ?: SmsStore.newId()
        val existing = SmsOutbox.get(this, rid)
        if (existing != null) {
            // The sender repeated a request whose response it did not see.
            broadcastLog("SMS send: $rid already accepted — not sending twice")
            return SmsAccept(true, cost = cost)
        }

        val subId = resolveSubscription(subIdIn, slot)
        val measured = measureSms(text)
        SmsOutbox.add(
            this,
            OutboundSms(
                id = rid, to = target, text = text, subId = subId,
                parts = measured?.parts ?: 0,
                encoding = measured?.encoding ?: ""
            )
        )
        CallLogStore.addEntry(
            this,
            CallLogEntry(
                direction = "OUT",
                number = target,
                timestamp = System.currentTimeMillis(),
                durationSec = 0,
                type = CallLogStore.TYPE_SMS,
                text = text,
                smsId = rid,
                encoding = measured?.encoding ?: "",
                parts = measured?.parts ?: 0,
                status = "pending"
            )
        )
        broadcastLog("SMS send: $rid to $target accepted (${text.length} chars, sub=$subId)")

        val intent = Intent(this, GatewayService::class.java).apply { action = ACTION_SMS_SEND }
        try {
            startForegroundService(intent)
        } catch (e: Exception) {
            Log.w(TAG, "Could not schedule SMS dispatch: ${e.message}")
        }
        return SmsAccept(true, cost = cost)
    }

    /** How the message will go out: parts it splits into, and its encoding. */
    data class SmsMeasure(val parts: Int, val encoding: String)

    /**
     * Measure once and use it twice — the 202 headers tell the server, and
     * the call-log entry keeps it for the detail view.  Recomputing at
     * display time would be measuring a different thing: what the text would
     * encode as now, not what was actually sent.
     */
    private fun measureSms(text: String): SmsMeasure? = try {
        // [0] parts, [1] code units used, [2] remaining, [3] encoding
        val m = android.telephony.SmsMessage.calculateLength(text, false)
        // SmsMessage.ENCODING_7BIT = 1, ENCODING_8BIT = 2, ENCODING_16BIT = 3
        SmsMeasure(
            parts = m[0],
            encoding = when (m[3]) {
                1 -> "GSM7"
                2 -> "8BIT"
                3 -> "UCS2"
                else -> "UNKNOWN"
            }
        )
    } catch (e: Exception) {
        Log.w(TAG, "Could not measure message: ${e.message}")
        null
    }

    /** Parts and encoding, as headers for the 202. */
    private fun measure(text: String): List<String> {
        val m = measureSms(text) ?: return emptyList()
        return listOf("X-SMS-Parts: ${m.parts}", "X-SMS-Encoding: ${m.encoding}")
    }

    /** Which SIM to send from: an explicit subscription wins, then a slot, then
     *  whatever the platform considers default. */
    private fun resolveSubscription(subId: Int?, slot: Int?): Int {
        if (subId != null && subId >= 0) return subId
        if (slot != null && slot >= 0) {
            try {
                val sm = getSystemService(android.telephony.SubscriptionManager::class.java)
                @Suppress("MissingPermission")
                val info = sm?.activeSubscriptionInfoList?.firstOrNull { it.simSlotIndex == slot }
                if (info != null) return info.subscriptionId
                broadcastLog("SMS send: no active SIM in slot $slot — using default")
            } catch (e: Exception) {
                Log.w(TAG, "Slot lookup failed: ${e.message}")
            }
        }
        return android.telephony.SubscriptionManager.INVALID_SUBSCRIPTION_ID
    }

    private fun hasSendSms(): Boolean =
        checkSelfPermission(android.Manifest.permission.SEND_SMS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED

    /** One dispatch pass at a time, with a re-run for anything that arrived
     *  while it was running — a burst of requests otherwise starts a pass per
     *  request, all walking the same queue. */
    private val smsDispatching = AtomicBoolean(false)
    @Volatile private var smsDispatchAgain = false

    /** Hand anything not yet given to the modem to the modem. */
    private fun dispatchOutbox() {
        if (!smsDispatching.compareAndSet(false, true)) {
            smsDispatchAgain = true
            return
        }
        thread(name = "sms-dispatch") {
            try {
                do {
                    smsDispatchAgain = false
                    for (sms in SmsOutbox.all(this)) {
                        // The claim is what makes this safe, not the loop:
                        // whoever wins it is the only one that sends.
                        if (!SmsOutbox.claimForDispatch(this, sms.id)) continue
                        if (!SmsSender.dispatch(this, sms)) {
                            // Nothing will call back; say so now rather than
                            // leaving the server waiting for a report that
                            // cannot come.
                            reportOutbox(sms.id)
                        }
                    }
                } while (smsDispatchAgain)
            } finally {
                smsDispatching.set(false)
            }
        }
    }

    /**
     * Tell the server what has become of a message.
     *
     * Two reports at most: one when the network has taken it (or refused it),
     * and one when the delivery report arrives.  Carriers that do not return
     * status reports simply never produce the second, which is why the first
     * is not held back waiting for it.
     */
    /** Re-report anything the server has not acknowledged yet.  A report that
     *  was refused or lost is no less true for it. */
    private fun sweepOutboxReports() {
        thread(name = "sms-report-sweep") {
            for (sms in SmsOutbox.all(this)) {
                if (sms.finalReported) continue
                reportOutboxNow(sms.id)
            }
            SmsOutbox.prune(this)
        }
    }

    private fun reportOutbox(id: String?) {
        if (id == null) return
        thread(name = "sms-report") { reportOutboxNow(id) }
    }

    private fun reportOutboxNow(id: String) {
        run {
            val sms = SmsOutbox.get(this, id) ?: return
            val parts = maxOf(sms.parts, 1)
            val sentDone = sms.sentOk + sms.sentFailed >= parts
            val deliveryDone = sms.deliveredOk + sms.deliveredFailed >= parts

            if (sentDone && !sms.submitReported) {
                val failed = sms.sentFailed > 0
                if (sendSmsReport(sms, if (failed) "failed" else "submitted")) {
                    SmsOutbox.update(this, id) {
                        // A failed send is terminal: no delivery report follows.
                        it.copy(submitReported = true, finalReported = failed)
                    }
                } else {
                    scheduleSmsRetry()
                }
            }
            val current = SmsOutbox.get(this, id) ?: return
            if (deliveryDone && current.submitReported && !current.finalReported) {
                val event = if (current.deliveredFailed > 0) "undelivered" else "delivered"
                if (sendSmsReport(current, event)) {
                    SmsOutbox.update(this, id) { it.copy(finalReported = true) }
                } else {
                    scheduleSmsRetry()
                }
            }
            SmsOutbox.prune(this)
        }
    }

    // ── XMPP bridge (gsm2xmpp) ──────────────────────────

    /**
     * Bring the component connection up with the configuration from the
     * settings, or take it down when the settings are empty or the toggle
     * is off.  Idempotent: a running transport with the same host, port,
     * domain and secret is left untouched, so the reconnect paths can
     * call this freely.
     *
     * XMPP carries SMS only — calls stay on SIP until the Jingle bridge
     * exists — but it owns them completely when enabled: the flush, the
     * send requests and the delivery reports all branch on
     * [cfgXmppEnabled] and never fall through to SIP.
     */
    private fun startXmpp() {
        val prefs = com.callagent.gateway.Storage.prefs(this)
        cfgXmppEnabled = prefs.getBoolean("xmpp_enabled", false)
        cfgXmppHost = prefs.getString("xmpp_host", "")?.trim().orEmpty()
        cfgXmppPort = prefs.getInt("xmpp_port", 5347)
        cfgXmppDomain = prefs.getString("xmpp_domain", "")?.trim().orEmpty()
        cfgXmppSecret = prefs.getString("xmpp_secret", "") ?: ""
        cfgXmppOwner = prefs.getString("xmpp_owner", "")?.trim().orEmpty()
        ownerFullJid = prefs.getString("xmpp_owner_full", "")?.trim().orEmpty()

        // Calls over Jingle: armed and disarmed here, ahead of the
        // component-connection shortcut on purpose.  The connection's
        // identity is host/port/domain/secret — a SAVE that only flips
        // the call toggle or edits the TURN settings must not be
        // swallowed by "same connection, nothing to do", or the bridge
        // would arm on first start and never re-arm again.
        val hadCalls = jingleManager != null
        val wantCalls = cfgXmppEnabled && prefs.getBoolean("xmpp_calls", false) &&
            cfgXmppOwner.isNotEmpty()
        if (wantCalls && jingleManager == null) {
            jingleManager = com.callagent.gateway.xmpp.jingle.JingleManager(
                this,
                transport = { xmppClient },
                owner = { ownerFullJid.ifEmpty { cfgXmppOwner } },
                // SharedPreferences reads are live, not a snapshot — the
                // TURN settings apply to the next call without a re-arm.
                turn = {
                    val p = com.callagent.gateway.Storage.prefs(this)
                    val host = p.getString("turn_host", "")?.trim().orEmpty()
                    val secret = p.getString("turn_secret", "")?.trim().orEmpty()
                    if (host.isEmpty() || secret.isEmpty()) null
                    else Triple(host, p.getInt("turn_port", 3478), secret)
                },
                logFn = { broadcastLog(it) }
            ).also { it.start() }
            if (prefs.getString("turn_host", "")?.trim().isNullOrEmpty()) {
                broadcastLog("JINGLE: no TURN server configured — calls work on the LAN only")
            }
        } else if (!wantCalls && jingleManager != null) {
            jingleManager?.stop()
            jingleManager = null
        }

        // The caps hash in our presence is what lights call buttons in
        // the owner's client; it must follow the toggle, or a bridge
        // that only rejects proposals keeps looking callable until some
        // reconnect happens to refresh it.  Re-sending presence swaps
        // the caps ver, the client re-resolves it with a disco query,
        // and the answer matches by ver — so the button retires (or
        // lights) immediately, even on the reused-connection path where
        // onOnline never fires again.
        val callsArmed = jingleManager != null
        omemo?.advertiseCalls = callsArmed
        if (callsArmed != hadCalls && xmppClient?.online == true) sendBridgePresence()

        val live = xmppClient
        // The enabled check is part of identity: unchecking SMS-as-XMPP
        // in Settings has to tear the live connection down, not "reuse"
        // it — the shortcut once stamped "Connected" over a channel the
        // user had just switched off.
        if (cfgXmppEnabled && live != null && live.online && live.host == cfgXmppHost &&
            live.port == cfgXmppPort && live.domain == cfgXmppDomain
        ) {
            // Reused, not restarted — onOnline will not fire again, and
            // the reconnect that led here has already stamped the status
            // bar "Connecting".  Restore it to what is actually true —
            // and broadcast it too, or a live MainActivity's pill keeps
            // the "STARTING" the reconnect broadcast and never turns
            // green until the Activity is reopened.
            updateNotification(NotifState.OK, "Connected")
            broadcastCurrentStatus()
            return
        }
        live?.stop()
        xmppClient = null

        if (!cfgXmppEnabled ||
            cfgXmppHost.isEmpty() || cfgXmppDomain.isEmpty() || cfgXmppSecret.isEmpty()
        ) {
            if (cfgXmppEnabled) broadcastLog("XMPP: enabled but host, domain or secret is missing")
            return
        }
        if (cfgXmppOwner.isEmpty()) {
            broadcastLog("XMPP: no owner JID set — send requests would all be refused")
        }

        val store = omemoStore ?: com.callagent.gateway.xmpp.OmemoStore(this)
            .also { it.load(); omemoStore = it }
        val bridge = com.callagent.gateway.xmpp.OmemoBridge(this, store, log = { broadcastLog(it) })
        bridge.bootstrap()
        bridge.advertiseCalls = jingleManager != null

        val x = com.callagent.gateway.xmpp.XmppTransport(
            host = cfgXmppHost,
            port = cfgXmppPort,
            domain = cfgXmppDomain,
            secret = cfgXmppSecret,
            listener = object : com.callagent.gateway.xmpp.XmppTransport.Listener {
                override fun onStanza(root: com.callagent.gateway.xmpp.XmlEl) {
                    // The owner's resource, learned from their traffic:
                    // servers answer iq set to a bare JID with
                    // service-unavailable ("No module is handling this
                    // query"), so Jingle must be addressed to the full
                    // JID or it never reaches the client at all.
                    root.attr("from")?.let { f ->
                        val bare = f.substringBefore('/')
                        if (bare.equals(cfgXmppOwner, ignoreCase = true) && f.contains('/')) {
                            if (ownerFullJid != f) {
                                ownerFullJid = f
                                // Persisted so a gateway restart does not
                                // forget the resource before the owner
                                // has spoken; any later stanza refreshes
                                // it when their client reconnects with a
                                // new one.
                                com.callagent.gateway.Storage.prefs(this@GatewayService)
                                    .edit().putString("xmpp_owner_full", f).apply()
                            }
                        }
                    }
                    when (root.name) {
                        "message" -> handleXmppMessageStanza(root)
                        "iq" -> handleXmppIqStanza(root)
                        "presence" -> handleXmppPresenceStanza(root)
                    }
                }

                override fun onOnline(online: Boolean) {
                    if (online) {
                        broadcastLog("XMPP: component online — SMS now flows to $cfgXmppOwner")
                        // The SIP-era state map below never fires in an
                        // XMPP-only deployment, so the connect transition
                        // has to carry its own notification update —
                        // without it the status bar read "Connecting"
                        // forever, online or not.
                        updateNotification(NotifState.OK, "Connected")
                        // Same for the Activity's pill: the reconnect
                        // that preceded this broadcast "STARTING", and
                        // without a broadcast here a live MainActivity
                        // stays yellow until it is reopened.
                        broadcastCurrentStatus()
                        // Ask the owner once per session for a presence
                        // subscription: their client then streams presence
                        // carrying its full JID, which keeps the resource
                        // current even when no message has arrived yet.
                        // Jingle to a bare JID dies at their server with
                        // "No module is handling this query".
                        if (cfgXmppOwner.isNotEmpty()) {
                            xmppClient?.send(
                                "<presence from='$cfgXmppDomain' to='${xmlEscape(cfgXmppOwner)}' type='subscribe'/>"
                            )
                        }
                        // Whatever queued while the stream was down goes
                        // now, and any report the server never saw goes
                        // again — the same recovery the SIP registration
                        // triggers.
                        flushSmsQueue("xmpp online")
                        sweepOutboxReports()
                        // Presence: the owner's client shows every JID it
                        // has seen available presence from as online, and a
                        // bridge that always looks offline reads as broken.
                        // Directed presence needs no roster on either side
                        // — it is delivered because it is addressed.
                        // Re-sent on every connect, the only moment the
                        // client could have missed one; going offline there
                        // is nothing left to say it with.
                        sendBridgePresence()
                    } else {
                        broadcastLog("XMPP: component offline")
                        updateNotification(NotifState.WARN, "Connecting")
                        broadcastCurrentStatus()
                        scheduleSmsRetry()
                    }
                }
            },
            log = { broadcastLog(it) }
        )
        bridge.transport = x
        omemo = bridge
        xmppClient = x
        x.start()
    }

    /**
     * One queued inbound SMS as one chat message from a JID that belongs
     * to the sender alone: +4917098765432@jabber.example.org.  That is
     * the whole reason the gateway is a component rather than a client
     * account — a reply to that address is a reply to that sender, and
     * Conversations threads the conversation for free.
     *
     * Encrypted to the owner's devices whenever a session exists, which
     * keeps SMS content out of every server on the federated path;
     * plaintext is the fallback, because a message the owner can read
     * beats a lock icon with nothing under it.
     *
     * Delivery is the write: there is no acknowledgement to wait for,
     * because ejabberd owns the recipient's queue the moment the bytes
     * are on the wire — the same contract the 202 gave the SIP path.
     */
    private fun sendSmsOverXmpp(x: com.callagent.gateway.xmpp.XmppTransport, sms: PendingSms): Boolean {
        if (!x.online) return false
        val from = numberToJid(sms.from.ifEmpty { "unknown" })
        val bridge = omemo
        // Outbound OMEMO is opt-in (Settings → Encrypt inbound SMS to
        // owner): read live so a flip applies to the next message without
        // a reconnect.  Default off — plaintext between gateway and owner,
        // which also makes the leg readable when debugging a broken
        // session.
        val wantOmemo = com.callagent.gateway.Storage.prefs(this)
            .getBoolean("xmpp_omemo_out", false)
        val encrypted = if (wantOmemo) bridge?.encryptForUser(sms.text, cfgXmppOwner) else null
        if (wantOmemo && bridge != null && encrypted == null) {
            broadcastLog("SMS: ${sms.id} OMEMO unavailable — sending unencrypted")
        }
        val stanza = buildString {
            append("<message from='").append(xmlEscape(from))
            append("' to='").append(xmlEscape(cfgXmppOwner))
            append("' type='chat' id='").append(xmlEscape(sms.id))
            append("'>")
            if (encrypted != null) append(encrypted)
            else {
                append("<body>").append(xmlEscape(sms.text))
                append("</body>")
            }
            append("</message>")
        }
        val ok = x.send(stanza)
        if (ok) {
            broadcastLog(
                "SMS: ${sms.id} from ${sms.from} sent over XMPP" +
                    if (encrypted != null) " (OMEMO)" else ""
            )
        }
        return ok
    }

    /**
     * A chat message arriving over the component stream: the owner asking
     * for an SMS to be sent.  The recipient is the JID's local part —
     * +4917098765432@jabber.example.org means the SMS goes to
     * 004917098765432 — and the sender must be the owner exactly, or the
     * component would happily text the world's SMS for anyone who cared
     * to federate a stanza at it.  The owner check runs before any
     * decryption for that reason: a stranger's encrypted stanza must not
     * spend a one-time prekey finding out nobody asked.
     *
     * An OMEMO-encrypted message carries its text in the payload; a
     * plaintext <body> beside an <encrypted> element is only the sender's
     * "you got an encrypted message" hint and is never the content.
     */
    private fun handleXmppMessageStanza(el: com.callagent.gateway.xmpp.XmlEl) {
        val from = el.attr("from") ?: return
        val to = el.attr("to") ?: return
        val type = el.attr("type") ?: "normal"
        val id = el.attr("id") ?: ""
        if (type != "chat" && type != "normal") return

        val bareFrom = bareJid(from)
        if (cfgXmppOwner.isEmpty() || !bareFrom.equals(cfgXmppOwner, ignoreCase = true)) {
            Log.w(TAG, "XMPP: send request from $bareFrom is not the owner — refused")
            return
        }

        // A jingle-message (XEP-0353) carries no body and no SMS; the
        // whole outgoing-call dance — propose, ringing, proceed, and
        // the session-initiate that follows — belongs to the jingle
        // manager.
        if (el.children.any { it.ns == com.callagent.gateway.xmpp.jingle.jingleMessageNs }) {
            val jm = jingleManager
            if (jm == null) {
                // Calls disabled: a silent drop would ring nothing and
                // leave the caller's UI on "calling" until its own
                // patience ran out — reject ends the proposal at once.
                val jmiEl = el.children.first { it.ns == com.callagent.gateway.xmpp.jingle.jingleMessageNs }
                val psid = jmiEl.attr("id")
                if (jmiEl.name == "propose" && psid != null) {
                    xmppClient?.send(
                        "<message type='chat' id='${java.util.UUID.randomUUID()}' " +
                            "from='${xmlEscape(to)}' to='${xmlEscape(from)}'>" +
                            "<reject xmlns='urn:xmpp:jingle-message:0' id='${xmlEscape(psid)}'/>" +
                            "<store xmlns='urn:xmpp:hints'/></message>"
                    )
                    broadcastLog("JINGLE: propose refused — calls are disabled")
                }
            } else {
                jm.onJingleMessage(el)
            }
            return
        }

        val encrypted = el.childAnyNs("encrypted")
        val plaintextKickNeeded = encrypted == null
        val text: String? = if (encrypted != null) {
            val bridge = omemo
            if (bridge == null) {
                null
            } else {
                bridge.decryptMessage(encrypted, from) ?: run {
                    // Undecryptable means broken or missing session — tell
                    // the owner plainly, or the message looks swallowed.
                    xmppClient?.send(
                        "<message from='${xmlEscape(to)}' to='${xmlEscape(bareFrom)}' type='chat' " +
                            "id='err-${xmlEscape(id)}'><body>✗ could not decrypt this message " +
                            "(OMEMO session out of sync) — no SMS was sent. " +
                            "Fetching the bridge's key again in your client's OMEMO screen may help.</body></message>"
                    )
                    null
                }
            }
        } else {
            el.childAnyNs("body")?.content()?.takeIf { it.isNotEmpty() }
        }

        // "" is a session-sync message the bridge just ratcheted through —
        // silently digested, no SMS, no error.  Null beyond here means the
        // session is genuinely broken and the owner was told.
        if (text == null) return
        if (text.isEmpty()) {
            markOmemoEstablished(to)
            return
        }

        val local = to.substringBefore('@').trim()
        val target = local.removePrefix("+")
        if (target.length < 3 || target.any { !it.isDigit() }) {
            // Anything the owner sends to the bare domain is a chance to
            // say how the bridge works rather than a silent drop.
            xmppClient?.send(
                "<message from='$cfgXmppDomain' to='${xmlEscape(bareFrom)}' type='chat' id='err-${xmlEscape(id)}'>" +
                    "<body>To send an SMS, address the message to +&lt;number&gt;@$cfgXmppDomain" +
                    " — e.g. +8613800138000@$cfgXmppDomain</body></message>"
            )
            return
        }

        val res = acceptOutboundSms(
            id = id.ifEmpty { null },
            target = local,
            rawText = text,
            subIdIn = null,   // the JID carries no SIM; the default subscription sends
            slot = null
        )
        val requestsReceipt = el.children.any { it.name == "request" }
        if (res.accepted && requestsReceipt && id.isNotEmpty()) {
            // XEP-0184: the client asked to be told the message arrived,
            // and it did — the outbox row exists, which is the same
            // promise 202 made on the SIP side.
            xmppClient?.send(
                "<message from='${xmlEscape(to)}' to='${xmlEscape(bareFrom)}' id='${xmlEscape(id)}'>" +
                    "<received xmlns='urn:xmpp:receipts' id='${xmlEscape(id)}'/></message>"
            )
        }

        if (res.accepted && plaintextKickNeeded) maybeOmemoKick(to)
    }

    /**
     * One prekey-only OMEMO message to the owner, sent as the number JID
     * they just wrote to.  Conversations digests it as a session sync:
     * nothing is displayed, but a session for THIS conversation's JID
     * comes to exist on the client side without any PEP fetch — which
     * matters because the fetch path to this component domain has never
     * once answered on the wire, while every other leg works.  The next
     * message the owner writes to this JID can then be locked.
     *
     * Once per JID: a second kick would only advance the ratchet.  An
     * established session is recorded too, so conversations the client
     * bootstrapped itself (from our inbound prekey) are not kicked again.
     */
    private fun maybeOmemoKick(numberJid: String) {
        val bridge = omemo ?: return
        if (cfgXmppOwner.isEmpty()) return
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val key = "xmpp_omemo_kicked"
        val kicked = try {
            val arr = org.json.JSONArray(prefs.getString(key, "[]") ?: "[]")
            (0 until arr.length()).map { arr.getString(it) }.toMutableSet()
        } catch (e: Exception) { mutableSetOf() }
        if (numberJid in kicked) return
        val el = try {
            bridge.encryptForUser(null, cfgXmppOwner)
        } catch (e: Exception) {
            broadcastLog("OMEMO kick failed: ${e.message}")
            null
        } ?: return
        val sent = xmppClient?.send(
            "<message from='${xmlEscape(numberJid)}' to='${xmlEscape(cfgXmppOwner)}' " +
                "type='chat' id='kick-${SmsStore.newId()}'>$el</message>"
        ) == true
        if (sent) {
            kicked.add(numberJid)
            prefs.edit().putString(key, org.json.JSONArray(kicked).toString()).apply()
            broadcastLog("OMEMO: sent bootstrap kick for $numberJid")
        }
    }

    /** A session for this number JID exists client-side; no kick needed. */
    private fun markOmemoEstablished(numberJid: String) {
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val key = "xmpp_omemo_kicked"
        try {
            val arr = org.json.JSONArray(prefs.getString(key, "[]") ?: "[]")
            val set = (0 until arr.length()).map { arr.getString(it) }.toMutableSet()
            if (set.add(numberJid))
                prefs.edit().putString(key, org.json.JSONArray(set).toString()).apply()
        } catch (_: Exception) {}
    }

    /**
     * An iq addressed to one of our JIDs.  The OMEMO bridge answers the
     * PEP queries it knows — device list, bundles, disco — and anything
     * else gets a proper service-unavailable rather than silence: an
     * unanswered iq times out at the sender as a fetch failure, which
     * looks like a fault in the client's UI.  A clean refusal reads as
     * "not supported", which is the truth.
     */
    private fun handleXmppIqStanza(el: com.callagent.gateway.xmpp.XmlEl) {
        val type = el.attr("type") ?: return
        val id = el.attr("id") ?: return
        val from = el.attr("from") ?: return
        val to = el.attr("to") ?: return
        if (type != "get" && type != "set") return    // results for our round trips are the transport's business
        // Jingle session traffic is a call in motion; the manager owns
        // its answers and results terminate nothing here.
        if (type == "set" && el.childAnyNs("jingle") != null) {
            jingleManager?.onJingleIq(el)?.let { answer -> xmppClient?.send(answer) }
            return
        }
        // XEP-0215: hand the owner's client the TURN credentials it needs
        // to relay its own media — without these it can only offer host
        // candidates, and a call from outside the LAN has no path to us.
        if (type == "get" &&
            el.children.any { it.ns == "urn:xmpp:external-service:0" }
        ) {
            val prefs = com.callagent.gateway.Storage.prefs(this)
            val host = prefs.getString("turn_host", "")?.trim().orEmpty()
            val port = prefs.getInt("turn_port", 3478)
            val secret = prefs.getString("turn_secret", "")?.trim().orEmpty()
            val answer = if (host.isEmpty() || secret.isEmpty()) {
                "<iq type='result' id='${xmlEscape(id)}' from='${xmlEscape(to)}' to='${xmlEscape(from)}'>" +
                    "<services xmlns='urn:xmpp:external-service:0'/></iq>"
            } else {
                val (user, pass) = com.callagent.gateway.xmpp.jingle.Stun.restCredentials(secret, 3600)
                "<iq type='result' id='${xmlEscape(id)}' from='${xmlEscape(to)}' to='${xmlEscape(from)}'>" +
                    "<services xmlns='urn:xmpp:external-service:0'>" +
                    "<service type='stun' host='$host' port='$port'/>" +
                    "<service type='turn' host='$host' port='$port' transport='udp' " +
                    "username='${xmlEscape(user)}' password='${xmlEscape(pass)}' ttl='3600'/>" +
                    "</services></iq>"
            }
            xmppClient?.send(answer)
            return
        }
        val answer = if (type == "get") omemo?.answerIq(el) else null
        val stanza = answer
            ?: ("<iq type='error' id='${xmlEscape(id)}' from='${xmlEscape(to)}' to='${xmlEscape(from)}'>" +
                "<error type='cancel'>" +
                "<service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>" +
                "</error></iq>")
        xmppClient?.send(stanza)
    }

    // ── presence: looking alive, the cheogram way ────────

    /**
     * Every JID the bridge has ever spoken for in front of the owner:
     * the component's own domain plus one per phone number with a
     * conversation behind it.  Presence from the whole infinite number
     * space cannot be sent, and would be noise anyway — the client only
     * ever displays the JIDs it has threads with.
     *
     * The number set is the OMEMO-kick ledger, which by now records every
     * conversation the owner has written to, crossed with the call log's
     * numbers for conversations the owner has only ever received.
     */
    private fun knownBridgeJids(): List<String> {
        val jids = mutableSetOf(cfgXmppDomain)
        val prefs = com.callagent.gateway.Storage.prefs(this)
        try {
            val arr = org.json.JSONArray(prefs.getString("xmpp_omemo_kicked", "[]") ?: "[]")
            (0 until arr.length()).forEach { jids.add(arr.getString(it)) }
        } catch (_: Exception) {}
        try {
            CallLogStore.getEntries(this).forEach { e ->
                if (e.number.isNotEmpty()) jids.add(numberToJid(e.number))
            }
        } catch (_: Exception) {}
        return jids.toList()
    }

    /** Available presence from [jid] to the owner, status text included:
     *  Conversations shows it under the contact's name.  The caps child
     *  is the whole outbound-call story: an unknown ver makes the owner's
     *  client resolve it with a disco#info query at us, and the cached
     *  answer is what lights the call button for the number-JIDs — or,
     *  with the Jingle bridge disarmed, keeps it dark. */
    private fun sendPresenceFrom(jid: String) {
        val x = xmppClient ?: return
        if (!x.online || cfgXmppOwner.isEmpty()) return
        x.send(
            "<presence from='${xmlEscape(jid)}' to='${xmlEscape(cfgXmppOwner)}'>" +
                "<status>SMS bridge online</status>" +
                com.callagent.gateway.xmpp.OmemoBridge.capsXml(jingleManager != null) +
                "</presence>"
        )
    }

    private fun sendBridgePresence() {
        knownBridgeJids().forEach { sendPresenceFrom(it) }
    }

    /** [android.os.SystemClock.elapsedRealtime] of the last presence
     *  resend triggered by owner-available presence.  The owner's
     *  server delivers their presence once per mirrored number-JID
     *  subscription, so one reconnect is a burst — it must not turn
     *  into one bridge-wide resend per stanza. */
    private var lastOwnerPresenceAt = 0L

    /**
     * The owner's client is asking about one of our JIDs or asking to
     * watch it.  Probes are answered with available presence — a probe
     * is exactly "tell me their status without a subscription".  A
     * subscribe request is approved on the spot and mirrored back, so
     * adding a number JID to the roster in the client works with one
     * tap and both directions of presence flow from then on.
     */
    private fun handleXmppPresenceStanza(el: com.callagent.gateway.xmpp.XmlEl) {
        val from = el.attr("from") ?: return
        val to = el.attr("to") ?: return
        val type = el.attr("type") ?: ""
        val bareFrom = bareJid(from)
        if (cfgXmppOwner.isEmpty() || !bareFrom.equals(cfgXmppOwner, ignoreCase = true)) return
        when (type) {
            "probe" -> sendPresenceFrom(to)
            "subscribe" -> {
                val x = xmppClient ?: return
                x.send("<presence type='subscribed' from='${xmlEscape(to)}' to='${xmlEscape(bareFrom)}'/>")
                x.send("<presence type='subscribe' from='${xmlEscape(to)}' to='${xmlEscape(bareFrom)}'/>")
                sendPresenceFrom(to)
            }
            "unsubscribe" ->
                xmppClient?.send("<presence type='unsubscribed' from='${xmlEscape(to)}' to='${xmlEscape(bareFrom)}'/>")
            // The owner's own available presence: their client just
            // (re)connected or changed networks.  Component JIDs get no
            // server-side roster entries, so nobody ever probes them on
            // the owner's behalf — without this, every owner reconnect
            // left the bridge JIDs dark until our own next reconnect.
            "" -> {
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - lastOwnerPresenceAt > 5_000) {
                    lastOwnerPresenceAt = now
                    sendBridgePresence()
                }
            }
            else -> {}    // the owner went unavailable, or an ack — nothing to do
        }
    }

    /**
     * Delivery reports, the XMPP way.  A delivered SMS becomes an XEP-0184
     * receipt for the stanza that ordered it — the sender's client turns
     * that into the checkmark itself, which is what a report is for.
     * Failures cannot be a receipt, so they are a message from the same
     * JID the SMS went to, with the reason.  "submitted" has no XMPP
     * counterpart worth the noise and is swallowed.
     *
     * The receipt id is the outbox id, which for XMPP-originated messages
     * was the originating stanza's id — so the checkmark lands on the
     * exact message the owner sent.
     */
    private fun sendXmppReport(sms: OutboundSms, event: String): Boolean {
        val x = xmppClient
        if (x == null || !x.online) {
            broadcastLog("SMS report $event for ${sms.id} deferred — XMPP offline")
            return false
        }
        val from = numberToJid("+${sms.to.removePrefix("+")}")
        when (event) {
            "delivered" -> {
                val ok = x.send(
                    "<message from='${xmlEscape(from)}' to='${xmlEscape(cfgXmppOwner)}' " +
                        "id='r-${xmlEscape(sms.id)}'>" +
                        "<received xmlns='urn:xmpp:receipts' id='${xmlEscape(sms.id)}'/></message>"
                )
                if (ok) broadcastLog("SMS report delivered for ${sms.id}")
                return ok
            }
            "failed", "undelivered" -> {
                val reason = sms.lastError.ifEmpty { sms.status }.ifEmpty { event }
                val ok = x.send(
                    "<message from='${xmlEscape(from)}' to='${xmlEscape(cfgXmppOwner)}' " +
                        "type='chat' id='r-${xmlEscape(sms.id)}'><body>✗ not delivered: " +
                        "${xmlEscape(reason)}</body></message>"
                )
                return ok
            }
            else -> return true   // "submitted" — nothing worth a message
        }
    }

    /** A phone number as a JID in the component's domain.  Alphanumeric
     *  senders (a bank's name, say) are kept verbatim where the JID
     *  grammar allows them and folded where it does not. */
    private fun numberToJid(number: String): String {
        val local = number.trim()
            .map { c -> if (c.isLetterOrDigit() || c in ".-_+") c else '_' }
            .joinToString("")
            .ifEmpty { "unknown" }
        return "$local@$cfgXmppDomain"
    }

    /** XML-escape a body or attribute value; stanzas are built as strings,
     *  the same as the SIP messages are, so the escaping lives next to
     *  the building. */
    private fun xmlEscape(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("'", "&apos;")
        .replace("\"", "&quot;")

    /** The bare JID: strip the resource if there is one. */
    private fun bareJid(jid: String): String = jid.substringBefore('/')

    /**
     * The gateway's own number for the SIM that carried this message.
     *
     * With one SIM this is just own_number.  With more than one it has to be
     * the number of the SIM the message actually arrived on or left by, or
     * the server maps it to the wrong assistant -- both SIMs reach the same
     * gateway, and only the number distinguishes them.  Falls back to the
     * single legacy value whenever the SIM cannot be resolved.
     */
    private fun ownNumberForSub(subId: Int): String {
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val fallback = prefs.getString("own_number", "")?.trim().orEmpty()
        if (subId < 0) return fallback
        val slot = runCatching {
            getSystemService(android.telephony.SubscriptionManager::class.java)
                ?.getActiveSubscriptionInfo(subId)?.simSlotIndex
        }.getOrNull() ?: return fallback
        return prefs.getString("own_number_slot_$slot", "")?.trim()
            ?.ifEmpty { null } ?: fallback
    }

    /**
     * Clear the unread state on the default SMS app's copy of inbound
     * messages.
     *
     * The gateway is not the default SMS app -- Google Messages stays that,
     * because its copy is a useful independent record -- and the SMS provider
     * only accepts writes from the app that is.  So the ContentResolver
     * attempt is expected to fail on most devices and root does the work; the
     * direct attempt is kept first for the case where it does not.
     */
    private fun markInboxRead() {
        val values = android.content.ContentValues().apply {
            put("read", 1)
            put("seen", 1)
        }
        val direct = runCatching {
            contentResolver.update(
                android.provider.Telephony.Sms.Inbox.CONTENT_URI,
                values,
                "read = 0 OR seen = 0",
                null
            )
        }.getOrNull() ?: -1
        if (direct > 0) {
            Log.i(TAG, "Marked $direct inbox message(s) read")
            return
        }
        // Straight at the database, as root.  Going through the provider does
        // not work and does not say so: it accepts writes only from the
        // default SMS app and silently reports success to everyone else, so
        // `content update` returns rc=0 and changes nothing.  The path moved
        // to /data/user_de in the device-encrypted split, so try both.
        val out = RootShell.execForOutput(
            "for d in /data/user_de/0 /data/data; do " +
                "db=\$d/com.android.providers.telephony/databases/mmssms.db; " +
                "if [ -f \"\$db\" ]; then " +
                "sqlite3 \"\$db\" " +
                "\"UPDATE sms SET read=1, seen=1 WHERE read=0 OR seen=0;\"; " +
                "break; fi; done 2>&1",
            timeoutMs = 8000
        )
        if (out.isNotBlank()) Log.w(TAG, "markInboxRead: $out")
    }

    /** One report, as a SIP MESSAGE with a JSON body. */
    private fun sendSmsReport(sms: OutboundSms, event: String): Boolean {
        // The report follows the channel the request came in on, which for
        // a configured XMPP bridge is XMPP even when SIP happens to be
        // registered too.
        if (cfgXmppEnabled) return sendXmppReport(sms, event)
        val sip = sipClient
        if (sip == null || !sip.registered) {
            broadcastLog("SMS report $event for ${sms.id} deferred — not registered")
            return false
        }
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val own = ownNumberForSub(sms.subId).ifEmpty { cfgUser }
        val body = org.json.JSONObject().apply {
            put("id", sms.id)
            put("event", event)
            put("to", sms.to)
            put("parts", maxOf(sms.parts, 1))
            put("sentOk", sms.sentOk)
            put("sentFailed", sms.sentFailed)
            put("deliveredOk", sms.deliveredOk)
            put("deliveredFailed", sms.deliveredFailed)
            if (sms.status.isNotEmpty()) put("status", sms.status)
            if (sms.lastError.isNotEmpty()) put("reason", sms.lastError)
            // The service centre and the on-air encoding are only known once
            // the message has actually gone out, so the report is the first
            // chance to tell the server either.
            if (sms.smsc.isNotEmpty()) put("smsc", sms.smsc)
            if (sms.encoding.isNotEmpty()) put("encoding", sms.encoding)
            put("at", smsTimeFormat.format(java.util.Date()))
        }.toString()

        val headers = mutableListOf(
            "X-SMS-Id: ${sms.id}",
            "X-SMS-Event: $event",
            "X-SMS-To: ${sms.to}",
            "X-SMS-Parts: ${maxOf(sms.parts, 1)}",
            "X-SMS-At: ${smsTimeFormat.format(java.util.Date())}"
        )
        if (sms.status.isNotEmpty()) headers += "X-SMS-Status: ${sms.status}"
        if (sms.lastError.isNotEmpty()) headers += "X-SMS-Reason: ${sms.lastError}"
        if (sms.smsc.isNotEmpty()) headers += "X-SMS-Smsc: ${sms.smsc}"
        if (sms.encoding.isNotEmpty()) headers += "X-SMS-Encoding: ${sms.encoding}"

        // text/plain, not application/json: chan_sip refuses anything else on
        // an out-of-call MESSAGE — measured, it answered 415.  The body is
        // still JSON for anyone who wants to parse it, but every field is in
        // an X-SMS-* header too, so SIP_HEADER() alone is enough.
        val code = sip.sendSipMessage(
            targetUri = "sip:$own@$cfgServer",
            fromUser = own,
            body = body,
            extraHeaders = headers,
            contentType = "text/plain;charset=UTF-8"
        )
        val ok = code == 200 || code == 202
        broadcastLog(
            "SMS report $event for ${sms.id}: " +
                if (ok) "acknowledged" else "not acknowledged (${if (code == 0) "no response" else code})"
        )
        return ok
    }

    private fun dialFromDialler(intent: Intent?) {
        val number = intent?.getStringExtra(EXTRA_NUMBER) ?: return
        orchestrator?.initiateDiallerCall(number)
            ?: broadcastLog("ERROR: Gateway not running — cannot bridge to SIP")
    }

    /**
     * Re-broadcast the current state.
     *
     * The UI is only ever told about state *changes*, so an Activity that
     * starts while the service is already running never hears anything and
     * shows its default "offline" until the next call.  This gives it a way
     * to ask.
     */
    private fun broadcastCurrentStatus() {
        val state = orchestrator?.bridgeState ?: CallOrchestrator.BridgeState.IDLE
        val up = channelUp()
        val info = when {
            stopped -> "Stopped"
            state == CallOrchestrator.BridgeState.IDLE && up -> "Connected"
            state == CallOrchestrator.BridgeState.IDLE -> "Connecting"
            else -> state.name
        }
        broadcastStatus(if (stopped) "STOPPED" else state.name, info)
    }

    private fun reloadStats() {
        val totals = CallLogStore.getTotals(this)
        incomingCalls = totals.inCalls
        incomingDurationSec = totals.inDurationSec
        outgoingCalls = totals.outCalls
        outgoingDurationSec = totals.outDurationSec
        broadcastStatus(orchestrator?.bridgeState?.name ?: "IDLE", "Stats reloaded")
    }

    private fun startGateway(intent: Intent?) {
        // Guard: if the gateway is already running (SIP client exists and
        // we're not in stopped state), don't tear it down and restart.
        // This prevents redundant ACTION_START intents (e.g. from the
        // Activity opening, START_STICKY restart, or BootReceiver) from
        // killing an active SIP registration or call bridge.
        //
        // `initializing` covers the window before sipClient is assigned:
        // initSipClient() runs on the gateway-init thread, so two intents
        // arriving back to back (START_STICKY redelivery with a null intent
        // + the Activity's autoStartGateway) would both see a null sipClient
        // and each bring up their own client — two sockets on :5060 and two
        // REGISTERs.
        if (!stopped && (sipClient != null || initializing.get())) {
            Log.i(TAG, "startGateway: already running, skipping restart")
            // Broadcast current state so the Activity picks up the live status
            val state = orchestrator?.bridgeState ?: CallOrchestrator.BridgeState.IDLE
            val info = when (state) {
                CallOrchestrator.BridgeState.IDLE ->
                    if (channelUp()) "Connected" else "Connecting"
                else -> state.name
            }
            broadcastStatus(state.name, info)
            return
        }

        // Clean up any existing client before starting a new one
        orchestrator?.stop()
        sipClient?.stop()
        orchestrator = null
        sipClient = null
        stopped = false

        // Load call stats from persistent store so counters survive restarts
        onlineSince = 0L
        val totals = CallLogStore.getTotals(this)
        incomingCalls = totals.inCalls
        incomingDurationSec = totals.inDurationSec
        outgoingCalls = totals.outCalls
        outgoingDurationSec = totals.outDurationSec
        currentCallStart = 0L
        currentAttemptStart = 0L

        val prefs = com.callagent.gateway.Storage.prefs(this)
        val server = intent?.getStringExtra(EXTRA_SERVER) ?: prefs.getString("server", "callagent.pro") ?: ""
        // getExtra-trap: getIntExtra returns its default when the extra is
        // absent, never null — so the old `?: prefs` never fired and every
        // restart without intent extras silently used 5060, whatever the
        // saved port was.  -1 + takeIf distinguishes "not passed" for real.
        val port = intent?.getIntExtra(EXTRA_PORT, -1)?.takeIf { it > 0 }
            ?: prefs.getInt("port", 5060)
        val username = intent?.getStringExtra(EXTRA_USER) ?: prefs.getString("user", "") ?: ""
        val password = intent?.getStringExtra(EXTRA_PASS) ?: prefs.getString("pass", "") ?: ""

        if (server.isEmpty() || username.isEmpty()) {
            Log.e(TAG, "Missing SIP configuration")
            broadcastLog("ERROR: Missing server or username")
            broadcastStatus("ERROR", "Missing SIP configuration")
            stopSelf()
            return
        }

        // Save for restart
        prefs.edit()
            .putString("server", server)
            .putInt("port", port)
            .putString("user", username)
            .putString("pass", password)
            .apply()

        // Codec preference is a property of the SDP we build, so it has to be
        // in place before the first INVITE goes out.
        com.callagent.gateway.sip.SipBuilder.codecMode =
            prefs.getString("codec", "g722") ?: "g722"

        // The agent's level into the GSM uplink, as a step away from what the
        // device profile asks for.  Read here so a change applies on save
        // rather than waiting for the next call.
        com.callagent.gateway.gsm.GsmCallManager.agentVolumeStep =
            prefs.getInt("agent_vol_step", 0)

        cfgServer = server
        cfgPort = port
        cfgUser = username
        cfgPass = password
        startXmpp()

        notifStatusText = "Connecting"
        goForeground(buildNotification(NotifState.WARN, "Connecting"))
        acquireLocks()
        initializing.set(true)
        initializingSince = System.currentTimeMillis()

        // Run network I/O off the main thread (Android blocks sockets on main thread)
        val gen = initGeneration.incrementAndGet()
        thread(name = "gateway-init") {
            try {
                // Force-allow RECORD_AUDIO BEFORE SIP registration.
                // Magisk su takes 4+ seconds on first invocation (root server
                // startup).  Must complete before any calls can arrive.
                forceAllowRecordAudio()
                initSipClient(gen)
            } finally {
                initializing.set(false)
            }
        }
    }

    /** Shared SIP init — called from both startGateway and reconnect threads. */
    private fun initSipClient(gen: Int) {
        /** True while this thread is still the newest bring-up. */
        fun current() = gen == initGeneration.get()

        if (!current()) {
            Log.w(TAG, "initSipClient: superseded before start (gen $gen)")
            return
        }

        // A previous client must be gone before another socket is bound to
        // :5060.  reconnect() already does this, but startGateway() and the
        // stale-init recovery reach here without it.
        sipClient?.let {
            Log.w(TAG, "initSipClient: stopping previous SIP client")
            broadcastLog("SIP: stopping previous client before rebind")
            orchestrator?.stop()
            it.stop()
            orchestrator = null
            sipClient = null
        }

        checkDefaultDialer()
        checkSmsPermission()

        val activeNetwork = (getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager).activeNetwork
        val localIp = getLocalIp()
        currentLocalIp = localIp
        broadcastLog("Local IP: $localIp")

        // STUN: discover public IP for NAT traversal.  Optional, because a
        // SIP server on the same network needs no public address at all —
        // advertising one there would point the server at the far side of a
        // NAT it never has to cross.
        val useStun = com.callagent.gateway.Storage.prefs(this)
            .getBoolean("use_stun", true)
        val stunResult = if (!useStun) null else try {
            StunClient.discover(network = activeNetwork)
        } catch (e: Exception) {
            Log.e(TAG, "STUN exception: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
        val publicIp = stunResult?.publicIp ?: localIp
        when {
            !useStun ->
                broadcastLog("STUN off — direct SIP, advertising $localIp")
            stunResult != null ->
                broadcastLog("STUN public IP: ${stunResult.publicIp}:${stunResult.publicPort}")
            else ->
                broadcastLog("STUN failed, using local IP for SDP")
        }

        if (stopped) return
        if (!current()) {
            Log.w(TAG, "initSipClient: superseded during STUN (gen $gen)")
            return
        }

        // TLS protects signalling only: REGISTER, INVITE and the SMS bodies
        // in MESSAGE.  RTP is deliberately left alone, so call audio is no
        // more or less private than it was on UDP.
        val prefs = com.callagent.gateway.Storage.prefs(this)
        val useTls = prefs.getBoolean("sip_tls", false)
        if (useTls) broadcastLog("SIP transport: TLS to $cfgServer:$cfgPort")

        val sip = SipClient(
            username = cfgUser,
            password = cfgPass,
            serverDomain = cfgServer,
            serverPort = cfgPort,
            localIp = localIp,
            // Pixel/Android Wi-Fi drops unsolicited UDP replies addressed to
            // a user-space socket on 5060; 5062 works on both Wi-Fi and LTE.
            localPort = 5062,
            network = activeNetwork,
            publicIp = publicIp,
            useTls = useTls,
            srtpRequested = prefs.getBoolean("srtp_enabled", false)
        )
        sipClient = sip

        val orch = CallOrchestrator(this, sip)
        orch.listener = object : CallOrchestrator.OrchestratorListener {
            override fun onStateChanged(state: CallOrchestrator.BridgeState, info: String) {
                Log.i(TAG, "Bridge: $state - $info")
                // The call lifecycle only ever reached logcat and the status
                // pill; the log viewer showed SIP and audio lines with no
                // record of the call they belonged to.
                broadcastLog("CALL: ${state.name}${if (info.isBlank()) "" else " — $info"}")
                // The XMPP component connection is the channel that makes
                // this gateway "online"; the SIP registration only ever
                // mattered in the Asterisk era.
                val registered = channelUp()

                // Track online time
                if (registered && onlineSince == 0L) {
                    onlineSince = System.currentTimeMillis()
                    // Anything that arrived while SIP was down goes now, and
                    // any report the server never acknowledged goes again.
                    flushSmsQueue("registered")
                    sweepOutboxReports()
                } else if (!registered && state == CallOrchestrator.BridgeState.IDLE) {
                    onlineSince = 0L
                }

                // Track call direction and number
                when (state) {
                    CallOrchestrator.BridgeState.GSM_RINGING -> {
                        currentCallIncoming = true
                        currentCallNumber = info.removePrefix("GSM call from ")
                        if (currentAttemptStart == 0L) currentAttemptStart = System.currentTimeMillis()
                    }
                    CallOrchestrator.BridgeState.GSM_DIALING -> {
                        currentCallIncoming = false
                        currentCallNumber = info.removePrefix("Dialing ")
                        if (currentAttemptStart == 0L) currentAttemptStart = System.currentTimeMillis()
                    }
                    else -> {}
                }

                // Track call start / end
                if (state == CallOrchestrator.BridgeState.BRIDGED && currentCallStart == 0L) {
                    currentCallStart = System.currentTimeMillis()
                    if (currentCallIncoming) incomingCalls++ else outgoingCalls++
                }
                if (state == CallOrchestrator.BridgeState.IDLE &&
                    (currentCallStart != 0L || currentAttemptStart != 0L)
                ) {
                    // A zero duration is how the list already renders an
                    // unconnected call ("Not connected", red dash), so a failed
                    // attempt needs no new field — only an entry.
                    val dur =
                        if (currentCallStart != 0L)
                            (System.currentTimeMillis() - currentCallStart) / 1000
                        else 0L
                    if (currentCallStart != 0L) {
                        if (currentCallIncoming) incomingDurationSec += dur
                        else outgoingDurationSec += dur
                    }
                    CallLogStore.addEntry(this@GatewayService, CallLogEntry(
                        direction = if (currentCallIncoming) "IN" else "OUT",
                        // Timestamp the call from when it arrived or was dialled,
                        // not from when the bridge came up — an attempt that never
                        // bridged has no other time to show.
                        number = currentCallNumber,
                        timestamp = if (currentAttemptStart != 0L) currentAttemptStart
                                    else currentCallStart,
                        durationSec = dur
                    ))
                    currentCallStart = 0L
                    currentAttemptStart = 0L
                    currentCallNumber = ""
                }

                // Map bridge state to notification status text
                val (notifState, statusText) = when (state) {
                    CallOrchestrator.BridgeState.IDLE ->
                        if (registered) NotifState.OK to "Connected"
                        else NotifState.WARN to "Connecting"
                    CallOrchestrator.BridgeState.GSM_DIALING ->
                        NotifState.OK to "Dialing"
                    CallOrchestrator.BridgeState.BRIDGED ->
                        NotifState.OK to "In-Call"
                    CallOrchestrator.BridgeState.GSM_RINGING,
                    CallOrchestrator.BridgeState.GSM_ANSWERED,
                    CallOrchestrator.BridgeState.SIP_CALLING,
                    CallOrchestrator.BridgeState.SIP_RINGING ->
                        NotifState.OK to "In-Call"
                    CallOrchestrator.BridgeState.TEARING_DOWN ->
                        NotifState.OK to "In-Call"
                }
                updateNotification(notifState, statusText)
                broadcastStatus(state.name, info)
            }

            override fun onError(error: String) {
                Log.e(TAG, "Orchestrator error: $error")
                broadcastLog("ERROR: $error")
                broadcastStatus("ERROR", error)
            }

            override fun onRtpStats(stats: String) {
                broadcastLog("RTP: $stats")
            }
        }
        orchestrator = orch
        // When the Jingle bridge is armed it owns the GSM radio and the
        // SIP bridge stays idle — two owners would both try to answer
        // the same call, and the SIP one no longer has a client side that
        // cares.
        if (jingleManager == null) orch.start()
        else broadcastLog("JINGLE: SIP call bridge idle — calls go over XMPP")

        sip.logListener = { msg -> broadcastLog("SIP: $msg") }
        sip.onSmsRequest = { m -> onSmsSendRequest(m) }
        GsmCallManager.logCallback = { msg -> broadcastLog("AUDIO: $msg") }
        RootShell.statusCallback = { msg -> broadcastLog("ROOT: $msg") }
        sip.onConnectionLost = { reconnect() }

        // Last check before anything binds a socket: if a newer bring-up has
        // started meanwhile, this client must not exist at all.
        if (!current() || sipClient !== sip) {
            Log.w(TAG, "initSipClient: superseded before start (gen $gen) — discarding")
            orch.stop()
            return
        }

        try {
            sip.start()
            broadcastLog("[v${BuildConfig.VERSION_NAME}] SIP client started, registering with $cfgServer:$cfgPort")
            broadcastStatus("STARTING", "Registering with $cfgServer")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start SIP client: ${e.message}", e)
            broadcastLog("ERROR: SIP start failed — ${e.message}")
            broadcastStatus("ERROR", "SIP start failed: ${e.message}")
        }
    }

    @Volatile private var stopped = false

    private fun stopGateway() {
        if (stopped) return
        stopped = true
        onlineSince = 0L
        Log.i(TAG, "Stopping gateway")
        orchestrator?.stop()
        sipClient?.stop()
        orchestrator = null
        sipClient = null
        jingleManager?.stop()
        jingleManager = null
        xmppClient?.stop()
        xmppClient = null
        releaseLocks()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        broadcastStatus("STOPPED", "Gateway stopped")
    }

    override fun onDestroy() {
        running = false
        if (instance === this) instance = null
        startedBeforeUnlock = false
        unregisterNetworkCallback()
        stopGateway()
        super.onDestroy()
    }

    // ── Notification ────────────────────────────────────

    /**
     * One channel, at minimum importance.
     *
     * A foreground service must keep a notification and Android will not let
     * that go, so the gateway always has one entry in the shade -- that part
     * is the platform's, not a setting.  Minimum importance keeps it silent
     * and at the bottom of the shade, which is as unobtrusive as it gets
     * while still showing the gateway's state.
     *
     * The old normal-importance channel is deleted rather than left behind,
     * so it stops appearing in the system's per-app notification settings on
     * devices that ran an earlier build.
     */
    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID_QUIET,
                getString(R.string.channel_name),
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = getString(R.string.channel_description)
                setShowBadge(false)
            }
        )
        runCatching { nm.deleteNotificationChannel(CHANNEL_ID) }
    }

    /**
     * Undo the notification suspension an earlier build applied.
     *
     * Suspending the package's notifications did hide the icon, but it is a
     * blunt instrument -- it swallows everything the app might ever post --
     * and it is unnecessary now that the icon draws nothing.  That state
     * survives app updates, so clear it unconditionally on start.
     */
    private fun applyNotificationVisibility() {
        RootShell.exec("cmd notification unsuspend_package $packageName 2>/dev/null", 5000)
    }

    /**
     * Stop the default SMS app announcing messages the gateway has forwarded.
     *
     * Done here rather than only in the Magisk module so it holds regardless
     * of the module's state, and follows the SMS role if it changes.  The
     * package is asked for, never assumed: hardcoding Google Messages meant
     * this silently did nothing on a LineageOS build, which ships
     * com.android.messaging instead.
     */
    private fun silenceDefaultSmsApp() {
        val cmd = buildString {
            append("d=\$(settings get secure sms_default_application 2>/dev/null | tr -d '\\r'); ")
            append("case \"\$d\" in null|'') d=\"\";; esac; ")
            append("for p in \$d com.google.android.apps.messaging com.android.messaging; do ")
            append("[ -n \"\$p\" ] || continue; ")
            append("pm path \"\$p\" >/dev/null 2>&1 || continue; ")
            append("pm revoke \"\$p\" android.permission.POST_NOTIFICATIONS 2>/dev/null; ")
            append("cmd appops set \"\$p\" POST_NOTIFICATION ignore 2>/dev/null; ")
            append("cmd notification suspend_package \"\$p\" 2>/dev/null; ")
            append("done")
        }
        RootShell.exec(cmd, 8000)
    }

    /** The notification id in use.  See [cancelStaleNotification]. */
    private fun activeNotificationId(): Int = NOTIFICATION_ID_QUIET

    /**
     * Drop the notification id an earlier build used.
     *
     * A notification's channel is fixed when it is first posted, so the id
     * that was bound to the normal-importance channel cannot be reused for a
     * silent one; it is abandoned and cancelled instead of carried forward.
     */
    private fun cancelStaleNotification() {
        runCatching { getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID) }
    }

    private fun activeChannelId(): String = CHANNEL_ID_QUIET

    private enum class NotifState { OK, WARN, ERROR }

    /** Current notification status text, kept in sync with bridge/SIP state. */
    private var notifStatusText = "Connecting"
    /** Last state the notification was built with, so re-entering the
     *  foreground for an SMS does not rewrite what the user sees. */
    @Volatile private var notifState = NotifState.WARN

    private fun buildNotification(state: NotifState = NotifState.ERROR, statusText: String = notifStatusText): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        // An empty icon when the status bar is turned off.  The quiet channel
        // is not enough on its own: Android forces a foreground service's
        // notification up to at least LOW importance whatever the channel
        // says, and LOW still draws a glyph.  The icon is the part it does
        // not override, so the setting is honoured by drawing nothing.  The
        // notification itself stays, because the platform requires it, and
        // still carries the status text in the shade.
        // The state icon, in the status bar and in the shade.  An invisible
        // icon did keep the gateway out of the status bar, but the shade entry
        // is not removable either way -- Android requires a foreground service
        // to hold one -- and that entry with a blank space where its icon
        // belongs looks broken rather than discreet.  So it carries the real
        // icon, which also makes the gateway's state readable at a glance.
        // One dot for every state, coloured by state.
        //
        // The colour only shows in the notification shade: the status bar
        // draws small icons monochrome, tinting them to match the bar, so the
        // dot reads white up there no matter what colour is set.  Shape was
        // what distinguished the states in the status bar before; a dot trades
        // that for a quieter icon.
        val icon = R.drawable.ic_notif_dot
        val accent = when (state) {
            NotifState.OK -> 0xFF16A34A.toInt()      // green — registered
            NotifState.WARN -> 0xFFEAB308.toInt()    // amber — connecting or in transition
            NotifState.ERROR -> 0xFFDC2626.toInt()   // red — stopped or failed
        }
        // No actions.  The notification carries the gateway's status and
        // nothing else: it is a background service on an unattended handset,
        // and a button there is one nobody is present to press.  Listen-in is
        // reached from the app itself.  ACTION_MONITOR still exists and is
        // still handled, so anything already bound to it keeps working.

        return Notification.Builder(this, activeChannelId())
            .setContentTitle(statusText)
            .setSmallIcon(icon)
            .setColor(accent)
            .setContentIntent(pi)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()
            .apply { flags = flags or Notification.FLAG_NO_CLEAR }
    }

    private fun updateNotification(state: NotifState = NotifState.ERROR, statusText: String? = null) {
        if (statusText != null) notifStatusText = statusText
        notifState = state
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(activeNotificationId(), buildNotification(state))
    }

    // ── Wake / WiFi locks ───────────────────────────────

    private fun acquireLocks() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "gateway:sip").apply {
            acquire()
        }

        val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "gateway:wifi").apply {
            acquire()
        }
        Log.i(TAG, "Wake + WiFi locks acquired")
    }

    private fun releaseLocks() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wifiLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        wifiLock = null
    }

    // ── Broadcast to MainActivity ────────────────────────

    private fun broadcastStatus(state: String, info: String) {
        val intent = Intent(STATUS_ACTION).apply {
            setPackage(packageName)
            putExtra("state", state)
            putExtra("info", info)
            // Whether we are actually registered, as a fact rather than as a
            // string the UI has to recognise.  The pill used to infer this by
            // comparing info to the literal "SIP registered", so every state
            // change carrying any other text — "GSM call ended", for one —
            // read as offline while the registration was perfectly alive.
            putExtra("registered", channelUp())
            putExtra("online_since", onlineSince)
            // When the bridge came up, so the UI can show elapsed time rather
            // than time-since-it-noticed.  It only learns of a call when a
            // state change is broadcast, which is not when the call started.
            putExtra("call_start", currentCallStart)
            putExtra("in_calls", incomingCalls)
            putExtra("in_duration", incomingDurationSec)
            putExtra("out_calls", outgoingCalls)
            putExtra("out_duration", outgoingDurationSec)
        }
        sendBroadcast(intent)
    }

    private fun broadcastLog(msg: String) {
        // Buffer for replay when activity resumes (receiver is only active in
        // foreground).  Stamped here, not on replay: the UI used to timestamp
        // as it appended, so every line buffered while the app was closed —
        // the whole unattended history, which is the part worth reading —
        // collapsed onto the moment the app was opened.
        // Mirrored to logcat as well: everything the Logs screen shows is then
        // greppable over adb, which is how these get read when something has
        // already gone wrong and the app is not in front of anyone.
        Log.i(TAG, "LOG: $msg")
        val stamped = "${bufferTimeFormat.format(java.util.Date())}  $msg"
        synchronized(logBuffer) {
            logBuffer.add(stamped)
            if (logBuffer.size > LOG_BUFFER_SIZE) logBuffer.removeAt(0)
        }
        val intent = Intent(LOG_ACTION).apply {
            setPackage(packageName)
            putExtra("msg", msg)
        }
        sendBroadcast(intent)
    }

    // ── Network ─────────────────────────────────────────

    private fun getLocalIp(): String {
        // Ask for the address of the network that actually carries our
        // traffic.  Enumerating interfaces and taking the first non-loopback
        // IPv4 could hand back the cellular rmnet address while SIP was
        // running over WiFi — so cellular attaching or detaching read as "the
        // local IP changed" and forced a reconnect and a fresh REGISTER that
        // WiFi never needed.  The active network's link address is the one the
        // socket will bind through.
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork
            val link = active?.let { cm.getLinkProperties(it) }
            link?.linkAddresses?.firstOrNull { la ->
                la.address is Inet4Address && !la.address.isLoopbackAddress
            }?.address?.hostAddress?.let { return it }
        } catch (e: Exception) {
            Log.w(TAG, "Active-network IP unavailable: ${e.message}")
        }

        // Fallback: interface scan, WiFi first for the same reason.
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
                .toList()
                .sortedBy { if (it.name.startsWith("wlan")) 0 else 1 }
                .let { java.util.Collections.enumeration(it) }
            while (interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (iface.isLoopback || !iface.isUp) continue
                val addresses = iface.inetAddresses
                while (addresses.hasMoreElements()) {
                    val addr = addresses.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        return addr.hostAddress ?: continue
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get local IP: ${e.message}")
        }
        return "0.0.0.0"
    }

    /**
     * Force-allow RECORD_AUDIO via appops using root (Magisk).
     *
     * Android's AppOpsService can revoke RECORD_AUDIO (app op 27) for
     * background apps even when runtime permission is granted.  On the
     * second call the screen is off and the system may deny AudioRecord.
     *
     * Called SYNCHRONOUSLY on the gateway-init thread BEFORE initSipClient().
     * This ensures the appops command completes before SIP registration,
     * so no incoming calls can arrive while it's still pending.
     *
     * On cold boot, the appops service is NOT available for ~45-60 seconds
     * after the kernel starts.  This method BLOCKS until the service appears,
     * intentionally delaying SIP registration.  No calls can arrive until
     * both appops is verified AND SIP is registered.
     *
     * CRITICAL: Must use --uid flag to set the UID-level mode.
     * `appops set <pkg>` sets the package mode, but AudioFlinger checks
     * the UID mode (set by PermissionController).  UID mode overrides
     * package mode, so without --uid the allow is ineffective on cold boot.
     */
    private fun forceAllowRecordAudio() {
        try {
            val pkg = packageName

            // Wait for appops service to become available (cold boot).
            // Blocking here is intentional — initSipClient() must not run
            // until appops is set, because SIP registration makes us
            // reachable for incoming calls and AudioRecord will be denied
            // without the permission.  Polls every 3s for up to 90s.
            val maxWaitMs = 90_000L
            val pollMs = 3_000L
            val waitStart = System.currentTimeMillis()
            while (System.currentTimeMillis() - waitStart < maxWaitMs) {
                val uidProbe = if (Build.VERSION.SDK_INT >= 29) "--uid " else ""
                val probe = RootShell.execForOutput(
                    "appops get ${uidProbe}$pkg RECORD_AUDIO 2>&1"
                )
                if (!probe.contains("Can't find service", ignoreCase = true)) {
                    val waited = System.currentTimeMillis() - waitStart
                    if (waited > 100) {
                        Log.i(TAG, "appops service ready after ${waited}ms")
                        broadcastLog("System services ready (${waited / 1000}s)")
                    }
                    break
                }
                val elapsed = (System.currentTimeMillis() - waitStart) / 1000
                Log.i(TAG, "appops service not ready (${elapsed}s), waiting...")
                broadcastLog("Waiting for system services... (${elapsed}s)")
                Thread.sleep(pollMs)
            }

            val t0 = System.currentTimeMillis()
            val autoRevoke = if (Build.VERSION.SDK_INT >= 30)
                "appops set $pkg AUTO_REVOKE_PERMISSIONS_IF_UNUSED ignore 2>&1; " else ""
            val uidFlag = if (Build.VERSION.SDK_INT >= 29) "--uid " else ""
            val result = RootShell.execForOutput(
                "killall com.google.android.permissioncontroller 2>/dev/null; " +
                "killall com.android.permissioncontroller 2>/dev/null; " +
                "pm grant $pkg android.permission.RECORD_AUDIO 2>&1; " +
                autoRevoke +
                "appops set ${uidFlag}$pkg RECORD_AUDIO allow 2>&1; " +
                "appops set $pkg RECORD_AUDIO allow 2>&1; " +
                "killall com.google.android.permissioncontroller 2>/dev/null; " +
                "killall com.android.permissioncontroller 2>/dev/null; " +
                "appops get ${uidFlag}$pkg RECORD_AUDIO 2>&1"
            )
            val elapsed = System.currentTimeMillis() - t0
            val allowed = com.callagent.gateway.RecordAudioOp.afterGrant(result)
            Log.i(TAG, "appops RECORD_AUDIO: [$result] ok=$allowed (${elapsed}ms)")
            broadcastLog("appops RECORD_AUDIO: ok=$allowed (${elapsed}ms)")

            if (!allowed) {
                val fb = RootShell.execForOutput(
                    "cmd appops set ${uidFlag}$pkg RECORD_AUDIO allow 2>&1; " +
                    "cmd appops set $pkg RECORD_AUDIO allow 2>&1; " +
                    "cmd appops get ${uidFlag}$pkg RECORD_AUDIO 2>&1"
                )
                Log.w(TAG, "appops fallback cmd: [$fb]")
                broadcastLog("appops fallback: [$fb]")
            } else {
                Log.d(TAG, "appops RECORD_AUDIO verified: allow")
            }
        } catch (e: Exception) {
            Log.w(TAG, "appops force-allow failed (non-root?): ${e.message}")
            broadcastLog("appops RECORD_AUDIO failed: ${e.message}")
        }
    }

    companion object {
        private const val TAG = "GatewayService"
        private const val LOG_BUFFER_SIZE = 200
        /** Ring buffer of recent log messages — survives activity pause/resume. */
        private val bufferTimeFormat =
            java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)

        val logBuffer = mutableListOf<String>()

        /** Drain buffered logs.  Returns all messages and clears the buffer. */
        /**
         * Everything buffered, without consuming it.
         *
         * The old drain cleared as it read, so a second reader — an activity
         * recreated mid-session, say — got nothing, and the Logs screen came
         * up blank precisely when there was something to look at.
         */
        fun logSnapshot(): List<String> = synchronized(logBuffer) { logBuffer.toList() }

        fun clearLogBuffer() = synchronized(logBuffer) { logBuffer.clear() }

        fun drainLogBuffer(): List<String> = synchronized(logBuffer) {
            val copy = logBuffer.toList()
            logBuffer.clear()
            copy
        }

        /** Longest plausible time to bring a SIP client up; past this the
         *  init flag is assumed stuck rather than genuinely in progress. */
        private const val INIT_STALE_MS = 90_000L

        const val CHANNEL_ID = "gateway_channel"
        const val CHANNEL_ID_QUIET = "gateway_channel_quiet"
        const val NOTIFICATION_ID = 1
        /** Same notification, silent channel — see [activeNotificationId]. */
        const val NOTIFICATION_ID_QUIET = 2
        const val ACTION_PROMOTE = "com.callagent.gateway.PROMOTE_FGS"

        /** True between onCreate and onDestroy. */
        @Volatile var running = false
            private set

        /**
         * This instance was created before the first unlock (from
         * LOCKED_BOOT_COMPLETED).  Android 12+ gives a foreground service
         * started from the background no microphone capability, for its whole
         * lifetime, so AudioRecord capture reads zeros until the service is
         * started again while the app is in the foreground; MainActivity does
         * that once after the unlock.
         */
        @Volatile var startedBeforeUnlock = false
            private set

        @Volatile private var instance: GatewayService? = null

        /** A call is being set up or bridged right now. */
        fun callInProgress(): Boolean {
            val state = instance?.orchestrator?.bridgeState ?: return false
            return state != CallOrchestrator.BridgeState.IDLE
        }

        val CALL_FGS_TYPES =
            ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL or
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE

        /** The type sets [goForeground] tries, in order.  Keeps what it has
         *  unless asked to promote; falls back to systemExempted (API 34+). */
        fun fgsTypesToTry(current: Int, promote: Boolean, sdk: Int): List<Int> {
            val exempt = if (sdk >= 34) listOf(ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
                         else emptyList()
            return if (current != 0 && !promote) listOf(current)
                   else (listOf(CALL_FGS_TYPES) + exempt).distinct()
        }

        fun fgsTypesName(types: Int): String = when (types) {
            CALL_FGS_TYPES -> "phoneCall|microphone"
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED -> "systemExempted"
            else -> "0x${Integer.toHexString(types)}"
        }

        /** A call is arriving: retry the call FGS types if the service had to
         *  fall back at boot.  The InCallService binding makes this an allowed
         *  start.  No-op when the service is not running. */
        fun promoteForCall(context: Context) {
            if (!running) return
            try {
                context.startService(Intent(context, GatewayService::class.java)
                    .setAction(ACTION_PROMOTE))
            } catch (e: Exception) {
                Log.w(TAG, "Could not promote gateway service: ${e.message}")
            }
        }

        const val ACTION_START = "com.callagent.gateway.START"
        const val ACTION_STOP = "com.callagent.gateway.STOP"
        const val ACTION_RELOAD_STATS = "com.callagent.gateway.RELOAD_STATS"
        const val ACTION_STATUS = "com.callagent.gateway.STATUS_REQUEST"
        const val ACTION_RECONNECT = "com.callagent.gateway.RECONNECT"
        const val ACTION_DIAL = "com.callagent.gateway.DIAL"
        const val ACTION_MONITOR = "com.callagent.gateway.MONITOR"
        const val EXTRA_MONITOR_ON = "monitor_on"
        const val ACTION_MUTE_AGENT = "com.callagent.gateway.MUTE_AGENT"
        const val EXTRA_MUTE_ON = "mute_on"
        const val EXTRA_SERVER = "server"
        const val EXTRA_PORT = "port"
        const val EXTRA_USER = "user"
        const val EXTRA_PASS = "pass"
        const val EXTRA_NUMBER = "number"
        const val STATUS_ACTION = "com.callagent.gateway.STATUS"
        const val LOG_ACTION = "com.callagent.gateway.LOG"
        const val ACTION_APPLY_CONFIG = "com.callagent.gateway.APPLY_CONFIG"
        const val ACTION_SMS_FLUSH = "com.callagent.gateway.SMS_FLUSH"
        const val ACTION_SMS_SEND = "com.callagent.gateway.SMS_SEND"
        const val ACTION_SMS_REPORT = "com.callagent.gateway.SMS_REPORT"
        const val EXTRA_SMS_ID = "sms_id"

        /** How long to wait before retrying a message the server did not take. */
        private const val SMS_RETRY_MS = 30_000L

        /** X-SMS-Received: ISO 8601 UTC, so the server does not have to guess
         *  at the gateway's local time zone. */
        private val smsTimeFormat =
            java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", java.util.Locale.US).apply {
                timeZone = java.util.TimeZone.getTimeZone("UTC")
            }

        /**
         * Ask the running gateway to forward whatever SMS are queued.
         *
         * Called from the SMS receiver, which has already put the message on
         * disk — so if the service is not up, or is killed on the way, nothing
         * is lost: the queue is flushed again as soon as SIP registers.
         */
        /** A send result or delivery report landed — let the service tell the
         *  server about it. */
        fun reportSmsProgress(context: Context, id: String) {
            val intent = Intent(context, GatewayService::class.java).apply {
                action = ACTION_SMS_REPORT
                putExtra(EXTRA_SMS_ID, id)
            }
            try {
                context.startForegroundService(intent)
            } catch (e: Exception) {
                Log.w(TAG, "Could not wake gateway for SMS report: ${e.message}")
            }
        }

        fun deliverQueuedSms(context: Context) {
            val intent = Intent(context, GatewayService::class.java).apply {
                action = ACTION_SMS_FLUSH
            }
            try {
                context.startForegroundService(intent)
            } catch (e: Exception) {
                Log.w(TAG, "Could not wake gateway for SMS: ${e.message}")
            }
        }

        fun start(context: Context, server: String, port: Int, user: String, pass: String) {
            val intent = Intent(context, GatewayService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_SERVER, server)
                putExtra(EXTRA_PORT, port)
                putExtra(EXTRA_USER, user)
                putExtra(EXTRA_PASS, pass)
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, GatewayService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
