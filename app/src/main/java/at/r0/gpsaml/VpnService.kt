package at.r0.gpsaml

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import org.infradead.libopenconnect.LibOpenConnect
import java.security.MessageDigest
import kotlin.concurrent.thread

/**
 * System-wide VPN backed by the OpenConnect native library (built from
 * openconnect master, OpenSSL backend, JNI). The SAML login is delegated
 * to the default browser; the native engine receives the resulting
 * portal-userauthcookie / prelogin-cookie through its auth-form callback
 * and handles the GlobalProtect portal -> gateway login, CSTP, DTLS
 * renegotiation, and the packet pump itself.
 */
class GpVpnService : VpnService() {

    companion object {
        const val ACTION_STATUS = "at.r0.gpsaml.STATUS"
        const val ACTION_STOP = "at.r0.gpsaml.STOP"
        /** True while a connect attempt is running or the tunnel is up. */
        @Volatile var active = false
        const val EXTRA_PORTAL = "portal"
        const val EXTRA_USERNAME = "username"
        const val EXTRA_PRELOGIN_COOKIE = "prelogin_cookie"
        const val EXTRA_PORTAL_COOKIE = "portal_cookie"
        const val EXTRA_TOKEN = "token"
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "gpsaml"
        private const val FGS_SPECIAL_USE = 0x40000000 // Service.FOREGROUND_SERVICE_TYPE_SPECIAL_USE (1 << 30)
    }

    @Volatile private var running = false
    private var oc: LibOpenConnect? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var connectStartId = 0
    private var tunFd: ParcelFileDescriptor? = null

    // No onBind override: VpnService's own onBind must return its binder
    // for the system to bind the VPN service (prepare()/always-on flows).

    private fun reportStatus(state: String, message: String) {
        android.util.Log.d("gpsaml", "[$state] $message")
        sendBroadcast(Intent(ACTION_STATUS).apply {
            setPackage(packageName)
            putExtra("state", state).putExtra("message", message)
        })
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            try { oc?.cancel() } catch (_: Exception) {}
            // Stop this startId; the connect thread's finally stops
            // connectStartId. Stopping only one leaves the other pending
            // and the service never destroys.
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent == null || running) return START_NOT_STICKY
        connectStartId = startId
        val portal = intent.getStringExtra(EXTRA_PORTAL)?.let { GpProtocol.normalizePortalHost(it) }
            ?: return START_NOT_STICKY
        val username = intent.getStringExtra(EXTRA_USERNAME) ?: return START_NOT_STICKY
        val saml = GpProtocol.SamlAuthData(
            username,
            intent.getStringExtra(EXTRA_PRELOGIN_COOKIE),
            intent.getStringExtra(EXTRA_PORTAL_COOKIE),
            intent.getStringExtra(EXTRA_TOKEN),
        )
        goForeground(buildNotification("Connecting to $portal…"))
        running = true
        active = true
        GpTileService.refreshTile()
        thread(name = "gp-connect", isDaemon = true) { connect(portal, saml) }
        return START_NOT_STICKY
    }

    private fun connect(portal: String, saml: GpProtocol.SamlAuthData) {
        try {
            System.loadLibrary("openconnect")
            val identity = IdentityStore.load(this)
            // Portal getconfig first: the gateway login needs the refreshed
            // portal-userauthcookie it issues (direct gateway login with
            // only the SAML prelogin-cookie is rejected).
            reportStatus("getconfig", "Fetching portal config from $portal")
            val portalConfig = GpHttp.portalGetconfig(portal, identity, saml)
            val oc = object : LibOpenConnect("PAN GlobalProtect") {
                override fun onProcessAuthForm(authForm: LibOpenConnect.AuthForm): Int {
                    reportStatus("auth-form", "id=${authForm.authID} method=${authForm.method} " +
                        "fields=${authForm.opts.joinToString { it.name }} error=${authForm.error}")
                    if (authForm.error != null) {
                        reportStatus("error", "Auth form error: ${authForm.error}")
                        return OC_FORM_RESULT_ERR
                    }
                    for (opt in authForm.opts) {
                        when (opt.name) {
                            "portal-userauthcookie" -> (portalConfig.portalUserauthcookie ?: saml.portalUserauthcookie)?.let { opt.value = it }
                            "portal-prelogonuserauthcookie" -> portalConfig.portalPrelogonuserauthcookie?.let { opt.value = it }
                            "prelogin-cookie" -> saml.preloginCookie?.let { opt.value = it }
                            "user" -> if (opt.value.isNullOrEmpty()) opt.value = saml.username
                            "passwd" -> if (opt.value.isNullOrEmpty()) opt.value = GpProtocol.SAMPASS
                            "token" -> saml.token?.let { opt.value = it }
                        }
                    }
                    reportStatus("auth-form-filled", "fields=${authForm.opts.joinToString { it.name }}")
                    return OC_FORM_RESULT_OK
                }

                override fun onProtectSocket(fd: Int) {
                    if (!protect(fd)) reportStatus("error", "protect($fd) failed")
                }

                override fun onValidatePeerCert(msg: String): Int {
                    // TOFU pinning keyed by the actual peer hostname: the
                    // callback also runs for gateway handshakes, whose
                    // legitimate cert differs from the portal's, so keying
                    // by the portal host would mismatch. Fall back to the
                    // portal host only if getHostname() is empty/null.
                    // First use pins+accepts, a match accepts, and a
                    // mismatch / missing cert rejects (-1). The msg/reason
                    // is logged, never cert data.
                    return try {
                        val peerHost = try { getHostname() } catch (_: Exception) { null }
                            ?.trim()?.takeIf { it.isNotEmpty() } ?: portal
                        val fingerprint = try {
                            getPeerCertHash()?.trim()?.takeIf { it.isNotEmpty() }
                        } catch (_: Exception) { null } ?: run {
                            val der = getPeerCertDER()
                            if (der == null || der.isEmpty()) {
                                reportStatus("cert", "rejecting peer cert: no DER available ($msg)")
                                return -1
                            }
                            MessageDigest.getInstance("SHA-1").digest(der)
                                .joinToString(":") { "%02X".format(it) }
                        }
                        val stored = IdentityStore.getCertFingerprint(this@GpVpnService, peerHost)
                        when {
                            stored == null -> {
                                IdentityStore.storeCertFingerprint(this@GpVpnService, peerHost, fingerprint)
                                reportStatus("cert", "accepting peer cert on first use (pinned)")
                                0
                            }
                            stored == fingerprint -> {
                                reportStatus("cert", "accepting peer cert: fingerprint matches pin")
                                0
                            }
                            else -> {
                                reportStatus("cert", "rejecting peer cert: fingerprint mismatch")
                                -1
                            }
                        }
                    } catch (e: Exception) {
                        reportStatus("cert", "rejecting peer cert: ${e.javaClass.simpleName}")
                        -1
                    }
                }
                override fun onProgress(level: Int, msg: String) {
                    reportStatus("openconnect", msg.trim())
                }
            }
            this.oc = oc
            oc.setLogLevel(LibOpenConnect.PRG_INFO)
            // Optional CA bundle (PEM) at filesDir/ca.pem: when present, TLS
            // verification uses it instead of falling back to TOFU pinning.
            // Push with: adb push ca.pem /data/data/at.r0.gpsaml/files/ca.pem
            java.io.File(filesDir, "ca.pem").takeIf { it.isFile }?.let { ca ->
                oc.setCAFile(ca.absolutePath)
                reportStatus("init", "Using CA bundle ${ca.name}")
            }
            oc.setReportedOS("android")
            oc.setLocalName(identity.computer)
            reportStatus("init", "setProtocol=${oc.setProtocol("gp")}")
            if (oc.parseURL("https://$portal") != 0) {
                reportStatus("error", "Could not parse portal address $portal")
                stopSelf(); return
            }
            // getconfig already ran; the native engine now does gateway
            // prelogin + login with the refreshed portal cookies.
            if (saml.preloginCookie.isNullOrEmpty() && portalConfig.portalUserauthcookie.isNullOrEmpty()) {
                reportStatus("error", "SAML result has no usable cookie")
                stopSelf(); return
            }
            oc.setUrlpath("gateway:prelogin-cookie")
            reportStatus("auth", "Authenticating via gateway:prelogin-cookie")
            val ret = oc.obtainCookie()
            if (ret != 0) {
                reportStatus("error", "obtainCookie() failed ($ret)")
                stopSelf(); return
            }
            reportStatus("cstp", "Opening tunnel")
            if (oc.makeCSTPConnection() != 0) {
                reportStatus("error", "makeCSTPConnection() failed")
                stopSelf(); return
            }
            val ip = oc.getIPInfo()
            val builder = Builder()
                .setSession("GlobalProtect")
                .setMtu(if (ip.MTU < 576) 576 else ip.MTU)
                .setBlocking(false)
            if (ip.addr != null && ip.netmask != null) {
                builder.addAddress(ip.addr, prefixLength(ip.netmask))
            }
            if (ip.netmask6 != null) {
                val parts = ip.netmask6.split("/")
                if (parts.size == 2) builder.addAddress(parts[0], parts[1].toIntOrNull() ?: 64)
            }
            val routes = ip.splitIncludes.ifEmpty { listOf("0.0.0.0/0") }
            for (route in routes) {
                val parts = route.split("/")
                if (parts.size == 2) builder.addRoute(parts[0], parts[1].toIntOrNull() ?: 32)
            }
            for (dns in ip.DNS) {
                try { builder.addDnsServer(dns) } catch (_: Exception) { /* bad DNS entry */ }
            }
            val pfd: ParcelFileDescriptor? = builder.establish()
            if (pfd == null || oc.setupTunFD(pfd.fd) != 0) {
                reportStatus("error", "setupTunFD failed")
                stopSelf(); return
            }
            tunFd = pfd
            oc.setupDTLS(60)
            // Keep the CPU awake so DPD/keepalives keep the tunnel alive
            // through Doze; released in onDestroy.
            wakeLock = getSystemService(PowerManager::class.java).newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK, "gpsaml:vpn").apply {
                setReferenceCounted(false)
                acquire()
            }
            goForeground(buildNotification("Connected to $portal"))
            reportStatus("connected", "Connected (${ip.addr ?: ip.addr6 ?: "unknown"})")
            while (oc.mainloop(300, LibOpenConnect.RECONNECT_INTERVAL_MIN) >= 0) {
                // mainloop returns >= 0 on reconnect; keep pumping.
            }
        } catch (e: Exception) {
            reportStatus("error", e.message ?: e.javaClass.simpleName)
        } finally {
            running = false
            active = false
            GpTileService.refreshTile()
            try { oc?.destroy() } catch (_: Exception) {}
            try { tunFd?.close() } catch (_: Exception) {}
            tunFd = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(connectStartId)
        }
    }

    override fun onDestroy() {
        running = false
        try { oc?.cancel() } catch (_: Exception) {}
        try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Exception) {}
        super.onDestroy()
    }

    /** Promote to foreground with the manifest-declared specialUse type
     *  (API 34+ requires the type explicitly; older APIs use the 2-arg form). */
    private fun goForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // Service.FOREGROUND_SERVICE_TYPE_SPECIAL_USE (1 << 30); the SDK
            // stubs don't expose the constant, so pass the bit value.
            startForeground(NOTIF_ID, notification, FGS_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "GlobalProtect VPN", NotificationManager.IMPORTANCE_LOW))
        }
        // Posted once via startForeground (required by the system). Users
        // may swipe it away on Android 14+; that only hides the indicator,
        // the tunnel keeps running.
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("GlobalProtect")
            .setContentText(text)
            .build()
    }

    private fun prefixLength(netmask: String): Int {
        var bits = 0
        for (part in netmask.split('.')) {
            var v = part.toIntOrNull() ?: return 24
            while (v and 1 != 0) { bits++; v = v ushr 1 }
        }
        return bits
    }
}
