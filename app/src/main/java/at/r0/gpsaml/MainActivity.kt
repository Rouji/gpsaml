package at.r0.gpsaml

import android.app.Activity
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import kotlin.concurrent.thread

class MainActivity : Activity() {

    private lateinit var portalField: EditText
    private lateinit var statusView: TextView
    private lateinit var useBrowser: CheckBox
    private var pendingSaml: Intent? = null
    private var pendingNotificationVpn: Intent? = null

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == GpVpnService.ACTION_STATUS) {
                setStatus("${intent.getStringExtra("state") ?: ""}: ${intent.getStringExtra("message") ?: ""}")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        portalField = findViewById(R.id.portal)
        getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_LAST_PORTAL, null)
            ?.takeIf { it.isNotBlank() }?.let { portalField.setText(it) }
        statusView = findViewById(R.id.status)
        // No auto-connect here: the Quick Settings tile starts its own
        // headless flow and never launches this activity.
        useBrowser = findViewById(R.id.use_browser)
        findViewById<Button>(R.id.connect).setOnClickListener { onConnect() }
        findViewById<Button>(R.id.disconnect).setOnClickListener {
            startService(Intent(this, GpVpnService::class.java).apply { action = GpVpnService.ACTION_STOP })
            setStatus("stopped", "VPN stopped")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(statusReceiver, IntentFilter(GpVpnService.ACTION_STATUS),
                Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(statusReceiver, IntentFilter(GpVpnService.ACTION_STATUS))
        }
    }

    override fun onDestroy() {
        unregisterReceiver(statusReceiver)
        super.onDestroy()
    }

    private fun setStatus(state: String, message: String) {
        statusView.text = "[$state] $message"
    }

    private fun setStatus(text: String) {
        statusView.text = text
    }

    private fun onConnect() {
        val portal = GpProtocol.normalizePortalHost(portalField.text.toString())
        if (portal == null) {
            Toast.makeText(this, "Enter a portal host, e.g. vpn.example.com", Toast.LENGTH_LONG).show()
            return
        }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_LAST_PORTAL, portal).apply()
        setStatus("prelogin", "Asking $portal for SAML prelogin…")
        thread(name = "gp-prelogin", isDaemon = true) {
            try {
                when (val result = GpHttp.portalPrelogin(portal, IdentityStore.load(this), useBrowser.isChecked)) {
                    is GpProtocol.PreloginResult.Saml -> runOnUiThread {
                        if (useBrowser.isChecked) {
                            try {
                                SamlSession.begin(portal)
                                setStatus("browser", "Login opened in your default browser (passkeys supported)…")
                                ExternalSaml.launch(this@MainActivity, result.saml)
                            } catch (e: Exception) {
                                setStatus("error", "Could not launch browser login: ${e.message}")
                            }
                        } else {
                            startActivityForResult(Intent(this@MainActivity, SamlActivity::class.java).apply {
                                putExtra(SamlActivity.EXTRA_PORTAL, portal)
                                putExtra(SamlActivity.EXTRA_METHOD, result.saml.method)
                                putExtra(SamlActivity.EXTRA_REQUEST, result.saml.request)
                                putExtra(SamlActivity.EXTRA_TIMEOUT, result.saml.timeoutSeconds)
                            }, REQ_SAML)
                        }
                    }
                    is GpProtocol.PreloginResult.Standard -> runOnUiThread {
                        setStatus("error", "Portal does not offer SAML authentication")
                    }
                    is GpProtocol.PreloginResult.Failure -> runOnUiThread {
                        setStatus("error", result.message)
                    }
                }
            } catch (e: Exception) {
                runOnUiThread { setStatus("error", e.message ?: e.javaClass.simpleName) }
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PREPARE) {
            if (resultCode == Activity.RESULT_OK && pendingSaml != null) launchVpnService(pendingSaml!!)
            pendingSaml = null
            return
        }
        if (requestCode != REQ_SAML) return
        if (resultCode != Activity.RESULT_OK || data == null) {
            setStatus("cancelled", data?.getStringExtra("error") ?: "SAML login cancelled")
            return
        }
        // SamlActivity (non-exported) may keep its extras path.
        val username = data.getStringExtra(SamlActivity.RESULT_USERNAME) ?: return
        val portal = data.getStringExtra(SamlActivity.EXTRA_PORTAL)
            ?: GpProtocol.normalizePortalHost(portalField.text.toString()) ?: return
        startVpnFromSaml(
            portal,
            GpProtocol.SamlAuthData(
                username,
                data.getStringExtra(SamlActivity.RESULT_PRELOGIN_COOKIE),
                data.getStringExtra(SamlActivity.RESULT_PORTAL_COOKIE),
                data.getStringExtra(SamlActivity.RESULT_TOKEN),
            ),
        )
    }

    /** Return from the default browser via globalprotectcallback: (singleTop).
     *  Credential Intent extras are never trusted here; the result is read
     *  (and cleared) from the single-use [SamlSession] instead. The SAML
     *  request is server-generated and opaque, so nothing can bind the
     *  callback to the user's session via RelayState: instead, connecting
     *  requires the user's explicit confirmation in [confirmSamlResult]. */
    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent == null) return
        setIntent(intent)
        val consumed = SamlSession.consumeResult() ?: return
        confirmSamlResult(consumed)
    }

    /** Ask before starting the VPN from a callback-path SAML result. The
     *  result is already single-use-consumed, so Cancel simply discards it
     *  and shows status; only explicit Connect starts [GpVpnService]. */
    private fun confirmSamlResult(consumed: SamlSession.PendingResult) {
        val normalized = GpProtocol.normalizePortalHost(consumed.portal)
        if (normalized == null) {
            setStatus("error", "SAML login discarded: invalid portal host")
            return
        }
        if (isFinishing) return
        AlertDialog.Builder(this)
            .setTitle("Connect to VPN?")
            .setMessage("Portal: $normalized\nUsername: ${consumed.data.username}\n\nConnect now?")
            .setCancelable(false)
            .setPositiveButton("Connect") { _, _ ->
                startVpnFromSaml(normalized, consumed.data)
            }
            .setNegativeButton("Cancel") { _, _ ->
                setStatus("cancelled", "SAML login discarded (not connected)")
            }
            .setOnCancelListener {
                setStatus("cancelled", "SAML login discarded (not connected)")
            }
            .show()
    }

    private fun startVpnFromSaml(portal: String, saml: GpProtocol.SamlAuthData) {
        val normalized = GpProtocol.normalizePortalHost(portal)
        if (normalized == null) {
            setStatus("error", "Invalid portal host")
            return
        }
        val intent = Intent(this, GpVpnService::class.java).apply {
            putExtra(GpVpnService.EXTRA_PORTAL, normalized)
            putExtra(GpVpnService.EXTRA_USERNAME, saml.username)
            saml.preloginCookie?.let { putExtra(GpVpnService.EXTRA_PRELOGIN_COOKIE, it) }
            saml.portalUserauthcookie?.let { putExtra(GpVpnService.EXTRA_PORTAL_COOKIE, it) }
            saml.token?.let { putExtra(GpVpnService.EXTRA_TOKEN, it) }
        }
        val permission = VpnService.prepare(this)
        if (permission != null) {
            pendingSaml = intent
            startActivityForResult(permission, REQ_VPN_PREPARE)
        } else {
            launchVpnService(intent)
        }
    }

    private fun launchVpnService(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED
        ) {
            pendingNotificationVpn = intent
            requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), REQ_NOTIFICATIONS)
            return
        }
        startVpnServiceNow(intent)
    }

    private fun startVpnServiceNow(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent)
        else startService(intent)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATIONS) {
            // Start the VPN regardless: a denied notification permission
            // only suppresses the notification, not the tunnel.
            val pending = pendingNotificationVpn
            pendingNotificationVpn = null
            pending?.let { startVpnServiceNow(it) }
        }
    }

    companion object {
        // Read by GpTileService for its headless flow.
        const val PREFS = "gpsaml"
        const val KEY_LAST_PORTAL = "last-portal"
        private const val REQ_SAML = 1
        private const val REQ_VPN_PREPARE = 2
        private const val REQ_NOTIFICATIONS = 3
    }
}
