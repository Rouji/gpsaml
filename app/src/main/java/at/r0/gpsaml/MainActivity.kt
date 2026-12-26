package at.r0.gpsaml

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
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
        statusView = findViewById(R.id.status)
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
        val portal = portalField.text.toString().trim().removePrefix("https://").removePrefix("http://")
            .trimEnd('/')
        if (portal.isEmpty()) {
            Toast.makeText(this, "Enter a portal host, e.g. vpn.example.com", Toast.LENGTH_LONG).show()
            return
        }
        setStatus("prelogin", "Asking $portal for SAML prelogin…")
        thread(name = "gp-prelogin", isDaemon = true) {
            try {
                when (val result = GpHttp().portalPrelogin(portal, IdentityStore.load(this), useBrowser.isChecked)) {
                    is GpProtocol.PreloginResult.Saml -> runOnUiThread {
                        if (useBrowser.isChecked) {
                            try {
                                SamlSession.portal = portal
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
        startVpnFromSaml(data)
    }

    /** Return from the default browser via globalprotectcallback: (singleTop). */
    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        android.util.Log.d("gpsaml", "MainActivity.onNewIntent extras=${intent?.extras?.keySet()}")
        if (intent != null && intent.hasExtra(SamlActivity.RESULT_USERNAME)) {
            setIntent(intent)
            startVpnFromSaml(intent)
        }
    }

    private fun startVpnFromSaml(data: Intent) {
        val username = data.getStringExtra(SamlActivity.RESULT_USERNAME) ?: return
        val portal = data.getStringExtra(SamlActivity.EXTRA_PORTAL)
            ?: portalField.text.toString().trim().removePrefix("https://").trimEnd('/')
        val intent = Intent(this, GpVpnService::class.java).apply {
            putExtra(GpVpnService.EXTRA_PORTAL, portal)
            putExtra(GpVpnService.EXTRA_USERNAME, username)
            data.getStringExtra(SamlActivity.RESULT_PRELOGIN_COOKIE)?.let { putExtra(GpVpnService.EXTRA_PRELOGIN_COOKIE, it) }
            data.getStringExtra(SamlActivity.RESULT_PORTAL_COOKIE)?.let { putExtra(GpVpnService.EXTRA_PORTAL_COOKIE, it) }
            data.getStringExtra(SamlActivity.RESULT_TOKEN)?.let { putExtra(GpVpnService.EXTRA_TOKEN, it) }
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent)
        else startService(intent)
    }

    companion object {
        private const val REQ_SAML = 1
        private const val REQ_VPN_PREPARE = 2
    }
}
