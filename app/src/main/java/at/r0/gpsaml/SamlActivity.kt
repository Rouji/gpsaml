package at.r0.gpsaml

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.webkit.CookieManager
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.ProgressBar
import android.widget.Toast
/**
 * Interactive SAML login in an embedded WebView, mirroring dlenski/gp-saml-gui:
 * the portal's saml-request (POST form to the IdP, or a REDIRECT URL) is
 * loaded, the user authenticates against Keycloak (password + MFA), and the
 * PAN post-auth landing page is recognised by `saml-auth-status` /
 * `saml-username` / `*-cookie` tags (in HTML comments or bare) or by a
 * `globalprotectcallback:` navigation. Headers are not visible from a
 * WebView, so the body is the only carrier we can inspect on Android.
 */
class SamlActivity : Activity() {

    companion object {
        const val EXTRA_PORTAL = "portal"
        const val EXTRA_METHOD = "method"
        const val EXTRA_REQUEST = "request"
        const val EXTRA_TIMEOUT = "timeout"
        const val RESULT_USERNAME = "username"
        const val RESULT_PRELOGIN_COOKIE = "prelogin_cookie"
        const val RESULT_PORTAL_COOKIE = "portal_cookie"
        const val RESULT_TOKEN = "token"
    }

    private lateinit var webView: WebView
    private lateinit var progress: ProgressBar
    private var finished = false
    private val handler = Handler(Looper.getMainLooper())
    private var timeoutRunnable: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_saml)

        val portal = intent.getStringExtra(EXTRA_PORTAL)
        val method = intent.getStringExtra(EXTRA_METHOD)
        val request = intent.getStringExtra(EXTRA_REQUEST)
        if (portal == null || method == null || request == null) {
            finishWithError("missing SAML intent extras")
            return
        }
        val timeout = intent.getIntExtra(EXTRA_TIMEOUT, 600)

        webView = findViewById<WebView>(R.id.webview)
        progress = findViewById<ProgressBar>(R.id.progress)
        findViewById<Button>(R.id.cancel).setOnClickListener { setResult(Activity.RESULT_CANCELED); finish() }

        CookieManager.getInstance().apply {
            setAcceptCookie(true)
            setAcceptThirdPartyCookies(webView, true)
        }
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            setSupportZoom(false)
            setAllowFileAccess(false)
            setAllowContentAccess(false)
            cacheMode = WebSettings.LOAD_NO_CACHE
            // Browser UA on purpose: Keycloak/MFA pages expect a browser,
            // the PAN ACS result page is UA-agnostic.
            userAgentString = WebSettings.getDefaultUserAgent(this@SamlActivity)
        }
        // Passkeys do not work in an embedded WebView for this RP (no Digital
        // Asset Links association, and FOR_BROWSER needs a signature-level
        // permission). The default-browser flow is the passkey path.
        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                progress.visibility = if (newProgress < 100) View.VISIBLE else View.GONE
            }
        }
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
                val callback = when {
                    url.startsWith("globalprotectcallback:", ignoreCase = true) -> url
                    url.startsWith("https://applink.gpcloudservice.com/globalprotectcallback/", ignoreCase = true) ->
                        "globalprotectcallback:" + url.substringAfter("globalprotectcallback/", "")
                    else -> null
                }
                if (callback != null) {
                    try {
                        succeed(GpProtocol.parseGpcallback(callback))
                    } catch (e: Exception) {
                        finishWithError("SAML callback rejected: ${e.message}")
                    }
                    return true
                }
                // Block non-HTTPS navigation except the callback scheme.
                return !url.startsWith("https://", ignoreCase = true)
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (finished) return
                view.evaluateJavascript("document.documentElement.outerHTML") { jsValue ->
                    if (finished || jsValue == null) return@evaluateJavascript
                    val html = jsValue.trim().removeSurrounding("\"")
                        .replace("\\n", "\n").replace("\\\"", "\"")
                    try {
                        val result = GpProtocol.extractSamlResult(html)
                        if (result != null) succeed(result)
                    } catch (e: GpProtocol.SamlParseException) {
                        finishWithError(e.message ?: "SAML authentication failed")
                    }
                }
            }

            override fun onReceivedSslError(view: WebView, handler: android.webkit.SslErrorHandler, error: android.net.http.SslError) {
                handler.cancel()
                finishWithError("TLS error for ${error.url}: ${error.primaryError}")
            }

            override fun onReceivedError(view: WebView, request: android.webkit.WebResourceRequest, error: android.webkit.WebResourceError) {
                if (request.isForMainFrame) {
                    finishWithError("Failed to load ${request.url}: ${error.description}")
                }
            }
        }

        if (method == "POST") {
            webView.loadDataWithBaseURL("https://$portal/", request, "text/html", "utf-8", null)
        } else {
            webView.loadUrl(request)
        }

        timeoutRunnable = Runnable { if (!finished) finishWithError("SAML login timed out (${timeout}s)") }
        handler.postDelayed(timeoutRunnable!!, timeout * 1000L)
    }

    private fun succeed(data: GpProtocol.SamlAuthData) {
        if (finished) return
        finished = true
        timeoutRunnable?.let { handler.removeCallbacks(it) }
        setResult(Activity.RESULT_OK, Intent().apply {
            putExtra(RESULT_USERNAME, data.username)
            data.preloginCookie?.let { putExtra(RESULT_PRELOGIN_COOKIE, it) }
            data.portalUserauthcookie?.let { putExtra(RESULT_PORTAL_COOKIE, it) }
            data.token?.let { putExtra(RESULT_TOKEN, it) }
        })
        finish()
    }

    private fun finishWithError(message: String) {
        if (finished) return
        finished = true
        timeoutRunnable?.let { handler.removeCallbacks(it) }
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        setResult(Activity.RESULT_CANCELED, Intent().putExtra("error", message))
        finish()
    }

    override fun onDestroy() {
        super.onDestroy()
        timeoutRunnable?.let { handler.removeCallbacks(it) }
        if (::webView.isInitialized) {
            try {
                CookieManager.getInstance().removeAllCookies(null)
                CookieManager.getInstance().flush()
            } catch (_: Exception) {}
            try {
                webView.clearCache(true)
                webView.clearHistory()
                webView.destroy()
            } catch (_: Exception) {}
        }
    }
}
