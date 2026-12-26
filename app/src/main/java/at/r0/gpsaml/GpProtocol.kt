package at.r0.gpsaml

import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Base64
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element
import org.w3c.dom.Node

/**
 * GlobalProtect (PAN) wire-format parsing, ported from the reference
 * implementations: openconnect's auth-globalprotect.c / cstp.c and
 * yuezk/GlobalProtect-openconnect's gpapi (auth.rs, portal/config.rs,
 * params builders). No Android dependencies, so this is unit-testable on the JVM.
 *
 * Flow: portal prelogin (SAML) -> WebView SAML -> portal getconfig ->
 * gateway prelogin -> gateway login -> CSTP CONNECT over TLS.
 */
object GpProtocol {

    const val CLIENT_OS = "Linux" // openconnect gpst_os_name(): "android" -> "Linux"
    const val OS_VERSION = "android"
    const val CLIENT_VER = "4100"
    const val CLIENT_GP_VERSION = "6.3.3-619" // gpapi GP_CLIENT_VERSION_LINUX
    const val SAMPASS = "SAMLPASS" // Linux saml_password() in gpapi
    const val USER_AGENT = "PAN GlobalProtect"

    // ---------- generic helpers ----------

    fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}" }

    fun decodeFormValue(v: String): String =
        try { URLDecoder.decode(v, "UTF-8") } catch (e: Exception) { v }

    private fun parseXml(xml: String): Element {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            // Android's parser lacks some of these features; set best-effort.
            try { setFeature("http://xml.org/sax/features/external-general-entities", false) } catch (_: Exception) {}
            try { setFeature("http://xml.org/sax/features/external-parameter-entities", false) } catch (_: Exception) {}
            // Note: setXIncludeAware/setExpandEntityReferences throw
            // UnsupportedOperationException on Android's parser; leave defaults.
        }
        return factory.newDocumentBuilder().parse(
            xml.byteInputStream(Charsets.UTF_8).also { /* stream kept open for parse below */ },
        ).documentElement
    }

    private fun childText(el: Element, name: String): String? {
        val node = el.getElementsByTagName(name).item(0) ?: return null
        return node.textContent?.trim()?.takeIf { it.isNotEmpty() }
    }

    private fun descendantText(el: Element, name: String): String? = childText(el, name)

    private fun Element.directChildren(name: String): List<Element> {
        val out = mutableListOf<Element>()
        val nodes = childNodes
        for (i in 0 until nodes.length) {
            val n = nodes.item(i)
            if (n.nodeType == Node.ELEMENT_NODE && n.nodeName == name) out += n as Element
        }
        return out
    }

    // ---------- prelogin ----------

    data class SamlPrelogin(
        val method: String, // POST | REDIRECT
        val request: String, // decoded: HTML form (POST) or URL (REDIRECT)
        val timeoutSeconds: Int = 600,
    )

    sealed interface PreloginResult {
        data class Saml(val saml: SamlPrelogin) : PreloginResult
        data class Standard(val authMessage: String?) : PreloginResult
        data class Failure(val message: String) : PreloginResult
    }

    fun parsePrelogin(xml: String): PreloginResult {
        val root = try { parseXml(xml) } catch (e: Exception) {
            return PreloginResult.Failure("prelogin response is not XML (${e.javaClass.simpleName}: ${e.message}) first=${xml.take(120).replace('\n', ' ')}")
        }
        if (root.tagName != "prelogin-response") {
            return PreloginResult.Failure("not a prelogin-response (got <${root.tagName}>)")
        }
        if (childText(root, "status") != "Success") {
            return PreloginResult.Failure("prelogin status=${childText(root, "status") ?: "?"} msg=${childText(root, "msg") ?: ""}")
        }
        val method = childText(root, "saml-auth-method")
        val encoded = childText(root, "saml-request")
        if (method == null || encoded == null) {
            return PreloginResult.Standard(childText(root, "authentication-message"))
        }
        val decoded = try {
            String(Base64.getDecoder().decode(encoded), Charsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            return PreloginResult.Failure("saml-request is not base64: ${e.message}")
        }
        if (method != "POST" && method != "REDIRECT") {
            return PreloginResult.Failure("unknown saml-auth-method=$method")
        }
        val timeout = childText(root, "saml-request-timeout")?.toIntOrNull() ?: 600
        return PreloginResult.Saml(SamlPrelogin(method, decoded, timeout))
    }

    /** First form in a decoded POST saml-request, with its hidden fields. */
    data class SamlForm(val action: String, val fields: LinkedHashMap<String, String>)

    fun parseSamlForm(html: String): SamlForm {
        val formTag = Regex("<form[^>]*>", RegexOption.IGNORE_CASE).find(html)
            ?: throw SamlParseException("SAML POST request contains no <form>")
        val action = Regex("action\\s*=\\s*\"([^\"]*)\"|action\\s*=\\s*'([^']*)'",
            RegexOption.IGNORE_CASE).find(formTag.value)?.let { it.groups[1]?.value ?: it.groups[2]?.value }
            ?: throw SamlParseException("SAML form has no action")
        val fields = LinkedHashMap<String, String>()
        for (input in Regex("<input[^>]*>", RegexOption.IGNORE_CASE).findAll(html)) {
            fun attr(name: String): String? = Regex("$name\\s*=\\s*\"([^\"]*)\"|$name\\s*=\\s*'([^']*)'",
                RegexOption.IGNORE_CASE).find(input.value)?.let { it.groups[1]?.value ?: it.groups[2]?.value }
            val name = attr("name") ?: continue
            fields[name] = unescapeHtml(attr("value") ?: "")
        }
        if (fields.isEmpty()) throw SamlParseException("SAML form has no hidden fields")
        return SamlForm(unescapeHtml(action), fields)
    }

    private fun unescapeHtml(s: String): String = s
        .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'")
        .replace(Regex("&#(\\d+);")) { m -> m.groups[1]?.value?.toIntOrNull()?.let { it.toChar().toString() } ?: m.value }

    // default-browser: gpclient portal embedded=-10, external (Linux)=4;
    // gateway embedded=0. The external value makes PAN return a
    // globalprotectcallback: landing page instead of a plain comment page.
    fun preloginParams(identity: Identity, externalBrowser: Boolean = false, gateway: Boolean = false): LinkedHashMap<String, String> = linkedMapOf(
        "tmp" to "tmp",
        "clientVer" to CLIENT_VER,
        "clientos" to CLIENT_OS,
        "os-version" to OS_VERSION,
        "host-id" to identity.hostId,
        "ipv6-support" to "yes",
        "default-browser" to when {
            gateway -> "0"
            externalBrowser -> "4"
            else -> "-10"
        },
        "cas-support" to "yes",
        "kerberos-support" to "yes",
        "data" to "eyJjYXNfZW1iZWRkZWRfYnJvd3NlciI6InllcyJ9",
    )

    // ---------- SAML completion ----------

    data class SamlAuthData(
        val username: String,
        val preloginCookie: String? = null,
        val portalUserauthcookie: String? = null,
        val token: String? = null,
    )

    class SamlParseException(message: String) : Exception(message)

    private val tagRe = Regex("<([a-zA-Z0-9_-]+)>([^<]*)</\\1>")

    private fun htmlTag(html: String, tag: String): String? =
        Regex("<$tag>([^<]*)</$tag>").find(html)?.groups?.get(1)?.value?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * Parses the PAN post-SAML landing page. gp-saml-gui looks for these tags
     * in HTML comments; gpclient also accepts them bare in the body and via
     * `globalprotectcallback:`. Accept all three carriers.
     */
    fun parseSamlHtml(html: String): SamlAuthData {
        val status = htmlTag(html, "saml-auth-status")
        if (status != null && status != "1") {
            throw SamlParseException("SAML authentication failed (saml-auth-status=$status)")
        }
        val username = htmlTag(html, "saml-username") ?: htmlTag(html, "un")
        val prelogin = htmlTag(html, "prelogin-cookie")
        val portalCookie = htmlTag(html, "portal-userauthcookie")
        if (username.isNullOrEmpty() || ((prelogin?.length ?: 0) <= 5 && (portalCookie?.length ?: 0) <= 5)) {
            throw SamlParseException("page has no complete SAML result (username=$username, prelogin=${prelogin?.length ?: 0}, portal=${portalCookie?.length ?: 0})")
        }
        return SamlAuthData(username, prelogin, portalCookie)
    }

    /** Parses a `globalprotectcallback:` URL (base64 HTML, or CAS query string). */
    fun parseGpcallback(raw: String): SamlAuthData {
        val data = raw.removePrefix("globalprotectcallback:").removePrefix("/").trim()
        if (data.startsWith("cas-as")) {
            val decoded = decodeFormValue(data)
            val fields = decoded.split('&').mapNotNull {
                val i = it.indexOf('='); if (i > 0) it.substring(0, i) to decodeFormValue(it.substring(i + 1)) else null
            }.toMap()
            val un = fields["un"] ?: throw SamlParseException("gpcallback CAS without un=")
            return SamlAuthData(un, token = fields["token"])
        }
        val html = try { String(Base64.getDecoder().decode(data), Charsets.UTF_8) }
            catch (e: IllegalArgumentException) { throw SamlParseException("gpcallback is not base64") }
        return parseSamlHtml(html)
    }

    /** First SAML result found in [html], or null if the page is still a login page. */
    fun extractSamlResult(html: String): SamlAuthData? {
        return try { parseSamlHtml(html) } catch (e: SamlParseException) {
            // Not a result page (or a failed one): only surface failures that
            // carry an explicit status, otherwise keep waiting.
            if (htmlTag(html, "saml-auth-status") != null) throw e
            val cb = Regex("globalprotectcallback:([^\"'\\s]+)").find(html)?.groups?.get(1)?.value
            if (cb != null) try { parseGpcallback("globalprotectcallback:$cb") } catch (_: Exception) { null } else null
        }
    }

    // ---------- portal getconfig ----------

    data class Gateway(val address: String, val name: String, val kind: String, val priority: Int)

    data class PortalConfig(
        val gateways: List<Gateway>, // external first, then internal
        val portalUserauthcookie: String?,
        val portalPrelogonuserauthcookie: String?,
        val version: String?,
        val cscRequired: Boolean,
    )

    fun parsePortalConfig(xml: String): PortalConfig {
        val root = try { parseXml(xml) } catch (e: Exception) {
            throw SamlParseException("getconfig response is not XML: ${e.message}")
        }
        val csc = descendantText(root, "portal-csc-auth-cookie") != null ||
            root.getElementsByTagName("custom-checks").length > 0
        val gateways = mutableListOf<Gateway>()
        val gwEl = root.getElementsByTagName("gateways").item(0) as? Element
        if (gwEl != null) {
            for ((kind, tag) in listOf("external" to "external", "internal" to "internal")) {
                val kindEl = gwEl.getElementsByTagName(tag).item(0) as? Element ?: continue
                val listEl = kindEl.getElementsByTagName("list").item(0) as? Element ?: continue
                for (entry in listEl.directChildren("entry")) {
                    val addr = entry.getAttribute("name")?.takeIf { it.isNotEmpty() } ?: continue
                    gateways += Gateway(
                        address = addr,
                        name = childText(entry, "description") ?: addr,
                        kind = kind,
                        priority = entry.getAttribute("priority")?.toIntOrNull() ?: Int.MAX_VALUE,
                    )
                }
            }
        }
        return PortalConfig(
            gateways = gateways.sortedWith(compareBy({ it.kind != "external" }, { it.priority })),
            portalUserauthcookie = descendantText(root, "portal-userauthcookie"),
            portalPrelogonuserauthcookie = descendantText(root, "portal-prelogonuserauthcookie"),
            version = descendantText(root, "version"),
            cscRequired = csc,
        )
    }

    fun portalGetconfigParams(
        identity: Identity,
        username: String,
        saml: SamlAuthData,
        portalHost: String,
    ): LinkedHashMap<String, String> = linkedMapOf(
        "user" to username,
        "passwd" to SAMPASS,
        "prelogin-cookie" to (saml.preloginCookie ?: ""),
        "portal-userauthcookie" to (saml.portalUserauthcookie ?: "empty"),
        "portal-prelogonuserauthcookie" to "empty",
        "token" to (saml.token ?: ""),
        "inputStr" to "",
        "ok" to "Login",
        "clientVer" to CLIENT_VER,
        "clientos" to CLIENT_OS,
        "clientgpversion" to CLIENT_GP_VERSION,
        "computer" to identity.computer,
        "os-version" to OS_VERSION,
        "host-id" to identity.hostId,
        "ipv6-support" to "yes",
        "serialno" to identity.serialno,
        "csc-digest" to "",
        "config-digest" to "",
        "csc-support" to "no",
        "host" to portalHost,
        "swg-auth-token" to "0",
        "swg-nonce" to "0",
    )

    // ---------- gateway login ----------

    data class GatewaySession(val cookie: String, val authcookie: String, val user: String, val domain: String?)

    // Argument table from openconnect auth-globalprotect.c gp_login_args[].
    private val loginArgs = listOf(
        null, "authcookie", "persistent-cookie", "portal", "user", "authentication-source",
        "configuration", "domain", null, null, null, null, "connection-type",
        "password-expiration-days", "clientVer", "preferred-ip", "portal-userauthcookie",
        "portal-prelogonuserauthcookie", null, "usually-equals-4", "usually-equals-unknown",
    )
    private val loginSave = setOf("authcookie", "portal", "user", "domain", "preferred-ip")

    fun parseGatewayLogin(xml: String, computer: String): GatewaySession {
        val root = try { parseXml(xml) } catch (e: Exception) {
            throw SamlParseException("gateway login response is not XML: ${e.message}")
        }
        if (root.tagName != "jnlp") throw SamlParseException("gateway login: expected <jnlp>, got <${root.tagName}>")
        val desc = root.getElementsByTagName("application-desc").item(0) as? Element
            ?: throw SamlParseException("gateway login: no <application-desc>")
        val args = desc.directChildren("argument").map { it.textContent?.trim() ?: "" }
        val byName = mutableMapOf<String, String>()
        args.forEachIndexed { i, value ->
            val name = loginArgs.getOrNull(i) ?: return@forEachIndexed
            if (value.isNotEmpty() && value != "(null)" && value != "-1") byName[name] = value
        }
        val authcookie = byName["authcookie"] ?: throw SamlParseException("gateway login: missing authcookie")
        val user = byName["user"] ?: throw SamlParseException("gateway login: missing user")
        if (byName["connection-type"] != "tunnel") {
            throw SamlParseException("gateway login: connection-type=${byName["connection-type"] ?: "missing"} (expected tunnel)")
        }
        if (byName["clientVer"] != CLIENT_VER) {
            throw SamlParseException("gateway login: clientVer=${byName["clientVer"] ?: "missing"}")
        }
        val cookie = buildString {
            for ((i, value) in args.withIndex()) {
                val name = loginArgs.getOrNull(i) ?: continue
                if (name in loginSave && value.isNotEmpty() && value != "(null)" && value != "-1") {
                    append("${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}&")
                }
            }
            append("computer=${URLEncoder.encode(computer, "UTF-8")}")
        }
        return GatewaySession(cookie, authcookie, user, byName["domain"])
    }

    fun gatewayLoginParams(
        identity: Identity,
        username: String,
        saml: SamlAuthData,
        portalCookies: PortalConfig,
        gateway: Gateway,
    ): LinkedHashMap<String, String> = linkedMapOf(
        "user" to username,
        "passwd" to SAMPASS,
        "prelogin-cookie" to (saml.preloginCookie ?: ""),
        "portal-userauthcookie" to (portalCookies.portalUserauthcookie ?: saml.portalUserauthcookie ?: "empty"),
        "portal-prelogonuserauthcookie" to (portalCookies.portalPrelogonuserauthcookie ?: "empty"),
        "token" to (saml.token ?: ""),
        "prot" to "https:",
        "jnlpReady" to "jnlpReady",
        "ok" to "Login",
        "direct" to "yes",
        "ipv6-support" to "yes",
        "clientVer" to CLIENT_VER,
        "clientos" to CLIENT_OS,
        "computer" to identity.computer,
        "inputStr" to "",
        "server" to gateway.address,
        "host-id" to identity.hostId,
        "serialno" to identity.serialno,
        "preferred-ip" to "",
        "preferred-ipv6" to "",
        "clientgpversion" to CLIENT_GP_VERSION,
        "host" to gateway.address,
        "gw" to gateway.address,
        "gateway-name" to gateway.address,
        "internal" to if (gateway.kind == "internal") "yes" else "no",
        "selection-type" to "auto",
        "client-ipv6" to "",
    )

    // ---------- CSTP CONNECT response ----------

    data class CstpConfig(
        val address: String? = null,
        val netmask: String? = null,
        val address6: String? = null,
        val netmask6: String? = null,
        val dns: List<String> = emptyList(),
        val splitInclude: List<String> = emptyList(),
        val splitExclude: List<String> = emptyList(),
        val mtu: Int? = null,
        val keepalive: Int = 20,
        val dpd: Int = 0,
        val contentEncoding: String? = null, // null | deflate | lzs | oc-lz4
    ) {
        val hasAddress: Boolean get() = address != null || address6 != null
    }

    fun parseCstpHeaders(headers: List<Pair<String, String>>): CstpConfig {
        var cfg = CstpConfig()
        val dns = mutableListOf<String>()
        val inc = mutableListOf<String>()
        val exc = mutableListOf<String>()
        for ((name, value) in headers) {
            val v = value.trim()
            when (name.lowercase()) {
                "x-cstp-address" -> if (v.contains(':')) cfg = cfg.copy(address6 = v) else cfg = cfg.copy(address = v)
                "x-cstp-address-ip6" -> cfg = cfg.copy(netmask6 = v)
                "x-cstp-netmask" -> if (v.contains(':')) cfg = cfg.copy(netmask6 = v) else cfg = cfg.copy(netmask = v)
                "x-cstp-dns", "x-cstp-dns-ip6" -> if (v !in dns) dns += v
                "x-cstp-split-include", "x-cstp-split-include-ip6" -> inc += v
                "x-cstp-split-exclude", "x-cstp-split-exclude-ip6" -> exc += v
                "x-cstp-mtu" -> v.toIntOrNull()?.let { cfg = cfg.copy(mtu = it) }
                "x-cstp-keepalive" -> v.toIntOrNull()?.let { cfg = cfg.copy(keepalive = it) }
                "x-cstp-dpd" -> v.toIntOrNull()?.let { cfg = cfg.copy(dpd = it) }
                "x-cstp-content-encoding" -> cfg = cfg.copy(contentEncoding = v)
            }
        }
        return cfg.copy(dns = dns, splitInclude = inc, splitExclude = exc)
    }
}

data class Identity(val hostId: String, val serialno: String, val computer: String)
