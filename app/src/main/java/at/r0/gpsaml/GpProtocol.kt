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
 * gateway prelogin -> gateway login -> CSTP CONNECT over TLS. The gateway
 * login / CSTP stages are handled by the native engine.
 */
object GpProtocol {

    const val CLIENT_OS = "Linux" // openconnect gpst_os_name(): "android" -> "Linux"
    const val OS_VERSION = "android"
    const val CLIENT_VER = "4100"
    const val CLIENT_GP_VERSION = "6.3.3-619" // gpapi GP_CLIENT_VERSION_LINUX
    const val SAMPASS = "SAMLPASS" // Linux saml_password() in gpapi
    const val USER_AGENT = "PAN GlobalProtect"

    // Compiled once; used by parseSamlForm / htmlTag / unescapeHtml.
    private val FORM_TAG_RE = Regex("<form[^>]*>", RegexOption.IGNORE_CASE)
    private val INPUT_TAG_RE = Regex("<input[^>]*>", RegexOption.IGNORE_CASE)
    private val ATTR_RE = Regex(
        """([A-Za-z_:][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
        RegexOption.IGNORE_CASE,
    )
    private val HTML_TAG_RE = Regex("<([a-zA-Z0-9_-]+)>([^<]*)</\\1>")
    private val NUMERIC_ENTITY_RE = Regex("&#(\\d+);")
    private val GPCALLBACK_RE = Regex("globalprotectcallback:([^\"'\\s]+)")

    // ---------- generic helpers ----------

    fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}" }

    fun decodeFormValue(v: String): String =
        try { URLDecoder.decode(v, "UTF-8") } catch (e: Exception) { v }

    /**
     * Strip an http(s) scheme and trailing slash, then validate: non-empty,
     * contains a dot, and no `/ ? # @` or whitespace. Returns null if invalid.
     */
    fun normalizePortalHost(raw: String): String? {
        var host = raw.trim()
        while (true) {
            val lower = host.lowercase()
            host = when {
                lower.startsWith("https://") -> host.substring("https://".length).trim()
                lower.startsWith("http://") -> host.substring("http://".length).trim()
                else -> break
            }
        }
        host = host.trimEnd('/')
        if (host.isEmpty() || !host.contains('.')) return null
        if (host.any { it.isWhitespace() || it in "/?#@" }) return null
        return host
    }

    fun requirePortalHost(raw: String): String =
        normalizePortalHost(raw) ?: throw IllegalArgumentException("Invalid portal host: $raw")

    private fun parseXml(xml: String): Element {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            // Android's parser lacks some of these features; set best-effort.
            try { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) } catch (_: Exception) {}
            try { setFeature("http://xml.org/sax/features/external-general-entities", false) } catch (_: Exception) {}
            try { setFeature("http://xml.org/sax/features/external-parameter-entities", false) } catch (_: Exception) {}
            // Note: setXIncludeAware/setExpandEntityReferences throw
            // UnsupportedOperationException on Android's parser; leave defaults.
        }
        return factory.newDocumentBuilder().parse(
            xml.byteInputStream(Charsets.UTF_8),
        ).documentElement
    }

    /** Single wrapper around [parseXml] for all callers; see [XmlParseFailure]. */
    private fun parseXmlChecked(xml: String): Element = try {
        parseXml(xml)
    } catch (e: Exception) {
        throw XmlParseFailure(e)
    }

    private class XmlParseFailure(val xmlCause: Exception) : Exception(xmlCause)

    private fun childText(el: Element, name: String): String? {
        val node = el.getElementsByTagName(name).item(0) ?: return null
        return node.textContent?.trim()?.takeIf { it.isNotEmpty() }
    }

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
        object Standard : PreloginResult
        data class Failure(val message: String) : PreloginResult
    }

    fun parsePrelogin(xml: String): PreloginResult {
        val root = try {
            parseXmlChecked(xml)
        } catch (e: XmlParseFailure) {
            val cause = e.xmlCause
            return PreloginResult.Failure("prelogin response is not XML (${cause.javaClass.simpleName}: ${cause.message}) first=${xml.take(120).replace('\n', ' ')}")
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
            return PreloginResult.Standard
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

    private fun attrMap(tag: String): Map<String, String> {
        val attrs = LinkedHashMap<String, String>()
        for (m in ATTR_RE.findAll(tag)) {
            val value = m.groups[2]?.value ?: m.groups[3]?.value ?: m.groups[4]?.value ?: ""
            attrs[m.groups[1]?.value?.lowercase() ?: continue] = value
        }
        return attrs
    }

    fun parseSamlForm(html: String): SamlForm {
        val formTag = FORM_TAG_RE.find(html)
            ?: throw SamlParseException("SAML POST request contains no <form>")
        val action = attrMap(formTag.value)["action"]
            ?: throw SamlParseException("SAML form has no action")
        val fields = LinkedHashMap<String, String>()
        for (input in INPUT_TAG_RE.findAll(html)) {
            val attrs = attrMap(input.value)
            val name = attrs["name"] ?: continue
            fields[name] = unescapeHtml(attrs["value"] ?: "")
        }
        if (fields.isEmpty()) throw SamlParseException("SAML form has no hidden fields")
        return SamlForm(unescapeHtml(action), fields)
    }

    private fun unescapeHtml(s: String): String = s
        .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'")
        .replace(NUMERIC_ENTITY_RE) { m -> m.groups[1]?.value?.toIntOrNull()?.let { it.toChar().toString() } ?: m.value }

    // default-browser: gpclient portal embedded=-10, external (Linux)=4;
    // gateway embedded=0. The external value makes PAN return a
    // globalprotectcallback: landing page instead of a plain comment page.
    fun preloginParams(identity: Identity, externalBrowser: Boolean = false): LinkedHashMap<String, String> = linkedMapOf(
        "tmp" to "tmp",
        "clientVer" to CLIENT_VER,
        "clientos" to CLIENT_OS,
        "os-version" to OS_VERSION,
        "host-id" to identity.hostId,
        "ipv6-support" to "yes",
        "default-browser" to if (externalBrowser) "4" else "-10",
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

    private fun htmlTag(html: String, tag: String): String? =
        HTML_TAG_RE.findAll(html).firstOrNull { it.groups[1]?.value == tag }
            ?.groups?.get(2)?.value?.trim()?.takeIf { it.isNotEmpty() }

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
            val cb = GPCALLBACK_RE.find(html)?.groups?.get(1)?.value
            if (cb != null) try { parseGpcallback("globalprotectcallback:$cb") } catch (_: Exception) { null } else null
        }
    }

    // ---------- portal getconfig ----------

    data class Gateway(val address: String, val name: String, val kind: String, val priority: Int)

    data class PortalConfig(
        val gateways: List<Gateway>, // external first, then internal
        val portalUserauthcookie: String?,
        val portalPrelogonuserauthcookie: String?,
        val cscRequired: Boolean,
    )

    fun parsePortalConfig(xml: String): PortalConfig {
        val root = try {
            parseXmlChecked(xml)
        } catch (e: XmlParseFailure) {
            throw SamlParseException("getconfig response is not XML: ${e.xmlCause.message}")
        }
        val csc = childText(root, "portal-csc-auth-cookie") != null ||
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
            portalUserauthcookie = childText(root, "portal-userauthcookie"),
            portalPrelogonuserauthcookie = childText(root, "portal-prelogonuserauthcookie"),
            cscRequired = csc,
        )
    }

    fun portalGetconfigParams(
        identity: Identity,
        saml: SamlAuthData,
        portalHost: String,
    ): LinkedHashMap<String, String> = linkedMapOf(
        "user" to saml.username,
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
}

data class Identity(val hostId: String, val serialno: String, val computer: String)
