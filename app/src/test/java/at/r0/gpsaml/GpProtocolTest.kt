package at.r0.gpsaml

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

class GpProtocolTest {

    private val identity = Identity("host-1", "SERIAL1", "Android-Pixel")

    @Test fun prelogin_parsesSamlPost() {
        val html = """<html><body><form method="POST" action="https://auth.example/realms/all/protocol/saml"></form></body></html>"""
        val xml = "<prelogin-response><status>Success</status><saml-auth-method>POST</saml-auth-method>" +
            "<saml-request>${Base64.getEncoder().encodeToString(html.toByteArray())}</saml-request></prelogin-response>"
        val r = GpProtocol.parsePrelogin(xml)
        assertTrue(r is GpProtocol.PreloginResult.Saml)
        val saml = (r as GpProtocol.PreloginResult.Saml).saml
        assertEquals("POST", saml.method)
        assertTrue(saml.request.contains("auth.example"))
    }

    @Test fun samlForm_parsesHiddenFields() {
        val html = """<html><body><form id="myform" method="POST" action="https://auth.example/realms/all/protocol/saml">
<input type="hidden" name="SAMLRequest" value="PHN3YW1s...&amp;more" />
<input type="hidden" name="RelayState" value="01ABC" /></form></body></html>"""
        val form = GpProtocol.parseSamlForm(html)
        assertEquals("https://auth.example/realms/all/protocol/saml", form.action)
        assertEquals("PHN3YW1s...&more", form.fields["SAMLRequest"])
        assertEquals("01ABC", form.fields["RelayState"])
    }

    @Test fun prelogin_standardWhenNoSaml() {
        val r = GpProtocol.parsePrelogin(
            "<prelogin-response><status>Success</status><authentication-message>Enter credentials</authentication-message></prelogin-response>")
        assertTrue(r is GpProtocol.PreloginResult.Standard)
    }

    @Test fun samlHtml_inComment() {
        val html = """<html><!-- <saml-auth-status>1</saml-auth-status><saml-username>alice@example.com</saml-username><portal-userauthcookie>cookie12345</portal-userauthcookie> --> <body>done</body></html>"""
        val d = GpProtocol.parseSamlHtml(html)
        assertEquals("alice@example.com", d.username)
        assertEquals("cookie12345", d.portalUserauthcookie)
    }

    @Test fun samlHtml_rejectsFailureStatus() {
        try {
            GpProtocol.parseSamlHtml("<saml-auth-status>0</saml-auth-status>")
            fail("expected failure")
        } catch (e: GpProtocol.SamlParseException) { /* ok */ }
    }

    @Test fun extractSamlResult_ignoresLoginPage() {
        assertNull(GpProtocol.extractSamlResult("<html><form>Sign in</form></html>"))
    }

    @Test fun gpcallback_base64Html() {
        val html = "<html><!-- <saml-auth-status>1</saml-auth-status><saml-username>bob</saml-username><prelogin-cookie>prelogin123</prelogin-cookie> --></html>"
        val cb = "globalprotectcallback:" + Base64.getEncoder().encodeToString(html.toByteArray())
        val d = GpProtocol.parseGpcallback(cb)
        assertEquals("bob", d.username)
        assertEquals("prelogin123", d.preloginCookie)
    }

    @Test fun portalConfig_parsesGatewaysAndCookies() {
        val xml = """<response><version>10.2</version><portal-userauthcookie>newcookie</portal-userauthcookie>
            <gateways><external><list>
            <entry name="gw1.example" priority="1"><description>GW1</description></entry>
            <entry name="gw2.example" priority="2"><description>GW2</description></entry>
            </list></external><internal><list><entry name="gw-internal.example"/></list></internal></gateways></response>"""
        val cfg = GpProtocol.parsePortalConfig(xml)
        assertEquals(listOf("gw1.example", "gw2.example", "gw-internal.example"), cfg.gateways.map { it.address })
        assertEquals("newcookie", cfg.portalUserauthcookie)
        assertTrue(!cfg.cscRequired)
    }

    @Test fun formParams_linuxSamlPassword() {
        val params = GpProtocol.portalGetconfigParams(identity,
            GpProtocol.SamlAuthData("alice", portalUserauthcookie = "cookie"), "portal.example")
        assertEquals("SAMLPASS", params["passwd"])
        assertEquals("0", params["swg-nonce"])
        assertEquals("no", params["csc-support"])
        assertNotNull(params["portal-userauthcookie"])
        assertEquals("alice", params["user"])
    }

    @Test fun normalizePortalHost_stripsSchemeAndValidates() {
        assertEquals("remote.example.at", GpProtocol.normalizePortalHost("https://remote.example.at/"))
        assertEquals("remote.example.at", GpProtocol.normalizePortalHost("http://remote.example.at"))
        assertEquals("remote.example.at", GpProtocol.normalizePortalHost("remote.example.at"))
        assertNull(GpProtocol.normalizePortalHost(""))
        assertNull(GpProtocol.normalizePortalHost("badhost"))
        assertNull(GpProtocol.normalizePortalHost("example.com/path"))
        assertNull(GpProtocol.normalizePortalHost("example.com?x=1"))
        assertNull(GpProtocol.normalizePortalHost("user@example.com"))
        assertNull(GpProtocol.normalizePortalHost("exa mple.com"))
        assertNull(GpProtocol.normalizePortalHost("example.com#frag"))
    }

    @Test fun preloginParams_portalOnlyDefaultBrowser() {
        assertEquals("4", GpProtocol.preloginParams(identity, externalBrowser = true)["default-browser"])
        assertEquals("-10", GpProtocol.preloginParams(identity)["default-browser"])
    }
}
