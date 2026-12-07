package to.schauer.schautrack.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IosLinksTest {
    @Test
    fun parsesTheOidcRedirectAsAndroidsUriWould() {
        val l = parseLink("to.schauer.schautrack.staging.debug:/oidc-done?code=a%2Bb&state=x+y&error=")!!
        assertEquals("to.schauer.schautrack.staging.debug", l.scheme)
        assertEquals("/oidc-done", l.path)
        assertEquals("a+b", l.param("code"))
        assertEquals("x y", l.param("state"))
        assertEquals("", l.param("error"))
    }

    @Test
    fun parsesAnInviteLinkPathPastTheHost() {
        val l = parseLink("https://staging.schautrack.com/register?invite=AB12#frag")!!
        assertEquals("https", l.scheme)
        assertEquals("/register", l.path)
        assertEquals("AB12", l.param("invite"))
        assertNull(parseLink("no-scheme"))
    }

    @Test
    fun upcAReadAsEan13LosesItsLeadingZeroLikeZxing() {
        assertEquals("036000291452", normalizeBarcode("0036000291452"))
        assertEquals("4006381333931", normalizeBarcode("4006381333931"))
        assertEquals("12345670", normalizeBarcode("12345670"))
        assertNull(normalizeBarcode("ABC"))
        assertNull(normalizeBarcode(null))
    }
}
