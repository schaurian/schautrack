package to.schauer.schautrack.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

// Robolectric provides the real android.net.Uri on the JVM. compileSdk 37 is
// ahead of what Robolectric ships android-all jars for, so pin SDK 36.
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ServerUrlTest {

    // -- normalizeServerUrlInput ----------------------------------------------

    @Test
    fun `normalize prefixes bare host with https`() {
        assertEquals("https://schautrack.com", ServerUrl.normalizeServerUrlInput("schautrack.com"))
    }

    // Sweep APP-16: "HTTPS://host" became "https://HTTPS://host" and was refused.
    @Test
    fun `an upper-case scheme is kept as a scheme, in lower case`() {
        assertEquals("https://staging.schautrack.com", ServerUrl.normalizeServerUrlInput("HTTPS://staging.schautrack.com/"))
        assertEquals("http://10.0.2.2:3000", ServerUrl.normalizeServerUrlInput("Http://10.0.2.2:3000"))
    }

    @Test
    fun `normalize preserves explicit http scheme`() {
        assertEquals("http://192.168.1.10:3000", ServerUrl.normalizeServerUrlInput("http://192.168.1.10:3000"))
    }

    @Test
    fun `normalize preserves explicit https scheme`() {
        assertEquals("https://staging.schautrack.com", ServerUrl.normalizeServerUrlInput("https://staging.schautrack.com"))
    }

    @Test
    fun `normalize trims a trailing slash`() {
        assertEquals("https://schautrack.com", ServerUrl.normalizeServerUrlInput("https://schautrack.com/"))
    }

    @Test
    fun `normalize trims multiple trailing slashes`() {
        assertEquals("https://schautrack.com", ServerUrl.normalizeServerUrlInput("schautrack.com///"))
    }

    @Test
    fun `normalize trims surrounding whitespace before prefixing`() {
        assertEquals("https://schautrack.com", ServerUrl.normalizeServerUrlInput("  schautrack.com  "))
    }

    @Test
    fun `normalize returns null for empty input`() {
        assertNull(ServerUrl.normalizeServerUrlInput(""))
    }

    @Test
    fun `normalize returns null for blank input`() {
        assertNull(ServerUrl.normalizeServerUrlInput("   "))
    }

    @Test
    fun `normalize returns null for addresses no client can parse`() {
        // Each of these crashed the login screen (toHttpUrl on the main thread).
        for (raw in listOf("my server.example.org", "https://example.org:84a3", "https://example.org:39http:", "https://")) {
            assertNull(raw, ServerUrl.normalizeServerUrlInput(raw))
        }
        assertEquals("https://example.org:8443", ServerUrl.normalizeServerUrlInput("example.org:8443/"))
    }

    // -- effectiveServerUrl ---------------------------------------------------

    private val prod = "https://production.schautrack.com"

    @Test
    fun `effectiveServerUrl falls back to the default when nothing is stored`() {
        assertEquals(prod, ServerUrl.effectiveServerUrl(null, prod))
        assertEquals(prod, ServerUrl.effectiveServerUrl("  ", prod))
    }

    @Test
    fun `effectiveServerUrl moves the old schautrack_com value to the default`() {
        assertEquals(prod, ServerUrl.effectiveServerUrl("https://schautrack.com", prod))
        assertEquals(prod, ServerUrl.effectiveServerUrl("https://www.schautrack.com/", prod))
    }

    @Test
    fun `effectiveServerUrl keeps self-hosted and other hosted servers`() {
        assertEquals("https://track.example.org", ServerUrl.effectiveServerUrl("https://track.example.org/", prod))
        assertEquals("https://staging.schautrack.com", ServerUrl.effectiveServerUrl("https://staging.schautrack.com", prod))
    }
}
