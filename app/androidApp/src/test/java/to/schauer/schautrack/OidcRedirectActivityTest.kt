package to.schauer.schautrack

import android.content.Intent
import android.net.Uri
import org.robolectric.RuntimeEnvironment
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Backlog (SSO step-up across process death): the redirect landed in a second, fresh
 * MainActivity above the Custom Tab, never in the one holding the step-up sheet and its
 * verifier. It now goes through OidcRedirectActivity, which forwards it to that instance.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class OidcRedirectActivityTest {
    private val ns = "http://schemas.android.com/apk/res/android"

    @Test
    fun `the redirect is forwarded to the existing MainActivity, clearing the Custom Tab above it`() {
        val uri = Uri.parse("to.schauer.schautrack:/oidc-done?code=abc&state=s")
        val out = OidcRedirectActivity.forward(RuntimeEnvironment.getApplication(), Intent(Intent.ACTION_VIEW, uri))
        assertEquals(MainActivity::class.java.name, out.component?.className)
        assertEquals(Intent.ACTION_VIEW, out.action)
        assertEquals(uri, out.data)
        assertTrue("CLEAR_TOP reuses the instance below the tab", out.flags and Intent.FLAG_ACTIVITY_CLEAR_TOP != 0)
        assertTrue("SINGLE_TOP delivers to onNewIntent instead of recreating it", out.flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
    }

    @Test
    fun `only OidcRedirectActivity takes the app-scheme redirect`() {
        val doc = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(File("src/main/AndroidManifest.xml"))
        val activities = doc.getElementsByTagName("activity")
        val takesScheme = (0 until activities.length).map { activities.item(it) as Element }.associate { a ->
            val data = a.getElementsByTagName("data")
            a.getAttributeNS(ns, "name") to (0 until data.length).any {
                (data.item(it) as Element).getAttributeNS(ns, "scheme") == "\${applicationId}"
            }
        }
        assertTrue(takesScheme.getValue(".OidcRedirectActivity"))
        assertFalse("a second filter on MainActivity would create a fresh instance again", takesScheme.getValue(".MainActivity"))
    }
}
