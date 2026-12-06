package to.schauer.schautrack.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.model.RegistrationInfo
import to.schauer.schautrack.fakes.FakeAuthApi
import to.schauer.schautrack.fakes.fakeMe
import to.schauer.schautrack.ui.MainDispatcherRule
import to.schauer.schautrack.ui.sharing.DeviceInfo
import to.schauer.schautrack.ui.sharing.HelpViewModel
import to.schauer.schautrack.ui.sharing.displayVersion
import to.schauer.schautrack.ui.sharing.reportIssueUrl
import java.net.URLDecoder

class HelpReportIssueTest {
    @get:Rule val main = MainDispatcherRule()

    private val device = DeviceInfo(appVersion = "1.4.0", androidRelease = "15", sdkInt = 35, model = "Google sdk_gphone64")

    @Test
    fun `the report issue URL carries the app and OS version and never the account email`() {
        val me = fakeMe()
        assertEquals("ana@example.org", me.user.email)
        val url = reportIssueUrl(me, device)

        assertTrue(url.startsWith("https://github.com/schaurian/schautrack/issues/new?title=&body="))
        val body = URLDecoder.decode(url.substringAfter("&body="), Charsets.UTF_8)
        assertTrue(body, body.contains("**Version:** v2.9.2"))
        assertTrue(body, body.contains("1.4.0"))
        assertTrue(body, body.contains("Android 15 (API 35)"))
        assertFalse("the email must not reach a public issue form: $body", body.contains(me.user.email))
        assertFalse("nor its local part", body.contains("ana@") || url.contains("ana%40"))
        assertFalse("spaces are %20, as encodeURIComponent writes them", url.contains("+"))
    }

    @Test
    fun `versions read as the web shows them`() {
        assertEquals("v2.9.2", displayVersion("2.9.2"))
        assertEquals("staging-abc", displayVersion("staging-abc"))
        assertEquals("dev", displayVersion("dev"))
        assertEquals(null, displayVersion(""))
    }

    @Test
    fun `legal links follow the instance's legal flag`() {
        val auth = FakeAuthApi().apply { registrationInfo = RegistrationInfo(legalEnabled = true) }
        assertTrue(HelpViewModel(auth).state.value.legalEnabled)
        assertFalse(HelpViewModel(FakeAuthApi()).state.value.legalEnabled)
    }
}
