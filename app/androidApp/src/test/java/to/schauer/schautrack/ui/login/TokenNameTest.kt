package to.schauer.schautrack.ui.login

import android.os.Build
import kotlinx.datetime.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import to.schauer.schautrack.appTokenName
import to.schauer.schautrack.data.now
import to.schauer.schautrack.tokenName

/** Design review r1, P3: the app's token is named for the app and the day, never the device model. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TokenNameTest {
    @Test
    fun `the name is the app plus the sign-in date`() {
        assertEquals("Android app (2026-12-09)", appTokenName("Android app", LocalDate(2026, 12, 9)))
    }

    @Test
    fun `the Android token names no device model`() {
        val name = tokenName()
        assertEquals("Android app (${LocalDate.now()})", name)
        assertFalse(name.contains(Build.MODEL))
        assertTrue(name.length <= 60)
    }
}
