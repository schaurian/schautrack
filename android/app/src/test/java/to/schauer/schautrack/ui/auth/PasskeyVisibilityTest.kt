package to.schauer.schautrack.ui.auth

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import to.schauer.schautrack.ui.login.showPasskeyButton

/** Plan L6 test 3: "Sign in with passkey" needs Android 14 (no Play services provider below it). */
@RunWith(RobolectricTestRunner::class)
class PasskeyVisibilityTest {
    @Test
    @Config(sdk = [33])
    fun `hidden on Android 13 even when the server offers passkeys`() {
        assertFalse(showPasskeyButton(passkeysEnabled = true))
    }

    @Test
    @Config(sdk = [34])
    fun `shown on Android 14 when the server offers passkeys`() {
        assertTrue(showPasskeyButton(passkeysEnabled = true))
        assertFalse(showPasskeyButton(passkeysEnabled = false))
    }
}
