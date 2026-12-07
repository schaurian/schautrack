package to.schauer.schautrack.ui.design

import androidx.compose.ui.window.SecureFlagPolicy
import org.junit.Assert.assertEquals
import org.junit.Test

/** Review round 1: sheets with a secret are FLAG_SECURE in release builds only. */
class SecureSheetTest {
    @Test
    fun `a secret sheet is secure in release, not in debug, and other sheets inherit`() {
        assertEquals(SecureFlagPolicy.SecureOn, secureSheetPolicy(secure = true, debug = false))
        assertEquals(SecureFlagPolicy.Inherit, secureSheetPolicy(secure = true, debug = true))
        assertEquals(SecureFlagPolicy.Inherit, secureSheetPolicy(secure = false, debug = false))
    }
}
