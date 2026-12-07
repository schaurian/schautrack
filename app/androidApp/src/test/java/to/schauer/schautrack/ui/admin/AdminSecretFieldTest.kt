package to.schauer.schautrack.ui.admin

import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import org.junit.Assert.assertEquals
import org.junit.Test

/** Round-2 finding 21: a replaced admin secret is typed on a password keyboard, which learns nothing. */
class AdminSecretFieldTest {
    @Test
    fun `secret settings get a password keyboard without autocorrect`() {
        val k = adminFieldKeyboard(secret = true)
        assertEquals(KeyboardType.Password, k.keyboardType)
        assertEquals(false, k.autoCorrectEnabled)
    }

    @Test
    fun `plain settings keep the default keyboard`() {
        assertEquals(KeyboardOptions.Default, adminFieldKeyboard(secret = false))
    }
}
