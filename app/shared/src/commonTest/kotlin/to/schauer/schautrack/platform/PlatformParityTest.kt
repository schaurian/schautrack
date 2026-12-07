package to.schauer.schautrack.platform

import to.schauer.schautrack.ui.addfood.BarcodeDebouncer
import to.schauer.schautrack.ui.addfood.SavedFoodsViewModel
import to.schauer.schautrack.ui.addfood.isValidBarcode
import to.schauer.schautrack.ui.shell.InviteLinkBus
import to.schauer.schautrack.ui.shell.OidcRedirectBus
import to.schauer.schautrack.ui.theme.toHex
import to.schauer.schautrack.ui.settings.sections.aboutVersion
import androidx.compose.ui.graphics.Color
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The functions that replaced JVM APIs in the shared code (BigDecimal,
 * URLEncoder, String.codePoints, Character, String.format), on every target:
 * the same vectors pass on the JVM (Android) and on iOS.
 */
class PlatformParityTest {
    @Test
    fun theAboutLineNamesThePlatformTheAppRunsOn() {
        assertTrue(aboutVersion("", "1.0.0", "iOS").endsWith("iOS 1.0.0"))
        assertTrue(aboutVersion("", "1.0.0").endsWith("Android 1.0.0"))
    }

    @Test
    fun plainDecimalStringMatchesBigDecimalPlainString() {
        val cases = mapOf(
            72.5 to "72.5", 70.0 to "70", 0.1 to "0.1", 1e-5 to "0.00001", 1.0E7 to "10000000",
            123456789.123 to "123456789.123", -0.5 to "-0.5", 0.0 to "0", 2.5E-8 to "0.000000025", 1.5E21 to "1500000000000000000000",
        )
        for ((v, want) in cases) assertEquals(want, plainDecimalString(v), "plainDecimalString($v)")
    }

    @Test
    fun plainFromReprReadsEitherNotation() {
        assertEquals("0.00012", plainFromRepr("1.2E-4"))
        assertEquals("120000", plainFromRepr("1.2E5"))
        assertEquals("-3", plainFromRepr("-3.0"))
        assertEquals("0", plainFromRepr("0.0"))
        assertEquals("0.05", plainFromRepr("0.050"))
    }

    @Test
    fun roundSignificant12TakesFloatingNoiseOff() {
        assertEquals(0.3, roundSignificant12(0.1 + 0.2))
        assertEquals(1234.5678, roundSignificant12(1234.5678))
        assertEquals(-0.7, roundSignificant12(-0.7000000000000001))
    }

    @Test
    fun formUrlEncodeIsUrlEncodersSafeSet() {
        assertEquals("a+b*%7E%21%27%28%29%C3%A9-_.", formUrlEncode("a b*~!'()é-_."))
        assertEquals("%F0%9F%8D%9E%2F%3F%26%3D", formUrlEncode("🍞/?&="))
    }

    @Test
    fun codePointsJoinSurrogatePairs() {
        assertEquals(listOf(0x1F35E, 0x61), "🍞a".codePointList().toList())
        assertEquals(listOf(0x1F44D, 0x1F3FD), "👍🏽".codePointList().toList())
    }

    @Test
    fun letterDigitAndWhitespaceClasses() {
        for (c in listOf('a', 'Z', '7', 'é', 'Ж', '中')) assertTrue(isLetterOrDigitCodePoint(c.code), "letter/digit $c")
        for (cp in listOf(0x1F35E, ' '.code, '-'.code)) assertFalse(isLetterOrDigitCodePoint(cp), "not letter/digit $cp")
        for (c in listOf(' ', '\t', '\n')) assertTrue(isWhitespaceCodePoint(c.code), "whitespace ${c.code}")
        assertFalse(isWhitespaceCodePoint('a'.code))
    }

    @Test
    fun oneGraphemeIsOneEmoji() {
        assertTrue(SavedFoodsViewModel.isSingleEmoji("🍞"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("👍🏽"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("👨‍👩‍👧"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("🇩🇪"))
        assertFalse(SavedFoodsViewModel.isSingleEmoji("🍞🍞"))
        assertFalse(SavedFoodsViewModel.isSingleEmoji("a"))
        assertFalse(SavedFoodsViewModel.isSingleEmoji("中"))
    }

    @Test
    fun colourHexIsUpperCaseSixDigits() {
        assertEquals("#0A0B0C", Color(0xFF0A0B0C).toHex())
        assertEquals("#FFFFFF", Color(0xFFFFFFFF).toHex())
    }

    @Test
    fun qrMatrixIsSquareWithFinderPatterns() {
        val m = qrMatrix("otpauth://totp/Schautrack:a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=Schautrack")!!
        assertEquals(m.width, m.height)
        assertTrue(m.width >= 21)
        // The three finder patterns: dark 7x7 rings in three corners, light at the fourth's centre.
        for ((x, y) in listOf(0 to 0, m.width - 7 to 0, 0 to m.height - 7)) {
            assertTrue(m.get(x, y) && m.get(x + 6, y + 6) && m.get(x + 3, y + 3) && !m.get(x + 1, y + 1), "finder at $x,$y")
        }
    }

    @Test
    fun barcodeDebouncerFiresOnTheSecondEqualFrameOnce() {
        val d = BarcodeDebouncer()
        assertNull(d.offer("4006381333931"))
        assertEquals("4006381333931", d.offer("4006381333931"))
        assertNull(d.offer("4006381333931"))
        d.reset()
        assertNull(d.offer("12345670"))
        assertNull(d.offer(null))
        assertNull(d.offer("12345670"))
        assertEquals("12345670", d.offer("12345670"))
        assertTrue(isValidBarcode("12345670") && !isValidBarcode("1234567") && !isValidBarcode("12345678901234"))
    }

    @Test
    fun linksReachTheBuses() {
        val oidc = OidcRedirectBus("to.schauer.schautrack.staging.debug")
        assertTrue(oidc.offer(IncomingLink("to.schauer.schautrack.staging.debug", "/oidc-done", mapOf("code" to "c1", "state" to "s1"))))
        assertEquals("c1", oidc.consume()?.code)
        assertFalse(oidc.offer(IncomingLink("evil.app", "/oidc-done", mapOf("code" to "c1"))))
        val invites = InviteLinkBus()
        assertTrue(invites.offer(IncomingLink("https", "/register", mapOf("invite" to " ABC "))))
        assertEquals("ABC", invites.consume())
    }
}
