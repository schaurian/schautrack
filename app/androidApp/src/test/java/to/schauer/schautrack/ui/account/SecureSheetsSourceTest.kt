package to.schauer.schautrack.ui.account

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Round-2 finding 20: the sheets that show a fresh secret ask for FLAG_SECURE.
 * Debug builds (unit tests, e2e) switch the flag off (secureSheetPolicy, which
 * SecureSheetTest covers), so the argument itself is pinned here, at the source.
 */
class SecureSheetsSourceTest {
    private val source = to.schauer.schautrack.SourceRoots.file("to/schauer/schautrack/ui/account/AccountSheets.kt")

    /** The body of `fun <name>(` up to the next top-level declaration. */
    private fun body(name: String): String {
        val text = source.readText()
        val start = text.indexOf("fun $name(")
        check(start >= 0) { "$name not found in ${source.path}" }
        val next = Regex("""\n(@Composable|private fun|internal fun|fun |class |object |const val)""").find(text, start + 1)
        return text.substring(start, next?.range?.first ?: text.length)
    }

    @Test
    fun `the 2FA and token sheets are secure`() {
        assertTrue("run from the app module", source.isFile)
        for (sheet in listOf("TwoFactorSheet", "TokensSheet")) {
            val b = body(sheet)
            assertTrue("$sheet must open its StSheet with secure = true", Regex("""StSheet\([^\n]*secure = true""").containsMatchIn(b))
        }
    }
}
