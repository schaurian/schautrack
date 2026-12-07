package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every colour comes from the theme: no `Color(0x…)` and no named colour
 * (`Color.White`, `Color.Black`, `Color.Red` …) under ui/ outside ui/theme.
 * Transparent and Unspecified are not colours. A line that must stay raw (the
 * QR code's white backing, which scanners need) says so with `raw-colour-ok`.
 */
class NoRawColorTest {
    @Test
    fun `no raw colour literal outside ui theme`() {
        val raw = Regex("""Color\(\s*0x|Color\.(White|Black|Red|Green|Blue|Yellow|Cyan|Magenta|Gray|DarkGray|LightGray)\b""")
        val ui = SourceRoots.kotlinFiles().filter { "/schautrack/ui/" in it.invariantSeparatorsPath && "/ui/theme/" !in it.invariantSeparatorsPath }
        assertTrue("scanned ${ui.size} ui files", ui.size >= 40)
        val offenders = ui.asSequence()
            .flatMap { f -> f.readLines().mapIndexedNotNull { i, l -> if (raw.containsMatchIn(l) && "raw-colour-ok" !in l) "${f.name}:${i + 1}" else null } }
            .toList()
        assertEquals(emptyList<String>(), offenders)
    }
}
