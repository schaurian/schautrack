package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Every colour comes from the theme: no `Color(0x…)` under ui/ outside ui/theme. */
class NoRawColorTest {
    @Test
    fun `no raw colour literal outside ui theme`() {
        val ui = File("src/main/java/to/schauer/schautrack/ui")
        assertTrue("run from the app module", ui.isDirectory)
        val raw = Regex("""Color\(\s*0x""")
        val offenders = ui.walk()
            .filter { it.extension == "kt" && "/ui/theme/" !in it.invariantSeparatorsPath + "/" }
            .flatMap { f -> f.readLines().mapIndexedNotNull { i, l -> if (raw.containsMatchIn(l)) "${f.name}:${i + 1}" else null } }
            .toList()
        assertEquals(emptyList<String>(), offenders)
    }
}
