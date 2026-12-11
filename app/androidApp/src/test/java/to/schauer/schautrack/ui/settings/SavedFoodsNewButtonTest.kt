package to.schauer.schautrack.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Saved foods' "New" is an add button like the others: a Plus icon, never a
 * literal "+" typed into the label (in any language).
 */
class SavedFoodsNewButtonTest {
    @Test
    fun `the New button carries the Plus icon`() {
        val src = to.schauer.schautrack.SourceRoots.file("to/schauer/schautrack/ui/settings/sections/SavedFoodsSection.kt").readText()
        val call = src.lines().single { "dashboard__savedfoods_newbutton" in it }
        assertTrue("New button must pass icon = LucideIcons.Plus: $call", "icon = LucideIcons.Plus" in call)
    }

    @Test
    fun `no locale writes a plus into the label`() {
        val res = File("../shared/src/commonMain/composeResources")
        val files = res.listFiles { f -> f.name.startsWith("values") }.orEmpty().map { File(it, "strings_web.xml") }.filter { it.isFile }
        assertEquals("all eight locales", 8, files.size)
        val re = Regex("""<string name="dashboard__savedfoods_newbutton">([^<]*)</string>""")
        for (f in files) {
            val v = re.find(f.readText())?.groupValues?.get(1) ?: error("no newbutton in $f")
            assertTrue("${f.parentFile.name}: '$v' starts with a literal plus", !v.trimStart().startsWith("+"))
        }
    }
}
