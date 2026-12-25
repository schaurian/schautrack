package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Backlog 16: app-only notices every user sees (sign-out, session ended, the
 * privacy policy link) are
 * translated in every language the app ships. Each values-<lang>/strings_app.xml
 * holds the same keys, each one a real translation, not the English copied over.
 */
class AppStringsLocalesTest {
    private val res = File("../shared/src/commonMain/composeResources")
    private val languages = listOf("de", "es", "fr", "it", "nl", "pl", "pt")
    private val translated = setOf("signout_token_not_revoked", "session_ended", "privacy_policy")

    private fun strings(dir: String): Map<String, String> {
        val f = File(res, "$dir/strings_app.xml")
        assertTrue("$f is missing", f.exists())
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(f)
        val nodes = doc.getElementsByTagName("string")
        return (0 until nodes.length).associate { i ->
            val n = nodes.item(i)
            n.attributes.getNamedItem("name").nodeValue to n.textContent
        }
    }

    @Test
    fun `every shipped language translates the app's notices`() {
        val en = strings("values")
        assertTrue(en.keys.containsAll(translated))
        // The app ships exactly these languages (the web catalogue's), so a new one needs its notices too.
        val shipped = res.listFiles()!!.map { it.name }.filter { it.startsWith("values-") }.map { it.removePrefix("values-") }.toSet()
        assertEquals(languages.toSet(), shipped)
        for (lang in languages) {
            val l = strings("values-$lang")
            assertEquals(lang, translated, l.keys)
            for (k in translated) {
                assertTrue("$lang/$k is blank", l.getValue(k).isNotBlank())
                assertNotEquals("$lang/$k is the English text", en.getValue(k), l.getValue(k))
            }
        }
    }
}
