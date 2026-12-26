package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Every app-only string (values/strings_app.xml) is translated in every
 * language the app ships: the same keys, the same placeholders, and a real
 * translation, not the English copied over. Until the i18n quality pass only
 * the sign-out and session-ended notices were, so a German user met "Server
 * address", "Weight history" and "Not now" on screens that were otherwise German.
 */
class AppStringsLocalesTest {
    private val res = File("../shared/src/commonMain/composeResources")
    private val languages = listOf("de", "es", "fr", "it", "nl", "pl", "pt")

    /** Words that are spelled the same as the English in that language. */
    private val sameAsEnglish = mapOf("fr" to setOf("theme_base_graphite"))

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

    private fun placeholders(s: String) = Regex("%\\d+\\$[sd]").findAll(s).map { it.value }.sorted().toList()

    @Test
    fun `every shipped language translates every app-only string`() {
        val en = strings("values")
        assertTrue(en.keys.containsAll(setOf("signout_token_not_revoked", "session_ended", "login_server_label")))
        // The app ships exactly these languages (the web catalogue's), so a new one needs its strings too.
        val shipped = res.listFiles()!!.map { it.name }.filter { it.startsWith("values-") }.map { it.removePrefix("values-") }.toSet()
        assertEquals(languages.toSet(), shipped)
        for (lang in languages) {
            val l = strings("values-$lang")
            assertEquals(lang, en.keys, l.keys)
            for ((k, english) in en) {
                val v = l.getValue(k)
                assertTrue("$lang/$k is blank", v.isNotBlank())
                assertEquals("$lang/$k placeholders", placeholders(english), placeholders(v))
                if (k !in sameAsEnglish[lang].orEmpty()) assertNotEquals("$lang/$k is the English text", english, v)
            }
        }
    }
}
