package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The app is native throughout (plan Task F): no WebView, no activity hosting
 * the web app, and no links to the legal pages the web removed (83ea37d3).
 */
class NoWebViewTest {
    private val main = File("src/main")

    private fun offenders(pattern: Regex): List<String> =
        main.walk()
            .filter { it.isFile && (it.extension == "kt" || it.name == "AndroidManifest.xml" || it.path.contains("/res/layout")) }
            .flatMap { f -> f.readLines().mapIndexedNotNull { i, l -> if (pattern.containsMatchIn(l)) "${f.name}:${i + 1}" else null } }
            .toList()

    @Test
    fun `no WebView and no web-app activity in the main source set`() {
        assertTrue("run from the app module", main.isDirectory)
        assertEquals(emptyList<String>(), offenders(Regex("""android\.webkit|WebAppActivity|<WebView|\bWebView\(""")))
    }

    @Test
    fun `no links to the removed legal pages`() {
        assertEquals(emptyList<String>(), offenders(Regex(""""[^"]*/(privacy|terms|imprint)"""")))
    }
}
