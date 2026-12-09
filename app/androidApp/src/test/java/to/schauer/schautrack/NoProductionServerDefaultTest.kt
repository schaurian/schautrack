package to.schauer.schautrack

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * production.schautrack.com is the owner's own instance, not a public hosted
 * service: it must never be what a fresh install points at or what the app's
 * copy suggests. Release builds start with an empty "Server address"; only the
 * staging flavor and iOS Debug prefill staging. (The app-link hosts in the
 * manifest and the iOS entitlements are not defaults and are not scanned.)
 */
class NoProductionServerDefaultTest {
    private val host = Regex("""production\.schautrack\.com""")

    private val files: List<File> = SourceRoots.kotlinFiles() + listOf(
        File("build.gradle.kts"),
        File("../iosApp/project.yml"),
        File("../iosApp/schautrack/Info.plist"),
    ) + File("../shared/src/commonMain/composeResources").walk().filter { it.isFile && it.extension == "xml" }.toList()

    @Test
    fun `no build, config or string defaults to the production host`() {
        assertTrue("run from the androidApp module", File("build.gradle.kts").isFile && File("../iosApp/project.yml").isFile)
        val offenders = files.filter { it.isFile }.flatMap { f ->
            f.readLines().mapIndexedNotNull { i, l -> if (host.containsMatchIn(l)) "${f.path}:${i + 1}" else null }
        }
        assertEquals(emptyList<String>(), offenders)
    }

    @Test
    fun `the prod flavor has no default server, staging prefills staging`() {
        when (BuildConfig.FLAVOR) {
            "prod" -> assertEquals("", BuildConfig.DEFAULT_SERVER)
            "staging" -> assertEquals("https://staging.schautrack.com", BuildConfig.DEFAULT_SERVER)
        }
    }
}
