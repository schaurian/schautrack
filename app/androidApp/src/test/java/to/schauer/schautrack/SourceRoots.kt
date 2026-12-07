package to.schauer.schautrack

import java.io.File

/**
 * The Kotlin source roots the source-scanning tests read (they run from the
 * androidApp module): the app's own main set and the shared module's common,
 * Android and iOS sets. [kotlinFiles] fails loudly when the layout moves, so a
 * guard can never pass by scanning nothing.
 */
object SourceRoots {
    val appMain = File("src/main")
    val roots = listOf(
        File("src/main/kotlin"),
        File("../shared/src/commonMain/kotlin"),
        File("../shared/src/androidMain/kotlin"),
        File("../shared/src/iosMain/kotlin"),
    )

    fun kotlinFiles(minimum: Int = 40): List<File> {
        val files = roots.filter { it.isDirectory }.flatMap { r -> r.walk().filter { it.isFile && it.extension == "kt" }.toList() }
        check(files.size >= minimum) { "only ${files.size} Kotlin files under $roots: run from the androidApp module" }
        return files
    }

    /** The one source file at [relative] (e.g. `to/schauer/schautrack/ui/account/AccountSheets.kt`) in any root. */
    fun file(relative: String): File =
        roots.map { File(it, relative) }.singleOrNull { it.isFile } ?: error("$relative not found in exactly one of $roots")
}
