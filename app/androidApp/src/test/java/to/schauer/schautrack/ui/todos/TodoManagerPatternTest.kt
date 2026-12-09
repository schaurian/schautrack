package to.schauer.schautrack.ui.todos

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Manage todos looks the same on web, Android and iOS (the web's TodoList.tsx
 * is the pattern): Edit outline, Remove as red text (ghost), an outline
 * "Add todo" with a Plus under the list, and a Done button in the sheet's
 * footer. Pinned at the source; the variants' colours are StButtonTest's.
 */
class TodoManagerPatternTest {
    private fun src(name: String) = to.schauer.schautrack.SourceRoots.file("to/schauer/schautrack/ui/todos/$name").readText()

    /** The StButton call that carries [tag], up to its closing line. */
    private fun call(text: String, tag: String): String {
        val at = text.indexOf("\"$tag")
        check(at >= 0) { "$tag not found" }
        val start = text.lastIndexOf("StButton(", at)
        val end = Regex("""\n\s*\)""").find(text, at)?.range?.first ?: text.length
        return text.substring(start, end)
    }

    @Test
    fun `Remove is red text, Edit outline`() {
        val m = src("TodoManager.kt")
        assertTrue(call(m, "todo-def-remove-").contains("variant = StButtonVariant.DestructiveGhost"))
        assertTrue(call(m, "todo-def-edit-").contains("variant = StButtonVariant.Outline"))
    }

    @Test
    fun `Add todo is an outline button with a Plus`() {
        val c = call(src("TodoManager.kt"), "todo-add\"")
        assertTrue(c, c.contains("variant = StButtonVariant.Outline") && c.contains("icon = LucideIcons.Plus"))
    }

    @Test
    fun `the manage sheet has a Done footer that closes it`() {
        val card = src("TodosCard.kt")
        val sheet = card.substring(card.indexOf("testTag = \"todos-manage-sheet\""))
        assertTrue("footer with Done", Regex("""footer = \{\s*(//[^\n]*\s*)*StButton\(\s*stringResource\(Res\.string\.dashboard__todos_donebutton\), \{ managing = false""").containsMatchIn(sheet))
    }
}
