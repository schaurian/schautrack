package to.schauer.schautrack.ui.design

import org.junit.Assert.assertEquals
import org.junit.Test

/** Design review r1 #17: a disabled field fades as a whole (the web's opacity-50), not just its text. */
class FieldAlphaTest {
    @Test
    fun `a disabled field is drawn at half opacity`() {
        assertEquals(1f, stFieldAlpha(true), 0f)
        assertEquals(0.5f, stFieldAlpha(false), 0f)
    }
}
