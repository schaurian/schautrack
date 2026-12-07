package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Plan L2 test 1, plus the web parser's edge cases the app must agree with. */
class AmountExpressionTest {
    private fun eval(s: String, comma: Boolean = false) = AmountExpression.evaluateRounded(s, comma)

    @Test
    fun `the plan's expressions`() {
        assertEquals(330, eval("2*150+30"))
        assertEquals(75, eval("(100+50)/2"))
        assertEquals(150, eval("1,5*100"))
        assertEquals(150, eval("1,5*100", comma = true))
        assertEquals(13, eval("12.5"))
    }

    @Test
    fun `invalid input is an error, not a number`() {
        for (bad in listOf("10/0", "2**3", "abc", "", "   ", "5.0.0", "0x10", "1,2,3", "(1+2", "1+")) {
            assertNull("'$bad' must not parse", eval(bad))
        }
    }

    @Test
    fun `nesting deeper than 32 is an error instead of a stack overflow`() {
        val ok = "(".repeat(30) + "1" + ")".repeat(30)
        assertEquals(1, eval(ok))
        val deep = "(".repeat(40) + "1" + ")".repeat(40)
        assertNull(eval(deep))
        assertNull(eval("-".repeat(60) + "1"))
        // A long but legal-length paste of 5000 parens must also return, not throw.
        assertTrue(AmountExpression.parse("(".repeat(5000) + "1" + ")".repeat(5000)) is AmountExpression.Parsed.Invalid)
    }

    @Test
    fun `rounding is half away from zero like the server`() {
        assertEquals(-2, eval("10-11.5"))
        assertEquals(3, eval("2.5"))
    }

    @Test
    fun `times and thousands separators`() {
        assertEquals(200, eval("2 x 100"))
        assertEquals(200, eval("2×100"))
        assertEquals(1000, eval("1,000"))
        assertEquals(1000, eval("1 000"))
    }

    @Test
    fun `a decimal-comma language refuses the ambiguous dot`() {
        val r = AmountExpression.parse("1.200", decimalComma = true)
        assertEquals(AmountExpression.Parsed.Ambiguous("1200", "1,200"), r)
    }

    @Test
    fun `fields are bounded after scaling by quantity`() {
        assertEquals(FieldCheck.Ok(25), checkAmount(AmountField.Macro, "12.5", quantity = 2))
        assertEquals(FieldCheck.Range(0, 999), checkAmount(AmountField.Macro, "600", quantity = 2))
        assertEquals(FieldCheck.Ok(-50), checkAmount(AmountField.Calories, "-50"))
        assertEquals(FieldCheck.Ok(null), checkAmount(AmountField.Calories, " "))
        assertEquals(FieldCheck.Invalid, checkAmount(AmountField.Calories, "2**3"))
        assertEquals("12", amountPreview("37/3"))
        assertNull(amountPreview("150"))
    }
}
