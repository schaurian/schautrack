package to.schauer.schautrack.platform

import org.junit.Assert.assertEquals
import org.junit.Test
import java.math.BigDecimal
import kotlin.random.Random

/** iOS formats plan numbers with [plainFromRepr]; it must say what BigDecimal says on Android. */
class PlainDecimalTest {
    @Test
    fun `plainFromRepr agrees with BigDecimal for random and edge doubles`() {
        val r = Random(20261207)
        val values = List(5000) {
            when (it % 4) {
                0 -> r.nextDouble(-1000.0, 1000.0)
                1 -> (r.nextInt(-100000, 100000) / 10.0)
                2 -> r.nextDouble() * Math.pow(10.0, r.nextInt(-12, 22).toDouble())
                else -> r.nextInt(0, 10000).toDouble()
            }
        } + listOf(0.0, -0.0, 1e-5, 1e7, 1.5e21, 2.5e-8, 0.1, 72.5, 70.0)
        for (v in values) {
            assertEquals("for $v", BigDecimal.valueOf(v).stripTrailingZeros().toPlainString().let { if (it == "0.0") "0" else it }, plainFromRepr(v.toString()))
        }
    }
}
