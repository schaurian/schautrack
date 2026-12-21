package to.schauer.schautrack.data.model

import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.Fixtures

class OptionalTest {

    // Test 1 (M-A2-1): Value(null) is an explicit null that clears the goal; an
    // absent leaf is left out entirely. Exact-string equality, so any extra key
    // or a dropped null fails.
    @Test
    fun `MePatch clearing one goal serialises to exactly that null`() {
        val body = encodeBody(MePatch(goals = MacroPatch(protein = Optional.Value(null))))
        assertEquals("""{"goals":{"protein":null}}""", body)
    }

    @Test
    fun `an empty patch is an empty object and a set leaf is sent`() {
        assertEquals("{}", encodeBody(MePatch()))
        assertEquals(
            """{"goals":{"fat":70},"goal_threshold":10}""",
            encodeBody(MePatch(goals = Optional.Value(MacroPatch(fat = Optional.Value(70))), goalThreshold = Optional.Value(10))),
        )
    }

    @Test
    fun `nested optionals prune at every depth`() {
        val patch = LinkPatch(label = Optional.Value(null), sharesToThem = Optional.Value(SharesPatch(weight = Optional.Value(true))))
        assertEquals("""{"label":null,"shares_to_them":{"weight":true}}""", encodeBody(patch))
        assertEquals("""{"weight":72.5}""", encodeBody(WeightInput(72.5)))
        assertEquals("""{"weight":72.5,"body_fat":null}""", encodeBody(WeightInput(72.5, Optional.Value(null))))
    }

    @Test
    fun `plan metrics PUT sends every field, null included, because PUT replaces all four`() {
        assertEquals(
            """{"height_cm":180.0,"birth_year":null,"sex":"female","activity_level":null}""",
            encodeBody(PlanMetrics(heightCm = 180.0, sex = "female")),
        )
    }

    @Test
    fun `parity me decodes goals, modes, toggles, threshold and AI usage`() {
        val me = ApiJson.decodeFromString<Me>(Fixtures.meV2())
        assertEquals(150, me.user.goals.protein)
        assertEquals(null, me.user.goals.carbs)
        assertEquals("target", me.user.goalModes[Metric.Calories])
        assertEquals(true, me.user.enabled.fat)
        assertEquals(15, me.user.goalThreshold)
        assertEquals(false, me.user.onboardingCompleted)
        assertEquals(AiUsage(3, 10, 7), me.user.ai)
        assertEquals(true, me.features.bodyFat)
    }

    @Test
    fun `me decodes the account's week_start, absent as Automatic`() {
        val json = Fixtures.meV2().replace("\"language\":null,", "\"language\":null,\"week_start\":\"saturday\",")
        assertEquals("saturday", ApiJson.decodeFromString<Me>(json).user.weekStart)
        assertEquals(null, ApiJson.decodeFromString<Me>(Fixtures.meV2()).user.weekStart)
    }

    @Test
    fun `a pre-parity me still decodes with defaults`() {
        val me = ApiJson.decodeFromString<Me>(Fixtures.me())
        assertEquals(null, me.user.weekStart)
        assertEquals(MacroSet.of<Int?>(null), me.user.goals)
        assertEquals(AiUsage(), me.user.ai)
        assertEquals("1.40.0", me.server.version)
    }
}
