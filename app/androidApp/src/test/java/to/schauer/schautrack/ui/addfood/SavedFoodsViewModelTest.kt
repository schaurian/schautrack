package to.schauer.schautrack.ui.addfood

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.model.Macros
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SavedFoodPatch
import to.schauer.schautrack.fakes.FakeApis
import to.schauer.schautrack.ui.MainDispatcherRule

class SavedFoodsViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val oats = SavedFood(1, "Oats", calories = 380, emoji = "🥣", macros = Macros(protein = 13, fat = 7))

    // Sweep APP-21: Add food → Manage loaded once per session; a food saved elsewhere never showed.
    @Test
    fun `every later show re-reads the saved foods`() {
        val f = FakeApis()
        val vm = SavedFoodsViewModel(f.apis)
        vm.onShown()
        assertEquals(1, f.foods.calls("saved").size)
        f.foods.savedByUser[null] = listOf(oats)
        vm.onShown()
        assertEquals(listOf(oats), vm.state.value.foods)
    }

    @Test
    fun `an edit patches only what changed and clears a blanked value`() {
        val f = FakeApis()
        f.foods.savedByUser[null] = listOf(oats)
        val vm = SavedFoodsViewModel(f.apis)
        vm.edit(oats)
        val d = vm.state.value.draft!!
        vm.onDraft(d.copy(calories = "2*200", macros = d.macros + (Metric.Fat to "")))
        vm.save(listOf(Metric.Protein, Metric.Fat))
        val patch = f.foods.calls("update").single().args[1] as SavedFoodPatch
        assertEquals(SavedFoodPatch(calories = Optional.Value(400), fat = Optional.Value(null)), patch)
    }

    @Test
    fun `a new food needs a name and one emoji`() {
        val f = FakeApis()
        val vm = SavedFoodsViewModel(f.apis)
        vm.startNew()
        vm.onDraft(FoodDraft(name = " ", calories = "100"))
        vm.save(emptyList())
        assertEquals(DraftError.NameRequired, vm.state.value.draftError)
        vm.onDraft(FoodDraft(name = "Toast", emoji = "ab"))
        vm.save(emptyList())
        assertEquals(DraftError.Emoji, vm.state.value.draftError)
        vm.onDraft(FoodDraft(name = "Toast", emoji = "🍞", calories = "90"))
        vm.save(emptyList())
        val input = f.foods.calls("create").single().args[0] as SavedFoodInput
        assertEquals("Toast", input.name)
        assertEquals(Optional.Value("🍞"), input.emoji)
        assertEquals(Optional.Value(90), input.calories)
    }

    @Test
    fun `one grapheme, including joined emoji, is one emoji`() {
        assertTrue(SavedFoodsViewModel.isSingleEmoji("🍞"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("👍🏽"))
        assertFalse(SavedFoodsViewModel.isSingleEmoji("🍞🍞"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("👨‍👩‍👧"))
        assertTrue(SavedFoodsViewModel.isSingleEmoji("🇩🇪"))
        assertFalse(SavedFoodsViewModel.isSingleEmoji("a"))
    }
}
