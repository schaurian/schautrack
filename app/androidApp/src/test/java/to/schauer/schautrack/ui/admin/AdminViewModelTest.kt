package to.schauer.schautrack.ui.admin

import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import to.schauer.schautrack.data.api.AdminApi
import to.schauer.schautrack.data.model.AdminOverview
import to.schauer.schautrack.data.model.AdminSetting
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AdminUser
import to.schauer.schautrack.fakes.FakeAdminApi
import to.schauer.schautrack.ui.MainDispatcherRule

class AdminViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val admin = FakeAdminApi().apply {
        overview = AdminOverview(
            users = (1L..25L).map { AdminUser(it, "u$it@example.org") },
            settings = mapOf(
                "smtp_host" to AdminSetting(JsonPrimitive("mail.example.org"), source = "db", section = "smtp", isSet = true),
                "base_url" to AdminSetting(JsonPrimitive("https://env.example"), source = "env", section = "general", isSet = true),
            ),
            settingsOrder = listOf("base_url", "smtp_host"),
        )
    }

    // Test 6: env-sourced keys are read-only; Reset sends null (the wire's unset).
    @Test
    fun `env-sourced key is not editable and reset sends null`() {
        val vm = AdminViewModel(admin)
        vm.edit("base_url", "https://other.example")
        vm.reset("base_url")
        assertFalse(vm.state.value.isDirty("base_url"))
        vm.reset("smtp_host")
        vm.save()
        assertEquals(listOf<Any?>(mapOf("smtp_host" to null)), admin.calls("saveSettings").single().args)
    }

    @Test
    fun `nothing is saved without a change`() {
        val vm = AdminViewModel(admin)
        vm.save()
        assertTrue(admin.calls("saveSettings").isEmpty())
    }

    @Test
    fun `settings group by section in the web's order`() {
        val vm = AdminViewModel(admin)
        assertEquals(listOf("general", "smtp"), vm.state.value.sections.map { it.first })
        assertEquals("mail.example.org", vm.state.value.valueOf("smtp_host"))
    }

    @Test
    fun `a full page loads the next one and a sort change starts over`() {
        val vm = AdminViewModel(admin)
        assertTrue(vm.state.value.hasMore)
        admin.overview = admin.overview.copy(users = listOf(AdminUser(99, "late@example.org")))
        vm.loadMore()
        assertEquals(listOf<Any?>(AdminSort.Created, 1), admin.calls("overview").last().args)
        assertEquals(26, vm.state.value.users.size)
        assertFalse(vm.state.value.hasMore)
        vm.setSort(AdminSort.LastLoginDesc)
        assertEquals(listOf<Any?>(AdminSort.LastLoginDesc, 0), admin.calls("overview").last().args)
        assertEquals(1, vm.state.value.users.size)
        assertEquals(AdminApi.PAGE_SIZE, 25)
    }

    @Test
    fun `search filters the loaded users by email`() {
        val vm = AdminViewModel(admin)
        vm.setSearch("U12@")
        assertEquals(listOf(12L), vm.state.value.visibleUsers.map { it.id })
    }

    @Test
    fun `invites create without an empty email and delete`() {
        val vm = AdminViewModel(admin)
        vm.createInvite("  ")
        assertEquals(listOf<Any?>(null), admin.calls("createInvite").single().args)
        val id = vm.state.value.invites!!.single().id
        vm.deleteInvite(id)
        assertTrue(vm.state.value.invites!!.isEmpty())
    }
}
