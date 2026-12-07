package to.schauer.schautrack.fakes

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired
import kotlinx.datetime.LocalDate

/** The fakes record in call order and throw queued failures once each. */
class FakesTest {
    @Test
    fun `fakes record calls in order and throw queued failures once`() = runTest {
        val f = FakeApis()
        f.account.failNext(StepUpRequired(setOf(StepUpMethod.Password), totpRequired = false))
        try {
            f.apis.account.changePassword("a", "a")
            fail("expected StepUpRequired")
        } catch (_: StepUpRequired) {
        }
        f.apis.account.changePassword("a", "a")
        assertEquals(2, f.account.calls("changePassword").size)

        f.auth.failNext(ApiException(500, null, "boom"))
        try {
            f.apis.auth.revokeToken(1)
            fail("expected ApiException")
        } catch (_: ApiException) {
        }
        f.apis.auth.revokeToken(1)
        f.apis.auth.mintToken("x")
        assertEquals(listOf("revokeToken", "revokeToken", "mintToken"), f.auth.calls.map { it.name })

        val day = LocalDate.parse("2026-12-06")
        f.apis.notes.put(day, "hello")
        assertEquals("hello", f.apis.notes.get(day).content)
        assertEquals(150, f.apis.me.me().user.goals.protein)
    }
}
