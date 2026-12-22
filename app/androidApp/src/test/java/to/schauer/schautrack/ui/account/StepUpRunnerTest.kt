package to.schauer.schautrack.ui.account

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import org.junit.Test
import to.schauer.schautrack.data.http.StepUpMethod
import to.schauer.schautrack.data.http.StepUpRequired

/** Sweep APP-25: the retry after a confirmed step-up ran without the busy state, so it could be sent twice. */
class StepUpRunnerTest {
    @Test
    fun `the retry after a step-up resumes the busy state before it runs`() {
        val events = mutableListOf<String>()
        var calls = 0
        val runner = StepUpRunner(CoroutineScope(UnconfinedTestDispatcher())) { _, retry -> events += "sheet"; retry() }
        runner.run(
            op = {
                events += "op"
                if (++calls == 1) throw StepUpRequired(setOf(StepUpMethod.Password), totpRequired = false)
            },
            onError = { events += "error" },
            onPaused = { events += "paused" },
            onResumed = { events += "resumed" },
        )
        assertEquals(listOf("op", "paused", "sheet", "resumed", "op"), events)
    }
}
