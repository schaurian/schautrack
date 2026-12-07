package to.schauer.schautrack.ui.shell

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Replaying the welcome tour: Settings → Help & about (L5) calls [request] and
 * switches to Today; Today (L1) shows the tour while [requested] is true (or
 * the account has not finished onboarding) and calls [done] at the end.
 */
class TourController {
    private val _requested = MutableStateFlow(false)
    val requested: StateFlow<Boolean> = _requested.asStateFlow()

    fun request() {
        _requested.value = true
    }

    fun done() {
        _requested.value = false
    }
}
