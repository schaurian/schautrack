package to.schauer.schautrack.ui.plan

/**
 * L4's app-only English copy: wording the web catalogue has no key for
 * (the web shows the server's text for the 409, and has no abandon, weight
 * history list or device-zone shortcut). Kept in one place so the
 * coordinator can move each into `strings_app.xml` (A1's file) in one step.
 */
object AppText {
    /** The session API's message for the same case, as the web shows it. */
    const val NO_CURRENT_WEIGHT = "Log a weight entry before setting a goal."
    const val ABANDON_GOAL = "Abandon goal"
    const val ABANDON_TITLE = "Abandon this goal?"
    const val ABANDON_BODY = "Your weight history stays. The plan stops tracking progress until you set a new goal."
    const val EDIT_GOAL = "Edit goal"
    const val SET_GOAL = "Set a goal"
    const val WEIGHT_HISTORY = "Weight history"
    const val NO_WEIGHTS = "No weight logged yet."
    const val DATE_PLACEHOLDER = "YYYY-MM-DD"

    fun useDeviceTimezone(zone: String) = "Use device time zone ($zone)"
}
