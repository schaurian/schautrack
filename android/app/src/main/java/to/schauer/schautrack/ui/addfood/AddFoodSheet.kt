package to.schauer.schautrack.ui.addfood

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StToastState
import to.schauer.schautrack.ui.shell.NavState

/**
 * The Add food sheet (L2) for [date] (`YYYY-MM-DD`): Manual, Scan, Photo and
 * Saved as one sheet whose body switches. The shell shows it for an
 * `AddFoodOverlay`; [onSaved] runs after an entry was created (Today refetches).
 *
 * A3 stub: owned by L2 from here on.
 */
@Composable
fun AddFoodSheet(
    apis: Apis,
    me: Me,
    nav: NavState,
    date: String,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
    onSessionExpired: () -> Unit,
) {
    StSheet(onDismissRequest = onDismiss, title = stringResource(R.string.dashboard__entries_addfood), testTag = "add-food-sheet") {
        PageSkeleton(PageSkeletonVariant.Form)
    }
}

/**
 * "Save as food" from Today's entry menu (L1 calls it, L2 implements it):
 * saves [entry] as a saved food and shows a toast with "View" in [toasts].
 *
 * A3 stub: owned by L2 from here on.
 */
suspend fun saveEntryAsFood(apis: Apis, entry: Entry, toasts: StToastState, onView: () -> Unit): SavedFood? = null
