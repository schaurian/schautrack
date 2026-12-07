package to.schauer.schautrack.platform

import androidx.compose.runtime.Composable

/** The BCP 47 tag of the locale the UI is showing (Android: the configuration's first locale). */
@Composable
expect fun currentLocaleTag(): String
