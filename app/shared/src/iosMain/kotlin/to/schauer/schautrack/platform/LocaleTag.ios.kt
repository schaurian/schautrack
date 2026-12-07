package to.schauer.schautrack.platform

import androidx.compose.runtime.Composable
import androidx.compose.ui.text.intl.Locale

@Composable
actual fun currentLocaleTag(): String = Locale.current.toLanguageTag()
