package to.schauer.schautrack.platform

import org.jetbrains.compose.resources.PluralStringResource
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.getPluralString

/**
 * Resource strings outside composition (toasts from a collector), in the
 * shape the Android `Resources` calls had: `res.getString(…)`.
 */
object Strings {
    suspend fun getString(resource: StringResource, vararg args: Any): String =
        org.jetbrains.compose.resources.getString(resource, *args)

    suspend fun getQuantityString(resource: PluralStringResource, quantity: Int, vararg args: Any): String =
        getPluralString(resource, quantity, *args)
}
