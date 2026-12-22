package to.schauer.schautrack.data

import kotlin.concurrent.Volatile
import kotlinx.io.IOException

/**
 * A failed API call. [status] is the HTTP status (0 for a transport failure);
 * [problemType] the RFC 9457 `type` URI when the server sent one. [message] is
 * safe to show to the user.
 */
open class ApiException(
    val status: Int,
    val problemType: String?,
    message: String,
    /** RFC 9457 `invalid_params` of a 422: which fields were rejected, and why. */
    val invalidParams: List<InvalidParam> = emptyList(),
) : IOException(message) {
    val isUnauthorized: Boolean get() = status == 401

    /** The last path segment of [problemType], e.g. `no-current-weight`; stable, so branch on it. */
    val problem: String? get() = problemType?.substringAfterLast('/')
}

/**
 * A client built on a server address that is no http(s) URL (an empty one: on iOS
 * the Keychain token outlives the uninstalled app's settings). Every call fails
 * with this instead of the app crashing while it builds the client.
 */
object NoServer {
    const val MESSAGE = "No server address. Sign in again."

    fun exception(): ApiException = ApiException(0, null, MESSAGE)
}

/** One rejected field of a validation problem. */
data class InvalidParam(val name: String, val reason: String)

/**
 * What a request that never reached the server says: the web's
 * `queryError.offline` wording, never the HTTP stack's own text. MainActivity sets the
 * localised string on create; the English default is for tests and early calls.
 */
object NetworkMessage {
    @Volatile var text: String = "You appear to be offline. Check your connection and try again."

    fun exception(): ApiException = ApiException(0, null, text)
}
