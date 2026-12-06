package to.schauer.schautrack.data

import java.io.IOException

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

/** One rejected field of a validation problem. */
data class InvalidParam(val name: String, val reason: String)
