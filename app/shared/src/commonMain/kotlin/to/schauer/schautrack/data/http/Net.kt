package to.schauer.schautrack.data.http

import io.ktor.http.URLBuilder
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.appendPathSegments
import io.ktor.http.takeFrom
import kotlinx.coroutines.flow.Flow
import kotlinx.io.IOException
import to.schauer.schautrack.data.http.HttpUrl.Companion.toHttpUrlOrNull

/**
 * The small slice of an HTTP stack the clients use, in common code. It keeps
 * the shapes the parity code had on OkHttp (an immutable [HttpUrl] with a
 * builder, a [RequestBody] with its media type), so the clients read the same;
 * the bytes go over an [HttpTransport]: Ktor on OkHttp (Android) or on
 * NSURLSession (iOS).
 */
class HttpUrl private constructor(private val url: Url) {
    val host: String get() = url.host
    val scheme: String get() = url.protocol.name
    val port: Int get() = url.port

    /** The path as sent on the wire, e.g. `/api/v1/days`. */
    val encodedPath: String get() = url.encodedPath.ifEmpty { "/" }

    fun queryParameter(name: String): String? = url.parameters[name]

    fun newBuilder(): Builder = Builder(URLBuilder(url))

    /** RFC 3986 reference resolution against this URL, as OkHttp's `resolve`. */
    fun resolve(link: String): HttpUrl? = runCatching {
        val b = URLBuilder(url)
        b.takeFrom(link)
        HttpUrl(b.build())
    }.getOrNull()

    override fun toString(): String = url.toString()
    override fun equals(other: Any?): Boolean = other is HttpUrl && other.url.toString() == url.toString()
    override fun hashCode(): Int = url.toString().hashCode()

    class Builder constructor(private val b: URLBuilder) {
        /** Appends `a/b/c` as three segments; a trailing slash adds an empty last segment, as OkHttp does. */
        fun addPathSegments(segments: String): Builder = apply {
            b.appendPathSegments(segments.split('/'), encodeSlash = false)
            dropDoubleEmpty()
        }

        fun addPathSegment(segment: String): Builder = apply {
            b.appendPathSegments(listOf(segment), encodeSlash = true)
            dropDoubleEmpty()
        }

        fun addQueryParameter(name: String, value: String?): Builder = apply {
            if (value == null) b.parameters.appendAll(name, emptyList()) else b.parameters.append(name, value)
        }

        fun build(): HttpUrl = HttpUrl(b.build())

        // A base ending in "/" leaves an empty segment that the next append keeps; OkHttp replaces it.
        private fun dropDoubleEmpty() {
            val segs = b.pathSegments
            if (segs.size >= 2) {
                val cleaned = segs.filterIndexed { i, s -> !(s.isEmpty() && i in 1 until segs.lastIndex) }
                if (cleaned.size != segs.size) b.pathSegments = cleaned
            }
        }
    }

    companion object {
        /** Parses an absolute http(s) URL; throws [IllegalArgumentException] when it is not one. */
        fun String.toHttpUrl(): HttpUrl = toHttpUrlOrNull() ?: throw IllegalArgumentException("Invalid URL: $this")

        /** Null unless this is an absolute http(s) URL with a valid host and port. */
        fun String.toHttpUrlOrNull(): HttpUrl? {
            val s = this
            val scheme = s.substringBefore("://", "").lowercase()
            if (scheme != "http" && scheme != "https") return null
            val rest = s.substring(scheme.length + 3)
            val authority = rest.substringBefore('/').substringBefore('?').substringBefore('#')
            val hostPort = authority.substringAfterLast('@')
            val host: String
            val portText: String?
            if (hostPort.startsWith("[")) {
                host = hostPort.substringBefore(']') + "]"
                portText = hostPort.substringAfter("]", "").removePrefix(":").takeIf { it.isNotEmpty() || hostPort.endsWith("]:") }
            } else {
                host = hostPort.substringBefore(':')
                portText = if (':' in hostPort) hostPort.substringAfter(':') else null
            }
            if (host.isEmpty() || !HOST.matches(host)) return null
            if (portText != null) {
                val p = portText.toIntOrNull() ?: return null
                if (p !in 1..65535) return null
            }
            if (rest.any { it.isWhitespace() }) return null
            return runCatching {
                val u = Url(s)
                if (u.protocol != URLProtocol.HTTP && u.protocol != URLProtocol.HTTPS) null else HttpUrl(u)
            }.getOrNull()
        }

        private val HOST = Regex("^(\\[[0-9A-Fa-f:.]+]|[A-Za-z0-9._~%!$&'()*+,;=-]+)$")
    }
}

const val JSON_MEDIA = "application/json"

/** A request body and its media type. */
class RequestBody(val bytes: ByteArray, val contentType: String?) {
    companion object {
        fun String.toRequestBody(mediaType: String? = null): RequestBody = RequestBody(encodeToByteArray(), mediaType)
        fun ByteArray.toRequestBody(mediaType: String? = null): RequestBody = RequestBody(this, mediaType)
    }
}

/** `multipart/form-data`, built in memory (the import file is a JSON export of a few MB at most). */
class MultipartForm {
    private val boundary = "schautrack-" + kotlin.random.Random.nextLong().toULong().toString(16)
    private val parts = mutableListOf<ByteArray>()

    fun field(name: String, value: String): MultipartForm = apply {
        parts += ("--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n").encodeToByteArray()
    }

    fun file(name: String, filename: String, contentType: String, bytes: ByteArray): MultipartForm = apply {
        val head = "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"; filename=\"$filename\"\r\n" +
            "Content-Type: $contentType\r\n\r\n"
        parts += head.encodeToByteArray() + bytes + "\r\n".encodeToByteArray()
    }

    fun build(): RequestBody {
        val end = "--$boundary--\r\n".encodeToByteArray()
        val all = parts.fold(ByteArray(0)) { acc, p -> acc + p } + end
        return RequestBody(all, "multipart/form-data; boundary=$boundary")
    }
}

/**
 * How long a call may wait for the server between bytes. A hung server used to hold every call
 * for 90 s (and a keyed save, retried once, for 180 s) because the AI estimate needs that long;
 * now only the calls that really take long ask for it.
 */
object Timeouts {
    /** Every call unless it asks for more. */
    const val DEFAULT_READ_MS: Long = 20_000

    /** The AI photo estimate, and the export / import of a whole account. */
    const val LONG_READ_MS: Long = 90_000
}

/**
 * One request as the transport sends it. Redirects are never followed. [readTimeoutMs] is the
 * longest silence from the server before the call fails ([Timeouts.DEFAULT_READ_MS] when null).
 */
class HttpCall(
    val method: String,
    val url: HttpUrl,
    val headers: List<Pair<String, String>> = emptyList(),
    val body: RequestBody? = null,
    val readTimeoutMs: Long? = null,
)

/** A complete response. Header names compare case-insensitively. */
class HttpReply(val code: Int, private val headers: Map<String, List<String>>, val body: ByteArray) {
    fun header(name: String): String? = headers(name).firstOrNull()
    fun headers(name: String): List<String> =
        headers.entries.filter { it.key.equals(name, ignoreCase = true) }.flatMap { it.value }

    val isSuccessful: Boolean get() = code in 200..299
    fun string(): String = body.decodeToString()
}

/** The request never got an answer: DNS, connect, TLS, timeout, a dropped connection. */
class TransportFailure(cause: Throwable?) : IOException(cause?.message, cause)

/** An open event stream: its status and headers, and its body as lines until the server closes it. */
class StreamReply(
    val code: Int,
    val contentType: String?,
    val lines: Flow<String>,
    private val headers: Map<String, List<String>> = emptyMap(),
) {
    /** The first value of header [name], compared case-insensitively. */
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull()
}

interface HttpTransport {
    /** Sends [call] and reads the whole body. Throws [TransportFailure] when no response arrived. */
    suspend fun execute(call: HttpCall): HttpReply

    /**
     * Opens [call] as a stream and hands the reply to [consume] while the
     * connection is open; a silence longer than [readTimeoutMs] fails the read.
     */
    suspend fun <T> stream(call: HttpCall, readTimeoutMs: Long, consume: suspend (StreamReply) -> T): T
}

/** The app's one transport (Android: OkHttp with the parity timeouts; iOS: NSURLSession). */
expect fun platformTransport(): HttpTransport

/**
 * A client's base: the server address [raw] (trailing slashes dropped) plus [path], or null
 * when that is no http(s) URL. An empty address must never reach `toHttpUrl()`: building
 * `"/api/v1/"` threw while the signed-in shell composed, and the app died on every launch.
 */
fun serverBase(raw: String, path: String = ""): HttpUrl? =
    if (raw.isBlank()) null else (raw.trimEnd('/') + if (path.isEmpty()) "" else "/$path").toHttpUrlOrNull()
