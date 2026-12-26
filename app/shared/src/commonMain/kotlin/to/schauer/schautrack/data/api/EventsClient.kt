package to.schauer.schautrack.data.api

import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.HttpCall
import to.schauer.schautrack.data.http.TransportFailure
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.ServerEvent

/**
 * GET /api/v1/events, read as server-sent events. Each connection's events are emitted
 * (minus `ping`); when it drops, the flow waits [backoffMs] (1, 2, 5, 10 s,
 * then 30 s; reset by the server's `ready`) and reconnects. A 401/403 ends the
 * flow with [ApiException]: retrying a dead token only burns requests.
 *
 * A refusal that says when to come back is honoured: the server caps the
 * streams per account (429 `too-many-streams`, `Retry-After: 30`), and any
 * other refusal (a 503 from a draining replica) may carry `Retry-After` too. The flow then waits at least that long (a 429
 * without the header waits [REFUSED_DEFAULT_MS]), never less than the backoff,
 * so a full cap is not hammered once a second.
 */
class EventsClient(
    private val http: V1Http,
    private val backoffMs: List<Long> = BACKOFF_MS,
    private val sleep: suspend (Long) -> Unit = { delay(it) },
) : EventsApi {

    override fun events(): Flow<ServerEvent> = flow {
        var attempt = 0
        while (true) {
            var wait = 0L
            try {
                wait = connectOnce { e ->
                    if (e.name == "ready") attempt = 0
                    emit(e)
                }
            } catch (e: ApiException) {
                if (e.status == 401 || e.status == 403) throw e
            } catch (e: TransportFailure) {
                // Dropped or never connected: back off and reconnect.
            }
            sleep(maxOf(wait, backoffMs[attempt.coerceAtMost(backoffMs.lastIndex)]))
            attempt++
        }
    }

    /**
     * One connection, read until the server closes it. A non-2xx answer or a
     * body that is not `text/event-stream` ends it like a drop (okhttp-sse's
     * rules); 401/403 end it with [ApiException]. Returns how long the server
     * asked to wait before the next try (0 when it did not).
     */
    private suspend fun connectOnce(onEvent: suspend (ServerEvent) -> Unit): Long {
        val call = HttpCall("GET", http.url("events"), listOf(http.authorization(), "Accept" to "text/event-stream"))
        // The server pings every 25 s, so a read gap past 60 s means the stream is dead.
        return http.transport.stream(call, readTimeoutMs = 60_000) { r ->
            if (r.code == 401) http.unauthorized()
            if (r.code == 401 || r.code == 403) throw ApiException(r.code, null, "The event stream was refused (${r.code}).")
            val retryAfter = retryAfterMs(r.header("Retry-After"))
            if (r.code == 429) return@stream retryAfter ?: REFUSED_DEFAULT_MS
            if (r.code !in 200..299) return@stream retryAfter ?: 0L
            if (r.contentType?.lowercase()?.startsWith("text/event-stream") != true) return@stream 0L
            var type: String? = null
            val data = StringBuilder()
            var hasData = false
            r.lines.collect { line ->
                when {
                    line.isEmpty() -> {
                        if (hasData) parse(type, data.toString())?.let { onEvent(it) }
                        type = null
                        data.clear()
                        hasData = false
                    }
                    line.startsWith(":") -> Unit
                    else -> {
                        val field = line.substringBefore(':')
                        val value = if (':' in line) line.substringAfter(':').removePrefix(" ") else ""
                        when (field) {
                            "event" -> type = value
                            "data" -> {
                                if (hasData) data.append('\n')
                                data.append(value)
                                hasData = true
                            }
                        }
                    }
                }
            }
            0L
        }
    }

    companion object {
        val BACKOFF_MS = listOf(1_000L, 2_000L, 5_000L, 10_000L, 30_000L)

        /** A 429 without `Retry-After`: what the server's stream cap sends anyway. */
        const val REFUSED_DEFAULT_MS = 30_000L

        /** The longest `Retry-After` taken at its word; a resume reconnects sooner anyway. */
        const val RETRY_AFTER_MAX_MS = 10 * 60_000L

        /** `Retry-After` in delta-seconds as milliseconds (capped); null when absent or an HTTP-date. */
        fun retryAfterMs(value: String?): Long? {
            val seconds = value?.trim()?.toLongOrNull()?.takeIf { it >= 0 } ?: return null
            return (seconds.coerceAtMost(RETRY_AFTER_MAX_MS / 1_000)) * 1_000
        }

        /** `event: <name>` + `data: {"sourceUserId":7,…}` → [ServerEvent]; `ping` → null. */
        fun parse(type: String?, data: String): ServerEvent? {
            val name = type ?: "message"
            if (name == "ping") return null
            val source = runCatching {
                (ApiJson.parseToJsonElement(data).jsonObject["sourceUserId"] as? JsonPrimitive)?.contentOrNull?.toLongOrNull()
            }.getOrNull()
            return ServerEvent(name, source)
        }
    }
}
