package to.schauer.schautrack.data.api

import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flow
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import okhttp3.Request
import okhttp3.Response
import okhttp3.sse.EventSource
import okhttp3.sse.EventSourceListener
import okhttp3.sse.EventSources
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.ServerEvent
import java.util.concurrent.TimeUnit

/**
 * GET /api/v1/events over okhttp-sse. Each connection's events are emitted
 * (minus `ping`); when it drops, the flow waits [backoffMs] (1, 2, 5, 10 s,
 * then 30 s; reset by the server's `ready`) and reconnects. A 401/403 ends the
 * flow with [ApiException]: retrying a dead token only burns requests.
 */
class EventsClient(
    private val http: V1Http,
    private val backoffMs: List<Long> = BACKOFF_MS,
    private val sleep: suspend (Long) -> Unit = { delay(it) },
) : EventsApi {

    // The server pings every 25 s, so a read gap past 60 s means the stream is dead.
    private val client = http.client.newBuilder().readTimeout(60, TimeUnit.SECONDS).build()

    override fun events(): Flow<ServerEvent> = flow {
        var attempt = 0
        while (true) {
            try {
                connectOnce().collect { e ->
                    if (e.name == "ready") attempt = 0
                    emit(e)
                }
            } catch (e: ApiException) {
                if (e.status == 401 || e.status == 403) throw e
            }
            sleep(backoffMs[attempt.coerceAtMost(backoffMs.lastIndex)])
            attempt++
        }
    }

    private fun connectOnce(): Flow<ServerEvent> = callbackFlow {
        val request = http.authorize(Request.Builder().url(http.url("events")))
            .header("Accept", "text/event-stream")
            .build()
        val listener = object : EventSourceListener() {
            override fun onEvent(eventSource: EventSource, id: String?, type: String?, data: String) {
                parse(type, data)?.let { trySend(it) }
            }

            override fun onClosed(eventSource: EventSource) {
                close()
            }

            override fun onFailure(eventSource: EventSource, t: Throwable?, response: Response?) {
                val code = response?.code
                if (code == 401) http.unauthorized()
                close(if (code == 401 || code == 403) ApiException(code, null, "The event stream was refused ($code).") else null)
            }
        }
        val source = EventSources.createFactory(client).newEventSource(request, listener)
        awaitClose { source.cancel() }
    }

    companion object {
        val BACKOFF_MS = listOf(1_000L, 2_000L, 5_000L, 10_000L, 30_000L)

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
