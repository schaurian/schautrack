package to.schauer.schautrack.data.http

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.header
import io.ktor.client.request.prepareRequest
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.readRawBytes
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.ByteArrayContent
import io.ktor.utils.io.readUTF8Line
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch

/**
 * [HttpTransport] over a Ktor client on the platform's engine. No Ktor plugin
 * touches the exchange except the timeout one: redirects are not followed,
 * cookies are handled by the callers (SessionCookieJar), and every status
 * comes back as a reply rather than an exception.
 */
class KtorTransport(
    engine: HttpClientEngine,
    /** The read timeout of a call that names none ([HttpCall.readTimeoutMs]); null keeps the engine's own. */
    val defaultReadTimeoutMs: Long? = null,
) : HttpTransport {
    private val client = HttpClient(engine) {
        followRedirects = false
        expectSuccess = false
        install(HttpTimeout)
    }

    override suspend fun execute(call: HttpCall): HttpReply = guarded {
        client.prepareRequest {
            build(call)
            (call.readTimeoutMs ?: defaultReadTimeoutMs)?.let { ms -> timeout { socketTimeoutMillis = ms } }
        }.execute { r -> HttpReply(r.status.value, r.headerMap(), r.readRawBytes()) }
    }

    /**
     * The body is read on a child coroutine and handed over line by line through a rendezvous
     * channel, so [consume] runs in the caller's own coroutine. Ktor's Darwin engine runs the
     * `execute` block on a coroutine of its own: a caller that emitted into a `flow {}` from in
     * there broke the flow's invariant, and the iOS event stream reconnected every second
     * without delivering an event (seen on the simulator, 2026-12-07).
     */
    override suspend fun <T> stream(call: HttpCall, readTimeoutMs: Long, consume: suspend (StreamReply) -> T): T = guarded {
        coroutineScope {
            val head = CompletableDeferred<Pair<Int, Map<String, List<String>>>>()
            val lines = Channel<String>(Channel.RENDEZVOUS)
            val reader = launch {
                try {
                    client.prepareRequest {
                        build(call)
                        timeout {
                            socketTimeoutMillis = readTimeoutMs
                            requestTimeoutMillis = Long.MAX_VALUE
                        }
                    }.execute { r ->
                        head.complete(r.status.value to r.headerMap())
                        val channel = r.bodyAsChannel()
                        while (true) lines.send(channel.readUTF8Line() ?: break)
                    }
                    lines.close()
                } catch (e: Throwable) {
                    // A timeout inside Ktor is a CancellationException subtype on some engines; a real cancel rethrows.
                    if (e is CancellationException && e::class.simpleName?.contains("Timeout") != true) {
                        head.cancel(e)
                        lines.cancel(e)
                        throw e
                    }
                    val failure = e as? TransportFailure ?: TransportFailure(e)
                    head.completeExceptionally(failure)
                    lines.close(failure)
                }
            }
            try {
                val (code, headers) = head.await()
                val contentType = headers.entries.firstOrNull { it.key.equals(HttpHeaders.ContentType, ignoreCase = true) }?.value?.firstOrNull()
                consume(StreamReply(code, contentType, lines.receiveAsFlow(), headers))
            } finally {
                reader.cancel()
            }
        }
    }

    private fun HttpRequestBuilder.build(call: HttpCall) {
        method = HttpMethod.parse(call.method)
        url(call.url.toString())
        for ((k, v) in call.headers) header(k, v)
        val body = call.body
        if (body != null) {
            val type = body.contentType?.let { runCatching { ContentType.parse(it) }.getOrNull() }
                ?: ContentType.Application.OctetStream
            setBody(ByteArrayContent(body.bytes, type))
        }
    }

    private fun HttpResponse.headerMap(): Map<String, List<String>> =
        headers.names().associateWith { headers.getAll(it).orEmpty() }

    private suspend fun <T> guarded(block: suspend () -> T): T = try {
        block()
    } catch (e: CancellationException) {
        // A timeout inside Ktor is a CancellationException subtype on some engines; a real cancel rethrows.
        if (e::class.simpleName?.contains("Timeout") == true) throw TransportFailure(e) else throw e
    } catch (e: TransportFailure) {
        throw e
    } catch (e: to.schauer.schautrack.data.ApiException) {
        throw e
    } catch (e: Exception) {
        throw TransportFailure(e)
    }
}
