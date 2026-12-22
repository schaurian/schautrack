package to.schauer.schautrack.data.http

import io.ktor.client.engine.okhttp.OkHttp
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

/** Ktor on this OkHttpClient: its timeouts (unless a call names its own), TLS and proxy behaviour stay the app's. */
fun OkHttpClient.asTransport(defaultReadTimeoutMs: Long? = null): HttpTransport =
    KtorTransport(OkHttp.create { preconfigured = this@asTransport }, defaultReadTimeoutMs)

actual fun platformTransport(): HttpTransport = OkHttpClient.Builder()
    .connectTimeout(15, TimeUnit.SECONDS)
    // The fallback only: KtorTransport sets each call's own (Timeouts; 90 s only for the AI estimate, export, import).
    .readTimeout(Timeouts.DEFAULT_READ_MS, TimeUnit.MILLISECONDS)
    .writeTimeout(60, TimeUnit.SECONDS)
    .build()
    .asTransport(Timeouts.DEFAULT_READ_MS)
