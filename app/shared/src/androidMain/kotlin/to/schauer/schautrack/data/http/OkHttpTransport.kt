package to.schauer.schautrack.data.http

import io.ktor.client.engine.okhttp.OkHttp
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

/** Ktor on this OkHttpClient: its timeouts, TLS and proxy behaviour stay the app's. */
fun OkHttpClient.asTransport(): HttpTransport = KtorTransport(OkHttp.create { preconfigured = this@asTransport })

actual fun platformTransport(): HttpTransport = OkHttpClient.Builder()
    .connectTimeout(15, TimeUnit.SECONDS)
    .readTimeout(90, TimeUnit.SECONDS) // AI estimates can take a while
    .writeTimeout(60, TimeUnit.SECONDS)
    .build()
    .asTransport()
