package to.schauer.schautrack.data.api

import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.http.SessionCookieJar
import to.schauer.schautrack.data.http.SessionHttp
import to.schauer.schautrack.data.http.V1Http

/**
 * Wires every API for one signed-in [session]: v1 with its bearer token, the
 * session surface with its persisted cookie. [onSessionCookie] receives a
 * rotated cookie to persist (`SessionStore.persistSessionCookie`);
 * [onUnauthorized] fires when the token is rejected.
 */
fun createApis(
    session: Session,
    http: OkHttpClient,
    onUnauthorized: () -> Unit = {},
    onSessionCookie: (String?) -> Unit = {},
): Apis {
    val v1 = V1Http(session.serverUrl, session.token, http, onUnauthorized)
    val jar = SessionCookieJar(session.serverUrl.trimEnd('/').toHttpUrl(), session.sessionCookie, onSessionCookie)
    val sess = SessionHttp(session.serverUrl, http, jar)
    return Apis(
        me = MeClient(v1),
        days = DaysClient(v1),
        entries = EntriesClient(v1),
        weight = WeightClient(v1),
        foods = FoodsClient(v1),
        todos = TodosClient(v1),
        notes = NotesClient(v1),
        plan = PlanClient(v1),
        links = LinksClient(v1),
        events = EventsClient(v1),
        auth = SessionAuthClient(sess),
        stepUp = StepUpClient(sess),
        account = AccountClient(sess),
        admin = AdminClient(sess),
    )
}

/** A session client for signing in (no token yet): a fresh cookie jar on [serverUrl]. */
fun createAuthApi(serverUrl: String, http: OkHttpClient, onSessionCookie: (String?) -> Unit = {}): AuthApi {
    val jar = SessionCookieJar(serverUrl.trimEnd('/').toHttpUrl(), null, onSessionCookie)
    return SessionAuthClient(SessionHttp(serverUrl, http, jar))
}
