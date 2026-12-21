package to.schauer.schautrack.ui.shell

import to.schauer.schautrack.resources.*
import androidx.compose.ui.backhandler.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import to.schauer.schautrack.cleartextAllowed
import to.schauer.schautrack.data.ServerUrl
import to.schauer.schautrack.data.api.MeClient
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.Http
import to.schauer.schautrack.data.NetworkMessage
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore
import to.schauer.schautrack.data.api.createApis
import to.schauer.schautrack.data.api.createAuthApi
import to.schauer.schautrack.data.persistSessionCookie
import to.schauer.schautrack.tokenName
import to.schauer.schautrack.ui.auth.AuthScreens
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.login.LoginScreen
import to.schauer.schautrack.ui.login.LoginViewModel
import to.schauer.schautrack.ui.settings.Gate
import to.schauer.schautrack.ui.settings.HomeViewModel
import to.schauer.schautrack.platform.LocalPlatform

/** Sign in again on the same account: the old token is revoked before the new one is minted. */
private data class Reauth(val email: String, val oldTokenId: Long, val notice: String?)

/**
 * The root: Login (and the pre-auth screens) while signed out; once signed
 * in, the `me` gate (server version, then re-scope) and the [AppShell].
 * [nav] outlives a re-auth, so the user comes back to the same route.
 */
@Composable
fun AppRoot(
    store: SessionStore,
    theme: ThemeController,
    tour: TourController,
    oidc: OidcRedirectBus,
    invites: InviteLinkBus,
) {
    // A request that never reached the server says the web's offline line, in the app's language.
    val offline = stringResource(Res.string.common__queryerror_offline)
    SideEffect { NetworkMessage.text = offline }
    var session by remember { mutableStateOf(store.load()) }
    var notice by rememberSaveable { mutableStateOf<String?>(null) }
    var loginGeneration by rememberSaveable { mutableIntStateOf(0) }
    var reauth by remember { mutableStateOf<Reauth?>(null) }
    var authScreen by remember { mutableStateOf<AuthScreen?>(null) }
    val nav = rememberNavState()
    val scopes: SessionScopes = viewModel(key = "session-scopes") { SessionScopes() }
    val invite by invites.invite.collectAsStateWithLifecycle()
    // Register on its own client needs a server; a fresh release install has
    // none until the user types one on Login (there is no default host).
    LaunchedEffect(invite) { if (invite != null && session == null && store.serverUrl.isNotBlank()) authScreen = AuthScreen.Register }

    val current = session
    val re = reauth
    if (current == null || re != null) {
        // Signed out: the last session's ViewModels (and its token) go now. A
        // re-auth keeps them until the new token arrives, so Back can return.
        if (current == null) LaunchedEffect(Unit) { scopes.end() }
        ResetNavWhileSignedOut(current == null, nav)
        val pre = authScreen
        if (pre != null && re == null) {
            BackHandler { authScreen = null }
            AuthScreens(
                pre, store.serverUrl, invite = invite, oidc = oidc,
                onNavigate = { authScreen = it }, onBack = { authScreen = null },
                onSignedIn = { s -> authScreen = null; notice = null; session = s },
            )
            return
        }
        BackHandler(enabled = re != null) { reauth = null; loginGeneration++ }
        val vm: LoginViewModel = viewModel(key = "login-$loginGeneration") {
            LoginViewModel(
                store = store,
                authFactory = { base ->
                    val auth = createAuthApi(base, Http.client)
                    if (re != null) RevokeThenMintAuth(auth, re.oldTokenId) else auth
                },
                apiFactory = { base, token -> MeClient(V1Http(base, token, Http.client)) },
                normalizeUrl = ServerUrl::normalizeServerUrlInput,
                cleartextAllowed = ::cleartextAllowed,
                tokenName = tokenName(),
            ).also { if (re != null) it.lockIdentity(re.email) }
        }
        val s by vm.state.collectAsStateWithLifecycle()
        LaunchedEffect(s.signedIn) {
            s.signedIn?.let {
                notice = null
                reauth = null
                loginGeneration++
                session = it
            }
        }
        val platform = LocalPlatform.current
        LoginScreen(vm, re?.notice ?: notice, onOpenInBrowser = { raw -> ServerUrl.normalizeServerUrlInput(raw)?.let { platform.openInBrowser(it) } })
        return
    }

    SignedIn(
        current, store, scopes, nav, theme, tour, oidc,
        onSignedOut = { note ->
            notice = note
            loginGeneration++
            session = null
        },
        onReauth = { email, tokenId, why ->
            loginGeneration++
            reauth = Reauth(email, tokenId, why)
        },
    )
}

@Composable
private fun SignedIn(
    session: Session,
    store: SessionStore,
    scopes: SessionScopes,
    nav: NavState,
    theme: ThemeController,
    tour: TourController,
    oidc: OidcRedirectBus,
    onSignedOut: (String?) -> Unit,
    onReauth: (email: String, tokenId: Long, notice: String?) -> Unit,
) {
    val scope = remember(session.token) {
        scopes.scopeFor(session.token) {
            val rejected = MutableStateFlow(false)
            SessionScope(
                session.token,
                createApis(session, Http.client, onUnauthorized = { rejected.value = true }, onSessionCookie = store::persistSessionCookie),
                rejected,
            )
        }
    }
    // Every screen ViewModel below lives in this session's store, never the activity's.
    CompositionLocalProvider(LocalViewModelStoreOwner provides scope) {
        SignedInShell(session, store, scope, nav, theme, tour, oidc, onSignedOut, onReauth)
    }
}

@Composable
private fun SignedInShell(
    session: Session,
    store: SessionStore,
    scope: SessionScope,
    nav: NavState,
    theme: ThemeController,
    tour: TourController,
    oidc: OidcRedirectBus,
    onSignedOut: (String?) -> Unit,
    onReauth: (email: String, tokenId: Long, notice: String?) -> Unit,
) {
    val platform = LocalPlatform.current
    val apis = scope.apis
    val home: HomeViewModel = viewModel(key = "home") { HomeViewModel(apis, store) }
    val hs by home.state.collectAsStateWithLifecycle()
    val rejected by scope.tokenRejected.collectAsStateWithLifecycle()
    LaunchedEffect(rejected) { if (rejected) home.expired() }
    LaunchedEffect(hs.signedOut) { if (hs.signedOut) onSignedOut(hs.signOutNote) }

    val me = hs.me
    val rescopeNotice = stringResource(Res.string.rescope_title)
    val deletedNote = stringResource(Res.string.auth__deleteaccount_accountdeletedsuccess)
    when (val gate = hs.gate) {
        Gate.Loading -> Column(Modifier.fillMaxSize().safeDrawingPadding()) { PageSkeleton(PageSkeletonVariant.Dashboard) }
        is Gate.Failed -> Column(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            ErrorState(onRetry = home::load, detail = gate.message)
        }
        is Gate.ServerTooOld -> ServerTooOldScreen(
            gate.found, gate.needed, hs.signingOut,
            onOpenInBrowser = { platform.openInBrowser(session.serverUrl) }, onSignOut = home::signOut,
        )
        is Gate.RescopeRequired -> RescopeScreen(
            onSignIn = { onReauth(me?.user?.email ?: session.email, me?.token?.id ?: session.tokenId, rescopeNotice) },
            onLater = home::skipRescope,
        )
        Gate.Ready -> {
            if (me == null) return
            // The account's language applies on every start and sign-in, as the web's App.tsx does.
            LaunchedEffect(me.user.language) { platform.applyLanguage(me.user.language) }
            val events = scope.events
            val lifecycle = LocalLifecycleOwner.current.lifecycle
            // Back in the foreground: catch up on what the closed stream missed.
            LifecycleEventEffect(Lifecycle.Event.ON_START) { scope.onForeground(home::refreshMe) }
            LaunchedEffect(scope, lifecycle) {
                // Live updates only while the app is in the foreground (Decided question 16).
                lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                    scope.relay(apis.events.events().catch { }, home::refreshMe)
                }
            }
            val pending = remember(apis) { PendingLinks(apis.links) }
            LaunchedEffect(apis) { pending.watch(this, events) }
            val incoming by pending.incoming.collectAsStateWithLifecycle()
            val services = remember(session.serverUrl) {
                ShellServices(theme, tour, oidc, session.serverUrl) { url -> platform.openInBrowser(url) }
            }
            AppShell(
                apis, me, nav, events,
                onSessionExpired = { onReauth(me.user.email, me.token.id, null) },
                services = services,
                pendingIncoming = incoming,
                signingOut = hs.signingOut,
                onSignOut = home::signOut,
                onMeChanged = home::setMe,
                onAccountDeleted = { home.accountDeleted(deletedNote) },
                linkArrivals = pending.arrivals,
            )
        }
    }
}
