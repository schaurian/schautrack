package to.schauer.schautrack.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import to.schauer.schautrack.data.Session
import to.schauer.schautrack.data.SessionStore

@OptIn(ExperimentalCoroutinesApi::class)
class MainDispatcherRule : TestWatcher() {
    override fun starting(description: Description) = Dispatchers.setMain(UnconfinedTestDispatcher())
    override fun finished(description: Description) = Dispatchers.resetMain()
}

class FakeStore(override var serverUrl: String = "https://production.schautrack.com") : SessionStore {
    var saved: Session? = null
    var cleared = false
    override var themePref: String = "system"
    override var darkBase: String = "#1A1A1A"
    override var appLanguage: String? = null
    override var lastScopes: List<String> = emptyList()
    override fun load() = saved
    override fun save(session: Session) { saved = session; serverUrl = session.serverUrl }
    override fun clear() { saved = null; cleared = true; lastScopes = emptyList() }
}
