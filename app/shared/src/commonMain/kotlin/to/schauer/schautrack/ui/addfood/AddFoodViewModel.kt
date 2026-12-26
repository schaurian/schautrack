package to.schauer.schautrack.ui.addfood

import to.schauer.schautrack.data.isAfter
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import to.schauer.schautrack.data.ApiException
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.DESCRIBE_SERVER_VERSION
import to.schauer.schautrack.ui.shell.VersionCheck
import to.schauer.schautrack.ui.shell.checkServerVersion
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.AiUsage
import to.schauer.schautrack.data.model.MePatch
import to.schauer.schautrack.data.model.BarcodeFood
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.EntryCreate
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import kotlinx.io.IOException
import kotlinx.datetime.LocalDate
import kotlin.math.roundToInt

/** The sheet's bodies; one shows at a time and Back returns to [Manual]. */
/** [Manage] is the saved-foods manager, reached from Saved (the web's Manage; review r1 #12). */
enum class AddFoodView { Manual, Scan, Photo, Describe, Saved, Manage }

/** The web's QuantityStepper range (1–99), for the form's Qty and a chip's quantity. */
const val MAX_QUANTITY = 99

/** Amount fields start empty with no "0" hint: a grey 0 read as a value already entered (design review r1 #18). */
val AMOUNT_PLACEHOLDER: String? = null

/** The manual form as typed: amounts are expressions, evaluated on Track. */
data class ManualForm(
    val name: String = "",
    val calories: String = "",
    val macros: Map<Metric, String> = emptyMap(),
    val quantity: String = "1",
) {
    val qty: Int get() = quantity.toIntOrNull()?.coerceIn(1, MAX_QUANTITY) ?: 1
}

/** [ManualForm] and the picked date as saved; see [AddFoodViewModel.draft]. */
@Serializable
private data class AddFoodDraft(
    val name: String = "",
    val calories: String = "",
    val macros: Map<String, String> = emptyMap(),
    val quantity: String = "1",
    val date: String = "",
)

/** Saved foods of one owner: null [ownerId] = mine. */
data class SavedGroup(val ownerId: Long?, val ownerName: String?, val foods: List<SavedFood>)

enum class BarcodeError { Invalid, NotFound, NoCalories, LookupFailed, Camera }

sealed interface BarcodePhase {
    data object Idle : BarcodePhase
    data class LookingUp(val code: String) : BarcodePhase
    data class Found(val code: String, val food: BarcodeFood, val grams: String) : BarcodePhase
    data class Failed(val error: BarcodeError, val note: String? = null) : BarcodePhase
}

enum class PhotoError { Process, Estimation }

/** Why a description estimate failed, each with its own wording. */
enum class DescribeError {
    /** Anything else: "Estimation failed. Please try again." */
    Generic,
    /** The model found no food in the text (the server's 400 "Could not identify food in the description."). */
    NoFood,
    /** Today's AI allowance ran out meanwhile (429 `ai-daily-limit`). */
    Limit,
    /** A server before [to.schauer.schautrack.data.DESCRIBE_SERVER_VERSION] that still wants a photo. */
    ServerTooOld,
}

/** The Describe view's step (the web's AIDescribePanel phases). */
sealed interface DescribePhase {
    data object Input : DescribePhase
    data object Loading : DescribePhase
    /** The answer's items to review; [itemCount] is how many the AI gave, [food] its name for the meal. */
    data class Review(val food: String?, val rows: List<ReviewRow>, val itemCount: Int) : DescribePhase
    data class Failed(val error: DescribeError) : DescribePhase
}

data class AddFoodState(
    val view: AddFoodView = AddFoodView.Manual,
    val form: ManualForm = ManualForm(),
    /** Field errors by "calories" or a macro's key. */
    val errors: Map<String, FieldCheck> = emptyMap(),
    val saving: Boolean = false,
    /** "Save as quick-add" is running. */
    val savingFood: Boolean = false,
    val ai: AiUsage = AiUsage(),
    val photo: String? = null,
    val photoContext: String = "",
    val estimating: Boolean = false,
    val photoError: PhotoError? = null,
    /** The photo consent is being saved / failed to save. */
    val consenting: Boolean = false,
    val consentFailed: Boolean = false,
    val confidence: String? = null,
    /** The meal as typed or dictated in Describe; kept across Edit description. */
    val describeText: String = "",
    val describe: DescribePhase = DescribePhase.Input,
    val barcode: BarcodePhase = BarcodePhase.Idle,
    val manualCode: String = "",
    val savedLoading: Boolean = false,
    val savedFailed: Boolean = false,
    val saved: List<SavedGroup> = emptyList(),
    val search: String = "",
    val tracking: Long? = null,
    /** The quick-add chip whose quantity picker is open (long press). */
    val quantityFor: SavedFood? = null,
    /** Whose food [quantityFor] is: null = yours, else the friend's id (their food is logged as an entry). */
    val quantityOwner: Long? = null,
    val chipQuantity: String = "1",
) {
    val own: List<SavedFood> get() = saved.firstOrNull { it.ownerId == null }?.foods.orEmpty()

    /** Today's AI allowance is spent (`remaining == 0`; null = unlimited): the estimate is shown but disabled. */
    val aiBlocked: Boolean get() = ai.remaining == 0

    /**
     * First use: nothing is picked or sent before the user agrees, once, to send
     * photos to the named provider (App Store 5.1.2, GDPR Art. 7). Consent names
     * a provider, so a switched provider asks again (the server compares).
     */
    val photoConsentNeeded: Boolean get() = ai.provider != null && !ai.photoConsent
}

/** One-shot outcomes the sheet turns into toasts (it holds the string resources). */
sealed interface AddFoodMessage {
    /** An entry was logged: close the sheet; the toast's Undo deletes [entry]. [viaSaved]: from a saved food. */
    data class Tracked(val name: String?, val quantity: Int, val viaSaved: Boolean, val entry: Entry) : AddFoodMessage
    data class SavedQuickAdd(val name: String) : AddFoodMessage
    data class Failed(val kind: FailKind, val detail: String?) : AddFoodMessage
    data object SessionExpired : AddFoodMessage
}

enum class FailKind { Track, SaveFood, TrackSaved }

/**
 * Add food (L2) for the viewed day ([date] once picked): the manual form with amount
 * expressions, the AI photo estimate (gated by `server.features.ai_estimate`,
 * the `ai:estimate` scope and the daily allowance), the barcode lookup, and
 * saved foods (mine plus friends' shared ones, Decided question 15).
 */
class AddFoodViewModel(
    private val apis: Apis,
    initialMe: Me,
    private val viewedDate: LocalDate,
    private val decimalComma: Boolean = AmountExpression.localeUsesDecimalComma(),
    private val newKey: () -> String = { kotlin.uuid.Uuid.random().toString() },
) : ViewModel() {

    /**
     * The account as the shell last read it. The ViewModel lives for the whole session (keyed
     * by day), so settings changed since it was made (a macro, auto-calc, AI) arrive through
     * [setMe]; snapshot state, so the sheet recomposes where it reads them.
     */
    private var account: Me by mutableStateOf(initialMe)

    fun setMe(me: Me) {
        if (me == account) return
        account = me
        _state.update { it.copy(ai = me.user.ai) }
    }

    /** The server's today: the latest day the date field offers. */
    val today: LocalDate get() = runCatching { LocalDate.parse(account.server.today) }.getOrDefault(viewedDate).let { maxOf(it, viewedDate) }

    private val _date = MutableStateFlow(viewedDate)

    /**
     * The day the entry goes to: the viewed day until the user picks another
     * in the form (the web's `dateTouched`); kept with the draft.
     */
    val date: StateFlow<LocalDate> = _date.asStateFlow()

    fun setDate(d: LocalDate) {
        _date.value = if (d.isAfter(today)) today else d
    }

    val caloriesEnabled: Boolean get() = account.user.enabled.calories
    val enabledMacros: List<Metric> get() = Metric.macros.filter { account.user.enabled[it] }
    val autoCalc: Boolean get() = account.features.autoCalcCalories
    /**
     * The Photo method shows with the feature and the scope, and when the
     * account has a key to estimate with: the server reports a cap of 0 for an
     * account without one (the web hides its AI button then too). A spent
     * positive cap still shows Photo, disabled with the limit text.
     */
    val aiAvailable: Boolean get() = account.server.features.aiEstimate && AI_SCOPE in account.token.scopes && account.user.ai.dailyLimit != 0
    val barcodeAvailable: Boolean get() = account.server.features.barcode

    /**
     * Describe shows where Photo does, on a server that takes a description:
     * there is no feature flag for it, so the version decides (an older server
     * would 400 every request with "Invalid image data").
     */
    val describeAvailable: Boolean get() = aiAvailable && describeSupported(account.server.version)

    private val _state = MutableStateFlow(AddFoodState(ai = initialMe.user.ai))
    val state: StateFlow<AddFoodState> = _state.asStateFlow()

    /**
     * Which opening of the sheet this is; [onOpen] bumps it on every reopen. A result is
     * tagged with the opening that asked for it and dropped if the sheet was closed since:
     * a Track that landed after a swipe-away used to wait in the buffer and close the
     * next sheet with "Entry tracked".
     */
    private var opening = 0
    private val _messages = Channel<Pair<Int, AddFoodMessage>>(Channel.BUFFERED)
    val messages: Flow<AddFoodMessage> = _messages.receiveAsFlow().filter { it.first == opening }.map { it.second }

    private suspend fun send(m: AddFoodMessage, at: Int = opening) = _messages.send(at to m)

    /** One key per manual entry, reused on retry so a timed-out POST cannot log the meal twice. */
    private var entryKey = newKey()

    /** One key per photo: a retried estimate must not spend the AI allowance twice. */
    private var estimateKey = newKey()

    /**
     * One key per description: a retry of the same text reuses it (one charge);
     * a changed text gets a new one, since the server would replay the old answer.
     */
    private var describeKey = newKey()

    /** Bumped when Describe is left, so an answer that lands after Back is dropped. */
    private var describeSession = 0

    val debouncer = BarcodeDebouncer()

    private var opened = false

    init {
        loadSaved()
    }

    /**
     * The sheet (re)opened: the ViewModel outlives a closed sheet (it is
     * keyed by day in the activity's store), so a reopen starts on Manual with
     * fresh saved foods. Typed form values are kept, like a draft.
     */
    fun onOpen() {
        if (!opened) {
            opened = true
            return
        }
        opening++
        describeSession++
        // A date picked without typing anything is no draft (draft() keeps nothing): back to the viewed day.
        if (_state.value.form == ManualForm()) _date.value = viewedDate
        debouncer.reset()
        _state.update {
            it.copy(
                view = AddFoodView.Manual, barcode = BarcodePhase.Idle, manualCode = "", photo = null, photoError = null,
                quantityFor = null, search = "", tracking = null, describeText = "", describe = DescribePhase.Input,
            )
        }
        loadSaved()
    }

    fun show(view: AddFoodView) {
        _state.update { it.copy(view = view) }
        if (view == AddFoodView.Saved && _state.value.saved.isEmpty()) loadSaved()
    }

    /** Back inside the sheet: another view returns to Manual; false when Manual already shows. */
    fun back(): Boolean {
        if (_state.value.quantityFor != null) {
            _state.update { it.copy(quantityFor = null) }
            return true
        }
        if (_state.value.view == AddFoodView.Manual) return false
        if (_state.value.view == AddFoodView.Manage) {
            // Back from the manager is the Saved list again, re-read with the edits.
            _state.update { it.copy(view = AddFoodView.Saved) }
            loadSaved()
            return true
        }
        if (_state.value.view == AddFoodView.Describe) leaveDescribe()
        _state.update { it.copy(view = AddFoodView.Manual) }
        return true
    }

    // ---- draft: kept across process death by the sheet (AddFoodSheet, NavState.keep) ----

    /** The typed form and the picked date as text; null while nothing is typed (Track empties the form). */
    fun draft(): String? {
        val f = _state.value.form
        val d = _date.value
        if (f == ManualForm()) return null
        return ApiJson.encodeToString(
            AddFoodDraft.serializer(),
            AddFoodDraft(f.name, f.calories, f.macros.mapKeys { it.key.key }, f.quantity, d.toString()),
        )
    }

    /** Puts a [draft] back (the sheet reopened after the process was killed). Unreadable text is ignored. */
    fun restoreDraft(text: String) {
        val d = runCatching { ApiJson.decodeFromString(AddFoodDraft.serializer(), text) }.getOrNull() ?: return
        val macros = d.macros.mapNotNull { (k, v) -> Metric.entries.firstOrNull { it.key == k }?.let { it to v } }.toMap()
        onForm(ManualForm(d.name, d.calories, macros, d.quantity))
        runCatching { LocalDate.parse(d.date) }.getOrNull()?.let(::setDate)
    }

    // ---- manual ----

    fun onForm(form: ManualForm) {
        _state.update { s ->
            val changed = buildSet {
                if (form.calories != s.form.calories) add("calories")
                for (m in enabledMacros) if (form.macros[m] != s.form.macros[m]) add(m.key)
            }
            // A quantity change re-checks every flagged field (12.5 × 2 may now fit).
            val kept = if (form.qty != s.form.qty) recheck(s.errors, form) else s.errors - changed - COMPUTED
            s.copy(form = form, errors = kept)
        }
    }

    private fun recheck(errors: Map<String, FieldCheck>, form: ManualForm): Map<String, FieldCheck> =
        validate(form).filterKeys { it in errors }

    /** Every field's result; only failures are kept. */
    private fun validate(form: ManualForm): Map<String, FieldCheck> = buildMap {
        if (caloriesEnabled && !autoCalc) {
            val r = checkAmount(AmountField.Calories, form.calories, form.qty, decimalComma)
            if (r !is FieldCheck.Ok) put("calories", r)
        }
        for (m in enabledMacros) {
            val r = checkAmount(AmountField.Macro, form.macros[m].orEmpty(), form.qty, decimalComma)
            if (r !is FieldCheck.Ok) put(m.key, r)
        }
    }

    private fun total(field: AmountField, raw: String?, qty: Int): Int? =
        (checkAmount(field, raw.orEmpty(), qty, decimalComma) as? FieldCheck.Ok)?.total

    /** Calories from macros under auto-calc (protein×4 + carbs×4 + fat×9), as the web previews them. */
    fun computedCalories(form: ManualForm = _state.value.form): Int? {
        if (!autoCalc) return null
        val p = total(AmountField.Macro, form.macros[Metric.Protein], form.qty) ?: 0
        val c = total(AmountField.Macro, form.macros[Metric.Carbs], form.qty) ?: 0
        val f = total(AmountField.Macro, form.macros[Metric.Fat], form.qty) ?: 0
        return if (p == 0 && c == 0 && f == 0) null else p * 4 + c * 4 + f * 9
    }

    /** Track is enabled once a value is typed (the web's `hasInput`). */
    fun hasInput(form: ManualForm = _state.value.form): Boolean =
        (!autoCalc && form.calories.isNotBlank()) || computedCalories(form) != null ||
            enabledMacros.any { !form.macros[it].isNullOrBlank() }

    fun track() {
        val s = _state.value
        if (s.saving || !hasInput(s.form)) return
        val errors = validate(s.form)
        val computed = computedCalories(s.form)
        if (errors.isEmpty() && computed != null && computed > AmountField.Calories.max) {
            _state.update { it.copy(errors = mapOf(COMPUTED to FieldCheck.Range(AmountField.Calories.min, AmountField.Calories.max))) }
            return
        }
        if (errors.isNotEmpty()) {
            _state.update { it.copy(errors = errors) }
            return
        }
        val q = s.form.qty
        val body = entryBody(
            name = s.form.name,
            calories = total(AmountField.Calories, s.form.calories, q),
            macros = enabledMacros.associateWith { total(AmountField.Macro, s.form.macros[it], q) },
        )
        _state.update { it.copy(saving = true, errors = emptyMap()) }
        val at = opening
        viewModelScope.launch {
            val entry = try {
                apis.entries.create(body, entryKey)
            } catch (e: Exception) {
                _state.update { it.copy(saving = false) }
                fail(e, FailKind.Track, at)
                return@launch
            }
            entryKey = newKey()
            _state.update { it.copy(saving = false, form = ManualForm(), confidence = null) }
            // The next entry goes to the viewed day again, as the web's fresh form does.
            _date.value = viewedDate
            send(AddFoodMessage.Tracked(entry.name, 1, viaSaved = false, entry = entry), at)
        }
    }

    /**
     * The POST /entries body. Under auto-calc the server computes calories from
     * the macros, so calories are never sent (plan L2; M-L2-3).
     */
    fun entryBody(name: String?, calories: Int?, macros: Map<Metric, Int?>): EntryCreate {
        val cal = if (autoCalc) null else calories
        fun m(metric: Metric): Optional<Int> = macros[metric]?.let { Optional.Value(it) } ?: Optional.Absent
        return EntryCreate(
            calories = cal?.let { Optional.Value(it) } ?: Optional.Absent,
            name = name?.trim()?.takeIf { it.isNotEmpty() }?.let { Optional.Value(it) } ?: Optional.Absent,
            date = Optional.Value(_date.value.toString()),
            protein = m(Metric.Protein),
            carbs = m(Metric.Carbs),
            fat = m(Metric.Fat),
            fiber = m(Metric.Fiber),
            sugar = m(Metric.Sugar),
        )
    }

    /** The web's `canSaveAsFood`: a name and something typed. */
    fun canSaveAsFood(form: ManualForm = _state.value.form): Boolean = form.name.isNotBlank() && hasInput(form)

    /**
     * The web's "Save as quick-add" button: saves the form as a saved food at
     * once (one portion, unscaled by Qty), without tracking anything.
     */
    fun saveAsFood() {
        val s = _state.value
        if (s.savingFood || !canSaveAsFood(s.form)) return
        _state.update { it.copy(savingFood = true) }
        viewModelScope.launch {
            try {
                saveFormAsFood(s.form)
            } finally {
                _state.update { it.copy(savingFood = false) }
            }
        }
    }

    private suspend fun saveFormAsFood(form: ManualForm) {
        val cal = if (autoCalc) computedCalories(form.copy(quantity = "1")) else total(AmountField.Calories, form.calories, 1)
        fun m(metric: Metric): Optional<Int> =
            (if (metric in enabledMacros) total(AmountField.Macro, form.macros[metric], 1) else null)?.let { Optional.Value(it) } ?: Optional.Absent
        val input = SavedFoodInput(
            name = form.name.trim(),
            calories = cal?.let { Optional.Value(it) } ?: Optional.Absent,
            protein = m(Metric.Protein), carbs = m(Metric.Carbs), fat = m(Metric.Fat), fiber = m(Metric.Fiber), sugar = m(Metric.Sugar),
        )
        try {
            apis.foods.create(input, newKey())
            send(AddFoodMessage.SavedQuickAdd(input.name))
        } catch (e: Exception) {
            fail(e, FailKind.SaveFood)
        }
    }

    // ---- photo ----

    fun setPhoto(dataUri: String?) {
        estimateKey = newKey()
        _state.update { it.copy(photo = dataUri, photoError = if (dataUri == null) PhotoError.Process else null) }
    }

    fun setPhotoContext(text: String) = _state.update { it.copy(photoContext = text) }

    /**
     * Sends the photo for an estimate. Refused without the feature and the
     * scope, and when today's allowance is spent (`remaining == 0`, plan
     * M-L2-1): every call costs the operator money and a slot of the cap.
     */
    fun estimate() {
        val s = _state.value
        val photo = s.photo ?: return
        if (!aiAvailable || s.aiBlocked || s.estimating || s.photoConsentNeeded) return
        _state.update { it.copy(estimating = true, photoError = null) }
        viewModelScope.launch {
            try {
                val est = apis.foods.estimate(photo, s.photoContext.takeIf { it.isNotBlank() }, estimateKey)
                estimateKey = newKey()
                _state.update { st ->
                    val macros = st.form.macros.toMutableMap()
                    for (m in enabledMacros) est.macros[m]?.takeIf { it != 0 }?.let { macros[m] = it.toString() }
                    st.copy(
                        estimating = false, view = AddFoodView.Manual, photo = null, photoContext = "",
                        confidence = est.confidence,
                        form = st.form.copy(
                            name = est.food ?: st.form.name,
                            calories = est.calories?.takeIf { it != 0 }?.toString() ?: st.form.calories,
                            macros = macros,
                        ),
                        errors = emptyMap(),
                    )
                }
            } catch (e: Exception) {
                if (e is ApiException && e.isUnauthorized) send(AddFoodMessage.SessionExpired)
                _state.update { it.copy(estimating = false, photoError = PhotoError.Estimation) }
            }
            refreshUsage()
        }
    }

    /** "Agree and continue": records the consent on the server; the photo view opens once it is stored. */
    fun consentToPhotos() {
        if (_state.value.consenting) return
        _state.update { it.copy(consenting = true, consentFailed = false) }
        viewModelScope.launch {
            try {
                val me = apis.me.patch(MePatch(aiPhotoConsent = Optional.Value(true)))
                _state.update { it.copy(consenting = false, ai = me.user.ai) }
            } catch (e: Exception) {
                if (e is ApiException && e.isUnauthorized) send(AddFoodMessage.SessionExpired)
                _state.update { it.copy(consenting = false, consentFailed = true) }
            }
        }
    }

    /** Re-reads `me.user.ai` so "used / limit" is the server's count after an estimate. */
    private suspend fun refreshUsage() {
        try {
            val me = apis.me.me()
            _state.update { it.copy(ai = me.user.ai) }
        } catch (_: Exception) {
        }
    }

    // ---- describe ----

    fun setDescribeText(text: String) {
        if (text != _state.value.describeText) describeKey = newKey()
        _state.update { it.copy(describeText = text) }
    }

    /** The text is sendable: something besides spaces, and within the server's cap. */
    fun canDescribe(s: AddFoodState = _state.value): Boolean {
        val t = s.describeText.trim()
        return t.isNotEmpty() && descriptionLength(t) <= MAX_DESCRIPTION_CHARS
    }

    /**
     * Sends the description for an estimate with items. Refused, as a photo is,
     * without the feature, the scope and a supporting server, before consent, and
     * when today's allowance is spent: every call costs the operator money.
     */
    fun describe() {
        val s = _state.value
        if (!describeAvailable || s.aiBlocked || s.photoConsentNeeded || s.describe == DescribePhase.Loading || !canDescribe(s)) return
        val session = describeSession
        _state.update { it.copy(describe = DescribePhase.Loading) }
        viewModelScope.launch {
            val next: DescribePhase = try {
                val est = apis.foods.describe(s.describeText.trim(), describeKey)
                describeKey = newKey()
                if (est.calories == null) {
                    DescribePhase.Failed(DescribeError.Generic)
                } else if (est.items.isEmpty()) {
                    // No breakdown (an older model or proxy): the totals go straight to the form.
                    if (session == describeSession) fillForm(est.food, est.calories, est.macros.mapValues { it.value }, est.confidence)
                    null
                } else {
                    DescribePhase.Review(est.food, est.items.mapIndexed { i, item -> ReviewRow(i, item, AddFoodViewModel.formatGrams(item.grams)) }, est.items.size)
                }
            } catch (e: Exception) {
                if (e is ApiException && e.isUnauthorized) send(AddFoodMessage.SessionExpired)
                DescribePhase.Failed(describeError(e))
            } ?: DescribePhase.Input
            // Every answer was billed, so the count is re-read even when it is dropped.
            refreshUsage()
            if (session == describeSession) _state.update { it.copy(describe = next) }
        }
    }

    fun setItemGrams(key: Int, text: String) = _state.update { s ->
        val r = s.describe as? DescribePhase.Review ?: return@update s
        s.copy(describe = r.copy(rows = r.rows.map { if (it.key == key) it.copy(text = text.take(12)) else it }))
    }

    fun removeItem(key: Int) = _state.update { s ->
        val r = s.describe as? DescribePhase.Review ?: return@update s
        s.copy(describe = r.copy(rows = r.rows.filter { it.key != key }))
    }

    /** The reviewed rows' totals over the macros this account tracks. */
    fun describeTotals(r: DescribePhase.Review): ItemTotals = sumItems(r.rows, enabledMacros)

    /**
     * "Use these values": the totals fill the form, where the entry is reviewed
     * and tracked as after a photo. The AI's own name fits only while every item
     * is kept; once one is removed the remaining names say what is left.
     */
    fun useDescribed() {
        val r = _state.value.describe as? DescribePhase.Review ?: return
        if (r.rows.isEmpty() || r.rows.any { it.invalid }) return
        val t = describeTotals(r)
        val name = if (r.rows.size == r.itemCount && !r.food.isNullOrBlank()) r.food else r.rows.joinToString(", ") { it.item.name }
        fillForm(name.take(120), t.calories, t.macros, null)
    }

    /** "Edit description": back to the text, as typed. */
    fun editDescription() = _state.update { it.copy(describe = DescribePhase.Input) }

    private fun fillForm(name: String?, calories: Int, macros: Map<Metric, Int>, confidence: String?) {
        _state.update { st ->
            val m = st.form.macros.toMutableMap()
            for (metric in enabledMacros) macros[metric]?.let { m[metric] = it.toString() }
            st.copy(
                view = AddFoodView.Manual, describe = DescribePhase.Input, describeText = "", confidence = confidence,
                form = st.form.copy(name = name ?: st.form.name, calories = calories.toString(), macros = m),
                errors = emptyMap(),
            )
        }
    }

    /** Leaving Describe drops a pending answer and starts over next time (the web's isOpen reset). */
    private fun leaveDescribe() {
        describeSession++
        _state.update { it.copy(describe = DescribePhase.Input) }
    }

    // ---- barcode ----

    /** A code read from a camera frame; the debouncer passes the first stable one. */
    fun onFrameCode(code: String?) {
        debouncer.offer(code)?.let { lookup(it) }
    }

    fun setManualCode(code: String) = _state.update { it.copy(manualCode = code.filter { c -> c.isDigit() }.take(13)) }

    fun lookupManual() {
        val code = _state.value.manualCode.trim()
        if (!isValidBarcode(code)) {
            _state.update { it.copy(barcode = BarcodePhase.Failed(BarcodeError.Invalid)) }
            return
        }
        lookup(code)
    }

    /** A code decoded from an uploaded photo (null = none found). */
    fun onImageCode(code: String?) {
        if (code == null) _state.update { it.copy(barcode = BarcodePhase.Failed(BarcodeError.NotFound, NO_CODE_IN_IMAGE)) } else lookup(code)
    }

    fun cameraFailed() = _state.update { it.copy(barcode = BarcodePhase.Failed(BarcodeError.Camera)) }

    fun lookup(code: String) {
        if (_state.value.barcode is BarcodePhase.LookingUp) return
        _state.update { it.copy(barcode = BarcodePhase.LookingUp(code)) }
        viewModelScope.launch {
            val phase = try {
                val food = apis.foods.barcode(code)
                if (food.caloriesPer100g == null) BarcodePhase.Failed(BarcodeError.NoCalories, food.note)
                else BarcodePhase.Found(code, food, formatGrams(food.servingQuantity ?: 100.0))
            } catch (e: ApiException) {
                if (e.isUnauthorized) send(AddFoodMessage.SessionExpired)
                BarcodePhase.Failed(if (e.status == 404) BarcodeError.NotFound else BarcodeError.LookupFailed)
            } catch (_: IOException) {
                BarcodePhase.Failed(BarcodeError.LookupFailed)
            }
            _state.update { it.copy(barcode = phase) }
        }
    }

    fun setGrams(grams: String) = _state.update { s ->
        val p = s.barcode as? BarcodePhase.Found ?: return@update s
        s.copy(barcode = p.copy(grams = grams.filter { it.isDigit() || it == '.' || it == ',' }.take(6)))
    }

    /** Calories and enabled macros for the chosen grams, rounded like the web. */
    fun scaled(p: BarcodePhase.Found): Pair<Int, Map<Metric, Int>>? {
        val g = p.grams.replace(',', '.').toDoubleOrNull()?.takeIf { it > 0 } ?: return null
        val factor = g / 100.0
        val cal = ((p.food.caloriesPer100g ?: return null) * factor).roundToInt()
        val macros = enabledMacros.mapNotNull { m -> p.food.macrosPer100g[m]?.let { m to (it * factor).roundToInt() } }.toMap()
        return cal to macros
    }

    /** "Add Entry": the product fills the form and Manual shows again. */
    fun useBarcodeResult() {
        val p = _state.value.barcode as? BarcodePhase.Found ?: return
        val (cal, macros) = scaled(p) ?: return
        _state.update { s ->
            val m = s.form.macros.toMutableMap()
            for ((k, v) in macros) if (v != 0) m[k] = v.toString()
            s.copy(
                view = AddFoodView.Manual, barcode = BarcodePhase.Idle, manualCode = "", errors = emptyMap(),
                form = s.form.copy(name = p.food.name ?: s.form.name, calories = if (cal != 0) cal.toString() else s.form.calories, macros = m),
            )
        }
        debouncer.reset()
    }

    fun scanAnother() {
        debouncer.reset()
        _state.update { it.copy(barcode = BarcodePhase.Idle, manualCode = "") }
    }

    // ---- saved foods ----

    fun setSearch(q: String) = _state.update { it.copy(search = q) }

    /**
     * Mine plus each linked account that shares `savedfoods` with me, fetched
     * concurrently. Accounts that do not share are never asked (M-L2-2): the
     * server would 403, and the request alone tells it whom I tried to read.
     */
    fun loadSaved() {
        _state.update { it.copy(savedLoading = true, savedFailed = false) }
        viewModelScope.launch {
            val groups = try {
                coroutineScope {
                    val mine = async { apis.foods.saved(null) }
                    val sharing = try {
                        apis.links.links().data.filter { it.sharesWithMe.savedfoods }
                    } catch (e: ApiException) {
                        if (e.status == 403) emptyList() else throw e
                    }
                    val friends = sharing.map { link ->
                        async {
                            val foods = try {
                                apis.foods.saved(link.userId)
                            } catch (_: ApiException) {
                                emptyList()
                            }
                            SavedGroup(link.userId, link.displayName, foods)
                        }
                    }
                    listOf(SavedGroup(null, null, mine.await())) + friends.awaitAll().filter { it.foods.isNotEmpty() }
                }
            } catch (e: Exception) {
                if (e is ApiException && e.isUnauthorized) send(AddFoodMessage.SessionExpired)
                _state.update { it.copy(savedLoading = false, savedFailed = true) }
                return@launch
            }
            _state.update { it.copy(savedLoading = false, saved = groups) }
        }
    }

    fun openQuantity(food: SavedFood?, ownerId: Long? = null) =
        _state.update { it.copy(quantityFor = food, quantityOwner = ownerId.takeIf { food != null }, chipQuantity = "1") }

    fun setChipQuantity(q: String) = _state.update { it.copy(chipQuantity = q) }

    /**
     * Logs [food] on the viewed day (not today). Mine go through
     * `/saved-foods/{id}/track`; a friend's food cannot (the endpoint takes
     * own ids only), so it is logged as a normal entry with its values.
     */
    fun trackSaved(food: SavedFood, ownerId: Long?, quantity: Int = 1) {
        if (_state.value.tracking != null) return
        val q = quantity.coerceIn(1, 99)
        _state.update { it.copy(tracking = food.id, quantityFor = null) }
        val at = opening
        viewModelScope.launch {
            try {
                val entry = if (ownerId == null) {
                    apis.foods.track(food.id, _date.value, newKey(), q)
                } else {
                    val mac = food.macros
                    val values = mapOf(
                        Metric.Protein to mac.protein, Metric.Carbs to mac.carbs, Metric.Fat to mac.fat,
                        Metric.Fiber to mac.fiber, Metric.Sugar to mac.sugar,
                    ).filterKeys { it in enabledMacros }.mapValues { (_, v) -> v?.let { it * q } }
                    // Named as the server names a tracked food: "<emoji> <name>".
                    val name = listOfNotNull(food.emoji?.takeIf { it.isNotBlank() }, food.name).joinToString(" ").take(120)
                    apis.entries.create(entryBody(name, food.calories?.let { it * q }, values), newKey())
                }
                _state.update { it.copy(tracking = null) }
                if (_state.value.form == ManualForm()) _date.value = viewedDate
                send(AddFoodMessage.Tracked(food.name, q, viaSaved = true, entry = entry), at)
            } catch (e: Exception) {
                _state.update { it.copy(tracking = null) }
                fail(e, FailKind.TrackSaved, at)
            }
        }
    }

    private suspend fun fail(e: Exception, kind: FailKind, at: Int = opening) {
        if (e is ApiException && e.isUnauthorized) {
            send(AddFoodMessage.SessionExpired, at)
            return
        }
        send(AddFoodMessage.Failed(kind, (e as? ApiException)?.message), at)
    }

    companion object {
        const val AI_SCOPE = "ai:estimate"

        /** What a v2.11.4 server answers a request without `image`. */
        const val OLD_SERVER_NO_IMAGE = "Invalid image data"

        /** The server's no-food answer for a description (`noFoodMessage(true)`). */
        const val NO_FOOD_IN_DESCRIPTION = "Could not identify food in the description."

        fun describeError(e: Exception): DescribeError {
            val api = e as? ApiException ?: return DescribeError.Generic
            return when {
                api.status == 429 && api.problem == "ai-daily-limit" -> DescribeError.Limit
                api.status == 400 && api.message == OLD_SERVER_NO_IMAGE -> DescribeError.ServerTooOld
                api.message == NO_FOOD_IN_DESCRIPTION -> DescribeError.NoFood
                else -> DescribeError.Generic
            }
        }

        /** The server takes a description: at least [DESCRIBE_SERVER_VERSION], or a version that does not parse. */
        fun describeSupported(version: String): Boolean =
            checkServerVersion(version, DESCRIBE_SERVER_VERSION, log = {}) == VersionCheck.Ok

        /** The error key for "calories from macros exceed the maximum" under auto-calc. */
        const val COMPUTED = "computed"

        /** Marks [BarcodePhase.Failed.note] for "no barcode found in image". */
        const val NO_CODE_IN_IMAGE = "no-code-in-image"

        fun formatGrams(g: Double): String = if (g % 1.0 == 0.0) g.toLong().toString() else g.toString()
    }
}
