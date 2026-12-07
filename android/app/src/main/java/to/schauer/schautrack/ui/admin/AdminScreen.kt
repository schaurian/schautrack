package to.schauer.schautrack.ui.admin

import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import java.time.Instant
import java.time.OffsetDateTime
import kotlinx.coroutines.delay
import to.schauer.schautrack.R
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.AdminSetting
import to.schauer.schautrack.data.model.AdminSort
import to.schauer.schautrack.data.model.AdminUser
import to.schauer.schautrack.data.model.Invite
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.ui.account.AccountIcons
import to.schauer.schautrack.ui.account.formatDate
import to.schauer.schautrack.ui.design.EmptyState
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.PageHeader
import to.schauer.schautrack.ui.design.PageSkeleton
import to.schauer.schautrack.ui.design.PageSkeletonVariant
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StIconButton
import to.schauer.schautrack.ui.design.StSelect
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSheet
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTabs
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.design.StToggleGroup
import to.schauer.schautrack.ui.shell.AdminSection
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.shell.Route
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius

/**
 * Administration (L7), pushed from Account as `Route.Admin(section)`: Users,
 * Invites, Settings, as the web's /admin. Switching tabs is
 * `nav.replace(Route.Admin(other))`; Back is the system Back.
 */
@Composable
fun AdminScreen(
    apis: Apis,
    me: Me,
    nav: NavState,
    section: AdminSection,
    serverUrl: String,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: AdminViewModel = viewModel(key = "admin-${me.user.id}") { AdminViewModel(apis.admin, onSessionExpired) }
    val s by vm.state.collectAsStateWithLifecycle()
    val toasts = LocalStToastState.current
    val errorText = s.error?.let { e ->
        e.text?.takeIf { it.isNotBlank() } ?: stringResource(
            when (e.kind) {
                AdminError.Kind.DeleteUser -> R.string.settings__admin_deleteuserfailed
                AdminError.Kind.CreateInvite -> R.string.settings__admin_createinvitefailed
                AdminError.Kind.DeleteInvite -> R.string.settings__admin_deleteinvitefailed
                AdminError.Kind.SaveSettings -> R.string.settings__admin_savesettingsfailed
            },
        )
    }
    LaunchedEffect(s.error) { if (errorText != null) toasts.show(errorText) }
    val savedText = stringResource(R.string.settings__admin_settingssaved)
    LaunchedEffect(s.saved) { if (s.saved) toasts.show(savedText) }

    // The header stays put (as on Settings); only the content scrolls.
    Column(modifier.fillMaxSize().testTag("admin-screen")) {
        PageHeader(stringResource(R.string.common__nav_admin))
        LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
            when {
                s.loading && s.settings.isEmpty() && s.users.isEmpty() -> item { PageSkeleton(PageSkeletonVariant.List) }
                s.loadError != null && s.settings.isEmpty() -> item {
                    Box(Modifier.padding(16.dp)) { ErrorState(onRetry = vm::load, detail = s.loadError) }
                }
                else -> {
                    item {
                        StTabs(
                            section,
                            listOf(
                                AdminSection.Users to stringResource(R.string.settings__admintabs_users),
                                AdminSection.Invites to stringResource(R.string.settings__admintabs_invites),
                                AdminSection.Settings to stringResource(R.string.settings__admintabs_settings),
                            ),
                            { nav.replace(Route.Admin(it)) },
                            Modifier.fillMaxWidth().padding(16.dp), testTagPrefix = "admin-tab",
                        )
                    }
                    when (section) {
                        AdminSection.Users -> usersTab(s, vm)
                        AdminSection.Invites -> item { InvitesTab(s, vm, serverUrl) }
                        AdminSection.Settings -> item { SettingsTab(s, vm) }
                    }
                }
            }
        }
    }
}

private fun relative(iso: String): String {
    val instant = runCatching { OffsetDateTime.parse(iso).toInstant() }.getOrNull() ?: runCatching { Instant.parse(iso) }.getOrNull()
        ?: return iso
    return DateUtils.getRelativeTimeSpanString(instant.toEpochMilli(), System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString()
}

// ---- users ----

private fun LazyListScope.usersTab(s: AdminState, vm: AdminViewModel) {
    item {
        Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                pluralStringResource(R.plurals.settings__admin_usersheading, s.visibleUsers.size, s.visibleUsers.size.toString()),
                style = MaterialTheme.typography.titleMedium,
            )
            StToggleGroup(
                s.sort,
                listOf(
                    AdminSort.Created to stringResource(R.string.settings__admin_sortnewest),
                    AdminSort.LastLoginDesc to stringResource(R.string.settings__admin_sortrecentlogin),
                    AdminSort.LastLoginAsc to stringResource(R.string.settings__admin_sortoldestlogin),
                ),
                vm::setSort, Modifier.fillMaxWidth(), fill = true, testTagPrefix = "admin-sort",
            )
            StTextField(
                s.search, vm::setSearch, placeholder = stringResource(R.string.settings__admin_searchplaceholder),
                leading = { Icon(LucideIcons.Search, null, Modifier.size(16.dp), tint = LocalStColors.current.mutedFg) },
                fieldModifier = Modifier.testTag("admin-search"),
            )
        }
    }
    val users = s.visibleUsers
    if (users.isEmpty()) {
        item {
            Box(Modifier.padding(16.dp).fillMaxWidth().border(1.dp, LocalStColors.current.border, RoundedCornerShape(StRadius.xl))) {
                EmptyState(AccountIcons.UserX, stringResource(R.string.settings__admin_nousersfound))
            }
        }
    } else {
        items(users, key = { it.id }) { u -> UserCard(u, s, vm) }
    }
    if (s.hasMore && s.search.isBlank()) {
        item {
            LaunchedEffect(s.page) { vm.loadMore() }
            Text(
                stringResource(R.string.settings__admin_loadingmore), Modifier.fillMaxWidth().padding(16.dp),
                style = MaterialTheme.typography.bodyMedium, color = LocalStColors.current.mutedFg,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
        }
    }
    item { Box(Modifier.padding(bottom = 24.dp)) }
}

@Composable
private fun UserCard(u: AdminUser, s: AdminState, vm: AdminViewModel) {
    val c = LocalStColors.current
    var menu by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(StRadius.xl)
    Row(
        Modifier.padding(horizontal = 16.dp, vertical = 4.dp).fillMaxWidth().background(c.card, shape).border(1.dp, c.border, shape)
            .padding(start = 16.dp, end = 4.dp, top = 12.dp, bottom = 12.dp).testTag("admin-user-row"),
    ) {
        Column(Modifier.weight(1f).padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(u.email, style = MaterialTheme.typography.labelLarge, maxLines = 1)
            Text(
                "${stringResource(if (u.emailVerified) R.string.settings__admin_verified else R.string.settings__admin_unverified)} · ${formatDate(u.createdAt)}",
                style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
            )
            Text(
                "${stringResource(R.string.settings__admin_lastloginlabel)} ${u.lastLoginAt?.let(::relative) ?: "—"}",
                style = MaterialTheme.typography.bodyMedium, color = c.mutedFg,
            )
        }
        Box {
            StIconButton(LucideIcons.Ellipsis, stringResource(R.string.common__ui_moreactions), { menu = true }, Modifier.testTag("admin-user-menu"))
            DropdownMenu(
                expanded = menu, onDismissRequest = { menu = false }, containerColor = c.popover,
                shape = RoundedCornerShape(StRadius.md), border = androidx.compose.foundation.BorderStroke(1.dp, c.border),
            ) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.settings__admin_delete), color = c.destructiveText) },
                    leadingIcon = { Icon(LucideIcons.Trash, null, tint = c.destructiveText, modifier = Modifier.size(16.dp)) },
                    onClick = { menu = false; confirm = true }, modifier = Modifier.heightIn(min = 44.dp).testTag("admin-user-delete"),
                )
            }
        }
    }
    if (confirm) {
        StAlertDialog(
            title = stringResource(R.string.settings__confirmdeleteuser_title, u.email),
            text = stringResource(R.string.settings__confirmdeleteuser_body),
            confirmLabel = stringResource(R.string.settings__confirmdeleteuser_confirm),
            onConfirm = { vm.deleteUser(u.id) { confirm = false } },
            onDismissRequest = { if (s.deletingUser == null) confirm = false },
            destructive = true, loading = s.deletingUser == u.id,
        )
    }
}

// ---- invites ----

@Composable
private fun InvitesTab(s: AdminState, vm: AdminViewModel, serverUrl: String) {
    val c = LocalStColors.current
    val clipboard = LocalClipboardManager.current
    var email by remember { mutableStateOf("") }
    var copiedId by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(copiedId) { if (copiedId != null) { delay(2_000); copiedId = null } }
    Box(Modifier.padding(horizontal = 16.dp).padding(bottom = 24.dp).testTag("invite-manager")) {
        StCard(title = stringResource(R.string.settings__admin_invitecodesheading)) {
            StTextField(
                email, { email = it }, placeholder = stringResource(R.string.settings__admin_emailoptionalplaceholder),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email), fieldModifier = Modifier.testTag("invite-email"),
            )
            StButton(
                stringResource(R.string.settings__admin_createinvite), { vm.createInvite(email) { email = "" } },
                Modifier.fillMaxWidth().testTag("invite-create"), loading = s.creatingInvite, icon = LucideIcons.Plus,
            )
            val invites = s.invites
            when {
                invites == null -> repeat(3) { StSkeleton(Modifier.fillMaxWidth().heightIn(min = 56.dp)) }
                invites.isNotEmpty() -> Column(Modifier.fillMaxWidth().border(1.dp, c.border, RoundedCornerShape(StRadius.lg))) {
                    invites.forEachIndexed { i, inv ->
                        if (i > 0) StSeparator()
                        InviteRow(inv, copied = copiedId == inv.id, onCopy = {
                            clipboard.setText(AnnotatedString("${serverUrl.trimEnd('/')}/register?invite=${inv.code}"))
                            copiedId = inv.id
                        }, onDelete = { vm.deleteInvite(inv.id) })
                    }
                }
            }
        }
    }
}

@Composable
private fun InviteRow(inv: Invite, copied: Boolean, onCopy: () -> Unit, onDelete: () -> Unit) {
    val c = LocalStColors.current
    val expired = inv.expiresAt?.let { e ->
        (runCatching { OffsetDateTime.parse(e).toInstant() }.getOrNull() ?: runCatching { Instant.parse(e) }.getOrNull())?.isBefore(Instant.now())
    } == true
    Column(Modifier.fillMaxWidth().padding(12.dp).testTag("invite-row"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(inv.code, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            inv.email?.let {
                Text(
                    it, style = MaterialTheme.typography.bodyMedium, color = if (inv.unredeemable) c.destructiveText else c.mutedFg,
                    textDecoration = if (inv.unredeemable) TextDecoration.LineThrough else null,
                )
            }
            if (inv.unredeemable && inv.usedBy == null) {
                Text(stringResource(R.string.settings__admin_inviteunredeemable), style = MaterialTheme.typography.bodyMedium, color = c.destructiveText)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (inv.expiresAt != null && inv.usedBy == null) {
                StBadge(
                    stringResource(R.string.settings__admin_expireson, formatDate(inv.expiresAt)),
                    variant = if (expired) StBadgeVariant.Destructive else StBadgeVariant.Outline,
                )
            }
            if (inv.usedBy != null) StBadge(stringResource(R.string.settings__admin_usedby, inv.usedByEmail.orEmpty()), variant = StBadgeVariant.Secondary)
        }
        if (inv.usedBy == null) {
            Row(Modifier.align(Alignment.End), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                StButton(
                    stringResource(if (copied) R.string.settings__admin_copied else R.string.settings__admin_copylink), onCopy,
                    Modifier.testTag("invite-copy"), variant = StButtonVariant.Ghost, size = StButtonSize.Sm,
                    icon = if (copied) LucideIcons.Check else LucideIcons.Copy,
                )
                StButton(
                    stringResource(R.string.settings__admin_delete), onDelete, Modifier.testTag("invite-delete"),
                    variant = StButtonVariant.Ghost, size = StButtonSize.Sm, icon = LucideIcons.Trash,
                )
            }
        }
    }
}

// ---- settings ----

@Composable
private fun SettingsTab(s: AdminState, vm: AdminViewModel) {
    val toasts = LocalStToastState.current
    val cancelled = stringResource(R.string.settings__admin_savecancelled)
    var asking by remember { mutableStateOf<List<String>>(emptyList()) }
    val sectionTitles = mapOf(
        "general" to (R.string.settings__admin_sections_general_title to R.string.settings__admin_sections_general_description),
        "ai" to (R.string.settings__admin_sections_ai_title to R.string.settings__admin_sections_ai_description),
        "oidc" to (R.string.settings__admin_sections_oidc_title to R.string.settings__admin_sections_oidc_description),
        "passkeys" to (R.string.settings__admin_sections_passkeys_title to R.string.settings__admin_sections_passkeys_description),
        "features" to (R.string.settings__admin_sections_features_title to R.string.settings__admin_sections_features_description),
        "smtp" to (R.string.settings__admin_sections_smtp_title to R.string.settings__admin_sections_smtp_description),
        "security" to (R.string.settings__admin_sections_security_title to R.string.settings__admin_sections_security_description),
        "legal" to (R.string.settings__admin_sections_legal_title to R.string.settings__admin_sections_legal_description),
        "seo" to (R.string.settings__admin_sections_seo_title to R.string.settings__admin_sections_seo_description),
    )
    Column(Modifier.padding(horizontal = 16.dp).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(stringResource(R.string.settings__admin_appsettingsheading), style = MaterialTheme.typography.titleMedium)
        for ((section, keys) in s.sections) {
            val (t, d) = sectionTitles[section] ?: continue
            StCard(Modifier.testTag("admin-section-$section"), title = stringResource(t), description = stringResource(d).ifBlank { null }) {
                keys.forEach { key -> SettingField(key, s.settings.getValue(key), s, vm) }
            }
        }
        StButton(
            stringResource(R.string.settings__admin_save),
            { val danger = vm.dangerousDrafts(); if (danger.isEmpty()) vm.save() else asking = danger },
            Modifier.fillMaxWidth().testTag("admin-save"), loading = s.saving, enabled = s.drafts.isNotEmpty(),
        )
        if (s.drafts.isEmpty()) {
            Text(stringResource(R.string.settings__admin_nochanges), style = MaterialTheme.typography.bodyMedium, color = LocalStColors.current.mutedFg)
        }
    }
    val key = asking.firstOrNull()
    if (key != null) {
        DangerousPrompt(key, s.settings.getValue(key)) { ok ->
            if (!ok) { vm.discard(key); toasts.show(cancelled) }
            asking = asking.drop(1)
            if (asking.isEmpty()) vm.save()
        }
    }
}

/** The web's typed confirmation for a dangerous setting. */
@Composable
private fun DangerousPrompt(key: String, meta: AdminSetting, onResult: (Boolean) -> Unit) {
    var typed by remember(key) { mutableStateOf("") }
    val phrase = stringResource(
        when (key) {
            "passkeys_rp_id" -> R.string.settings__admin_confirmphraseinvalidatepasskeys
            "ai_key_encryption_secret" -> R.string.settings__admin_confirmphraseorphanaikeys
            else -> R.string.settings__admin_confirmphrasegeneric
        },
    )
    StSheet({ onResult(false) }, meta.envVar, testTag = "admin-dangerous") {
        Text(stringResource(R.string.settings__admin_dangerousprompt, meta.envVar, meta.help, phrase), style = MaterialTheme.typography.bodyMedium)
        StTextField(typed, { typed = it }, fieldModifier = Modifier.testTag("admin-dangerous-input"))
        StButton(
            stringResource(R.string.settings__admin_save), { onResult(typed == phrase) }, Modifier.fillMaxWidth(),
            variant = StButtonVariant.Destructive, enabled = typed.isNotEmpty(),
        )
        StButton(stringResource(R.string.common__ui_cancel), { onResult(false) }, Modifier.fillMaxWidth(), variant = StButtonVariant.Outline)
    }
}

/** The web's ENV badge: an outline pill with a lock, for keys the environment pins. */
@Composable
private fun EnvBadge(modifier: Modifier = Modifier) {
    val c = LocalStColors.current
    Row(
        modifier.clip(CircleShape).border(1.dp, c.border, CircleShape).padding(horizontal = 8.dp, vertical = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(LucideIcons.Lock, null, Modifier.size(12.dp), tint = c.foreground)
        Text(stringResource(R.string.settings__adminbadges_env), style = MaterialTheme.typography.labelMedium, color = c.foreground)
    }
}

@Composable
private fun SettingField(key: String, meta: AdminSetting, s: AdminState, vm: AdminViewModel) {
    val c = LocalStColors.current
    val env = s.isEnv(key)
    val dirty = s.isDirty(key)
    val value = s.valueOf(key)
    var revealing by remember(key) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().testTag("admin-field-$key"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(meta.envVar.ifEmpty { key }, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f, fill = false))
            if (env) EnvBadge(Modifier.testTag("admin-env-$key"))
            if (meta.tier == "restart" && !env) StBadge(stringResource(R.string.settings__adminbadges_restart), variant = StBadgeVariant.Secondary)
            if (meta.dangerous && !env) StBadge(stringResource(R.string.settings__adminbadges_dangerous), variant = StBadgeVariant.Destructive)
            if (dirty) Text(stringResource(R.string.settings__admin_unsavedbadge), style = MaterialTheme.typography.labelSmall, color = c.mutedFg)
        }
        val unset = stringResource(R.string.settings__admin_unset)
        when {
            key == AdminState.REGISTRATION_KEY -> StSelect(
                value,
                listOf(
                    "" to stringResource(R.string.settings__admin_registrationdefault),
                    "open" to stringResource(R.string.settings__admin_registrationopen),
                    "invite" to stringResource(R.string.settings__admin_registrationinvite),
                    "false" to stringResource(R.string.settings__admin_registrationdisabled),
                ),
                { if (it.isEmpty()) vm.reset(key) else vm.edit(key, it) }, enabled = !env, testTag = "admin-setting-$key",
            )
            key in AdminState.BOOL_KEYS -> StSelect(
                value,
                listOf(
                    "" to unset,
                    "true" to stringResource(R.string.settings__admin_booltrue),
                    "false" to stringResource(R.string.settings__admin_boolfalse),
                ),
                { if (it.isEmpty()) vm.reset(key) else vm.edit(key, it) }, enabled = !env, testTag = "admin-setting-$key",
            )
            meta.secret && !dirty && !revealing -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.weight(1f).heightIn(min = 44.dp).background(c.muted, RoundedCornerShape(StRadius.md))
                        .border(1.dp, c.input, RoundedCornerShape(StRadius.md)).padding(horizontal = 12.dp),
                    contentAlignment = Alignment.CenterStart,
                ) {
                    Text(
                        stringResource(if (meta.isSet) R.string.settings__admin_secretstored else R.string.settings__admin_unset),
                        style = MaterialTheme.typography.bodyMedium, color = if (meta.isSet && !env) c.foreground else c.mutedFg,
                    )
                }
                StButton(stringResource(R.string.settings__admin_replace), { revealing = true }, variant = StButtonVariant.Outline, enabled = !env)
            }
            else -> StTextField(
                value, { vm.edit(key, it) }, enabled = !env,
                placeholder = if (meta.secret) stringResource(R.string.settings__admin_secretplaceholder) else null,
                visualTransformation = if (meta.secret) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
                keyboardOptions = adminFieldKeyboard(meta.secret),
                fieldModifier = Modifier.testTag("admin-setting-$key"),
            )
        }
        if (meta.help.isNotBlank()) Text(meta.help, style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
        if (!env && (meta.isSet || (dirty && s.drafts[key] != null))) {
            StButton(
                stringResource(R.string.settings__admin_unset), { vm.reset(key) }, Modifier.testTag("admin-reset-$key"),
                variant = StButtonVariant.Link, size = StButtonSize.Sm,
            )
        }
    }
}

/**
 * A secret admin setting (SMTP password, OIDC client secret, provider keys) is
 * a password to the keyboard: no suggestions, no learning, no history. The
 * user AI key field does the same (AiSection).
 */
internal fun adminFieldKeyboard(secret: Boolean): KeyboardOptions =
    if (secret) KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false) else KeyboardOptions.Default
