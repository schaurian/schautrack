package to.schauer.schautrack.ui.settings.sections

import to.schauer.schautrack.platform.Strings
import to.schauer.schautrack.resources.*
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.testTag
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.flow.SharedFlow
import to.schauer.schautrack.data.api.Apis
import to.schauer.schautrack.data.model.Link
import to.schauer.schautrack.data.model.LinkRequest
import to.schauer.schautrack.data.model.Me
import to.schauer.schautrack.data.model.ServerEvent
import to.schauer.schautrack.ui.design.ErrorState
import to.schauer.schautrack.ui.design.LocalStToastState
import to.schauer.schautrack.ui.design.LucideIcons
import to.schauer.schautrack.ui.design.StAlertDialog
import to.schauer.schautrack.ui.design.StBadge
import to.schauer.schautrack.ui.design.StBadgeVariant
import to.schauer.schautrack.ui.design.StButton
import to.schauer.schautrack.ui.design.StButtonSize
import to.schauer.schautrack.ui.design.StButtonVariant
import to.schauer.schautrack.ui.design.StCard
import to.schauer.schautrack.ui.design.StCheckbox
import to.schauer.schautrack.ui.design.StLabel
import to.schauer.schautrack.ui.design.StSeparator
import to.schauer.schautrack.ui.design.StSkeleton
import to.schauer.schautrack.ui.design.StTextField
import to.schauer.schautrack.ui.shell.NavState
import to.schauer.schautrack.ui.sharing.Notice
import to.schauer.schautrack.ui.sharing.ShareCategory
import to.schauer.schautrack.ui.sharing.SharingViewModel
import to.schauer.schautrack.ui.theme.LocalStColors
import to.schauer.schautrack.ui.theme.StRadius
import to.schauer.schautrack.ui.theme.StSize

/**
 * Settings → Sharing (L5): the web's LinkSettings card. Incoming requests
 * (Accept / Decline), outgoing (Cancel), linked accounts with an inline label,
 * Unlink (confirmed), the categories I share with them, what they share with
 * me, and the invite form while a slot is free. Refreshes on `link-*` events.
 */
@Composable
fun SharingSection(
    apis: Apis,
    me: Me,
    nav: NavState,
    events: SharedFlow<ServerEvent>,
    onSessionExpired: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val vm: SharingViewModel = viewModel(key = "sharing-${apis.hashCode()}") { SharingViewModel(apis.links) }
    LaunchedEffect(vm, events) { vm.watch(events) }
    val s by vm.state.collectAsStateWithLifecycle()
    NoticeToasts(vm.notices)

    if (s.loading) {
        StSkeleton(modifier.fillMaxWidth().height(160.dp).testTag("settings-sharing"), RoundedCornerShape(StRadius.xl))
        return
    }
    if (s.loadError != null) {
        ErrorState(onRetry = vm::retry, modifier = modifier.testTag("settings-sharing"), detail = s.loadError)
        return
    }

    val l = s.links
    StCard(modifier.testTag("settings-sharing"), title = stringResource(Res.string.settings__link_heading)) {
        val blocks = buildList<@Composable () -> Unit> {
            if (l.pending.incoming.isNotEmpty()) add {
                Group(stringResource(Res.string.settings__link_incoming), count = l.pending.incoming.size.toString()) {
                    for (r in l.pending.incoming) RequestRow(r, "incoming") {
                        StButton(stringResource(Res.string.settings__link_accept), { vm.accept(r.id) }, size = StButtonSize.Sm, enabled = r.id !in s.busyRequests, modifier = Modifier.testTag("link-accept-${r.id}"))
                        StButton(stringResource(Res.string.settings__link_decline), { vm.decline(r.id) }, variant = StButtonVariant.Ghost, size = StButtonSize.Sm, enabled = r.id !in s.busyRequests, modifier = Modifier.testTag("link-decline-${r.id}"))
                    }
                }
            }
            if (l.pending.outgoing.isNotEmpty()) add {
                Group(stringResource(Res.string.settings__link_pending)) {
                    for (r in l.pending.outgoing) RequestRow(r, "outgoing") {
                        StButton(stringResource(Res.string.settings__link_cancel), { vm.cancel(r.id) }, variant = StButtonVariant.Ghost, size = StButtonSize.Sm, enabled = r.id !in s.busyRequests, modifier = Modifier.testTag("link-cancel-${r.id}"))
                    }
                }
            }
            if (l.data.isNotEmpty()) add {
                // The slots as a count (no web copy exists for them): linked / max.
                Group(stringResource(Res.string.settings__link_linked), count = if (l.maxLinks > 0) "${l.data.size}/${l.maxLinks}" else null) {
                    Column {
                        l.data.forEachIndexed { i, link ->
                            if (i > 0) StSeparator()
                            LinkRow(
                                link = link,
                                editing = s.editing == link.userId,
                                draft = s.labelDraft,
                                onEdit = { vm.startEdit(link) },
                                onDraft = vm::setLabelDraft,
                                onSaveLabel = vm::saveLabel,
                                onRemove = { vm.askUnlink(link) },
                                onToggle = { cat, on -> vm.toggleShare(link.userId, cat, on) },
                                modifier = Modifier.padding(vertical = 12.dp),
                            )
                        }
                    }
                }
            }
            if (s.canInvite) add {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    StLabel(stringResource(Res.string.settings__link_requestlabel))
                    StTextField(
                        s.email, vm::setEmail,
                        enabled = !s.sending,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Send),
                        keyboardActions = KeyboardActions(onSend = { vm.sendRequest() }),
                        fieldModifier = Modifier.testTag("link-email"),
                    )
                    StButton(
                        stringResource(Res.string.settings__link_sendrequest), vm::sendRequest,
                        modifier = Modifier.fillMaxWidth().testTag("link-send"),
                        loading = s.sending,
                    )
                }
            }
        }
        blocks.forEachIndexed { i, b ->
            Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                if (i > 0) StSeparator()
                b()
            }
        }
    }

    s.confirmUnlink?.let { link ->
        StAlertDialog(
            title = stringResource(Res.string.settings__confirmunlink_title, link.displayName),
            confirmLabel = stringResource(Res.string.settings__link_remove),
            onConfirm = vm::confirmUnlink,
            onDismissRequest = vm::dismissUnlink,
            destructive = true,
            loading = s.unlinking,
        )
    }
}

/** Shows the view model's notices as toasts (server text first, else the web's fallback copy). */
@Composable
fun NoticeToasts(notices: SharedFlow<Notice>) {
    val toasts = LocalStToastState.current
    val res = Strings
    LaunchedEffect(notices) { notices.collect { toasts.show(it.text ?: res.getString(it.fallback)) } }
}

/** The web's GroupTitle: text-sm medium muted, with an optional secondary count badge. */
@Composable
private fun Group(title: String, count: String? = null, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Medium), color = LocalStColors.current.mutedFg)
            if (count != null) StBadge(count, variant = StBadgeVariant.Secondary, modifier = Modifier.testTag("link-count"))
        }
        content()
    }
}

@Composable
private fun RequestRow(r: LinkRequest, kind: String, actions: @Composable () -> Unit) {
    Row(
        Modifier.fillMaxWidth().testTag("link-$kind-${r.id}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(r.email, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, color = LocalStColors.current.foreground, maxLines = 1, overflow = TextOverflow.Ellipsis)
        actions()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LinkRow(
    link: Link,
    editing: Boolean,
    draft: String,
    onEdit: () -> Unit,
    onDraft: (String) -> Unit,
    onSaveLabel: () -> Unit,
    onRemove: () -> Unit,
    onToggle: (ShareCategory, Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val c = LocalStColors.current
    Column(modifier.fillMaxWidth().testTag("link-row-${link.userId}"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (editing) {
                val focus = remember { FocusRequester() }
                val focused = remember { booleanArrayOf(false) }
                StTextField(
                    draft, onDraft,
                    modifier = Modifier.weight(1f),
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { onSaveLabel() }),
                    fieldModifier = Modifier.focusRequester(focus).testTag("link-label-input").onFocusLost(focused, onSaveLabel),
                )
                LaunchedEffect(Unit) { focus.requestFocus() }
            } else {
                Row(
                    Modifier.weight(1f).heightIn(min = StSize.control).clickable(role = Role.Button, onClick = onEdit).testTag("link-label"),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        // The full email when unlabelled (web LinkSettings): here it identifies the link.
                        link.label?.takeIf { it.isNotBlank() } ?: link.email, Modifier.weight(1f, fill = false),
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium), color = c.foreground,
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                    Icon(LucideIcons.Pencil, contentDescription = stringResource(Res.string.common__ui_edit), tint = c.mutedFg, modifier = Modifier.size(14.dp))
                }
            }
            StButton(
                stringResource(Res.string.settings__link_remove), onRemove,
                variant = StButtonVariant.DestructiveOutline, size = StButtonSize.Sm, modifier = Modifier.testTag("link-remove"),
            )
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(Res.string.settings__link_share_readonlynote), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (cat in ShareCategory.entries) {
                    val on = cat.of(link.sharesToThem)
                    val shape = RoundedCornerShape(StRadius.md)
                    Row(
                        Modifier.heightIn(min = StSize.control).border(1.dp, if (on) c.foreground else c.border, shape)
                            .toggleable(on, role = Role.Checkbox) { onToggle(cat, it) }
                            .padding(horizontal = 12.dp).testTag("share-toggle-${cat.key}"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        StCheckbox(on, null)
                        Text(stringResource(cat.label), style = MaterialTheme.typography.bodyMedium, color = c.foreground)
                    }
                }
            }
        }
        val theirs = ShareCategory.entries.filter { it.of(link.sharesWithMe) }
        if (theirs.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(Res.string.dashboard__savedfoods_sharedheading), style = MaterialTheme.typography.bodyMedium, color = c.mutedFg)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (cat in theirs) StBadge(stringResource(cat.label), variant = StBadgeVariant.Outline, modifier = Modifier.testTag("shared-with-me-${cat.key}"))
                }
            }
        }
    }
}
