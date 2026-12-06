package to.schauer.schautrack.ui.addfood

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import to.schauer.schautrack.data.Entry
import to.schauer.schautrack.data.EntryForm
import to.schauer.schautrack.data.MacroKind
import to.schauer.schautrack.ui.common.ErrorText
import java.io.File
import java.util.UUID

/** The entry editor's state (moved here with the sheet from the deleted DayViewModel; L2 owns both now). */
data class EditorState(
    val form: EntryForm = EntryForm(),
    /** null when creating a new entry. */
    val editing: Entry? = null,
    /** One key per new entry, reused on retry so a timed-out POST cannot log the meal twice. */
    val idempotencyKey: String = UUID.randomUUID().toString(),
    val saving: Boolean = false,
    val estimating: Boolean = false,
    val confidence: String? = null,
    val error: String? = null,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EntryEditorSheet(
    editor: EditorState,
    autoCalc: Boolean,
    showMacros: Boolean,
    aiAvailable: Boolean,
    onForm: (to.schauer.schautrack.data.EntryForm) -> Unit,
    onSave: () -> Unit,
    onDelete: () -> Unit,
    onDismiss: () -> Unit,
    onPhoto: (dataUri: String, context: String?) -> Unit,
    onPhotoError: (String) -> Unit,
) {
    val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val form = editor.form
    val busy = editor.saving || editor.estimating
    var confirmDelete by remember { mutableStateOf(false) }

    val focus = LocalFocusManager.current
    // In dark mode surface sits only one step above the background, so the sheet takes the container grey to stay visible.
    val sheetColor = if (MaterialTheme.colorScheme.background.luminance() < 0.5f) MaterialTheme.colorScheme.surfaceContainer else MaterialTheme.colorScheme.surface
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheet, containerColor = sheetColor) {
        Column(
            Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                if (editor.editing == null) "Add entry" else "Edit entry",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
            )
            if (aiAvailable && editor.editing == null) {
                PhotoButtons(enabled = !busy, estimating = editor.estimating, onPhoto = onPhoto, onError = onPhotoError)
                editor.confidence?.let {
                    Text("AI estimate (confidence: $it). Check the numbers before saving.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            OutlinedTextField(
                value = form.name, onValueChange = { onForm(form.copy(name = it)) },
                label = { Text("What did you eat?") }, singleLine = true, enabled = !busy,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier.fillMaxWidth().testTag("entry-name"),
            )
            OutlinedTextField(
                value = form.calories, onValueChange = { onForm(form.copy(calories = it.filter { c -> c.isDigit() || c == '-' })) },
                label = { Text("Calories (kcal)") }, singleLine = true, enabled = !busy && !autoCalc,
                supportingText = if (autoCalc) ({ Text("Calculated from macros by the server") }) else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone, imeAction = ImeAction.Next),
                modifier = Modifier.fillMaxWidth().testTag("entry-calories"),
            )
            if (showMacros || autoCalc) {
                for (row in MacroKind.entries.chunked(3)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (kind in row) {
                            OutlinedTextField(
                                value = form.macro(kind), onValueChange = { onForm(form.withMacro(kind, it.filter(Char::isDigit))) },
                                label = { Text("${kind.label} g") }, singleLine = true, enabled = !busy,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Next),
                                modifier = Modifier.weight(1f).testTag("entry-${kind.estimateKey}"),
                            )
                        }
                        repeat(3 - row.size) { androidx.compose.foundation.layout.Spacer(Modifier.weight(1f)) }
                    }
                }
            }
            editor.error?.let { ErrorText(it) }
            Button(onClick = { focus.clearFocus(); onSave() }, enabled = !busy, modifier = Modifier.fillMaxWidth().height(52.dp).testTag("entry-save")) {
                if (editor.saving) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                else Text("Save")
            }
            if (editor.editing != null) {
                if (confirmDelete) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Delete this entry?", modifier = Modifier.weight(1f))
                        TextButton(onClick = { confirmDelete = false }) { Text("Cancel") }
                        Button(
                            onClick = onDelete,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
                            modifier = Modifier.testTag("entry-delete-confirm"),
                        ) { Text("Delete") }
                    }
                } else {
                    TextButton(
                        onClick = { confirmDelete = true },
                        colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.fillMaxWidth().testTag("entry-delete"),
                    ) { Text("Delete entry") }
                }
            }
        }
    }
}

/** Camera or gallery → downscaled JPEG data URI → AI estimate. */
@Composable
private fun PhotoButtons(
    enabled: Boolean,
    estimating: Boolean,
    onPhoto: (String, String?) -> Unit,
    onError: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pendingUri by remember { mutableStateOf<Uri?>(null) }

    fun send(uri: Uri) {
        scope.launch {
            val dataUri = withContext(Dispatchers.Default) { runCatching { ImageEncoder.toDataUri(context, uri) } }
            dataUri.fold({ onPhoto(it, null) }, { onError("Could not read the photo.") })
        }
    }

    val takePicture = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        val uri = pendingUri
        if (ok && uri != null) send(uri)
    }
    fun launchCamera() {
        val dir = File(context.cacheDir, "photos").apply { mkdirs() }
        val file = File(dir, "food-${System.currentTimeMillis()}.jpg")
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        pendingUri = uri
        takePicture.launch(uri)
    }
    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else onError("Camera permission is needed to take a photo. You can pick one from the gallery instead.")
    }
    val pickImage = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) send(uri)
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedButton(
            enabled = enabled,
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface),
            onClick = {
                if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) launchCamera()
                else cameraPermission.launch(Manifest.permission.CAMERA)
            },
            modifier = Modifier.weight(1f).testTag("scan-camera"),
        ) { Text("Scan food") }
        OutlinedButton(
            enabled = enabled,
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface),
            onClick = { pickImage.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
            modifier = Modifier.weight(1f).testTag("scan-gallery"),
        ) { Text("From gallery") }
        if (estimating) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
    }
}
