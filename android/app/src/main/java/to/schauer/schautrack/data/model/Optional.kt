package to.schauer.schautrack.data.model

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationStrategy
import kotlinx.serialization.builtins.nullable
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.Serializable

/**
 * A request field that can be left out, set, or set to `null` — the three
 * states a v1 PATCH distinguishes. [Absent] is omitted from the JSON body,
 * [Value] with `null` is sent as `null` (which clears the field on the server).
 *
 * Every request DTO field that may be left out is an [Optional] defaulting to
 * [Absent]; [encodeBody] is the one encoder that drops absent keys.
 */
@Serializable(with = OptionalSerializer::class)
sealed class Optional<out T> {
    data object Absent : Optional<Nothing>()
    data class Value<out T>(val v: T?) : Optional<T>()

    /** The value if one was given, else [default]. */
    fun orElse(default: @UnsafeVariance T?): T? = if (this is Value) v else default

    companion object {
        /** [Absent] for `null`, else [Value] — for "leave it unless set". */
        fun <T> ofNonNull(v: T?): Optional<T> = if (v == null) Absent else Value(v)
    }
}

/** Marker [Absent] is written as during encoding; [prune] strips every key that carries it. */
private val ABSENT_MARKER = JsonPrimitive("\u0000optional-absent\u0000")

class OptionalSerializer<T>(inner: KSerializer<T>) : KSerializer<Optional<T>> {
    // T is unbounded (Optional<Int> as well as a generic MacroPatch<T>'s leaf), so
    // the nullable view is taken through an erased cast; null is handled by it.
    @Suppress("UNCHECKED_CAST")
    private val nullable: KSerializer<T?> = (inner as KSerializer<Any>).nullable as KSerializer<T?>

    override val descriptor: SerialDescriptor = nullable.descriptor

    override fun serialize(encoder: Encoder, value: Optional<T>) {
        when (value) {
            Optional.Absent -> {
                val json = encoder as? JsonEncoder
                    ?: error("Optional can only be encoded as JSON")
                json.encodeJsonElement(ABSENT_MARKER)
            }
            is Optional.Value -> encoder.encodeSerializableValue(nullable, value.v)
        }
    }

    // Requests only. A response field that can be null is a plain nullable.
    override fun deserialize(decoder: Decoder): Optional<T> =
        Optional.Value(decoder.decodeSerializableValue(nullable))
}

/** Request encoding: defaults are encoded so [Optional.Absent] reaches [prune]; nulls stay explicit. */
val RequestJson = Json {
    encodeDefaults = true
    explicitNulls = true
    ignoreUnknownKeys = true
}

/** Drops every object key whose value is the absent marker, at any depth. */
internal fun JsonElement.prune(): JsonElement = when (this) {
    is JsonObject -> JsonObject(
        entries.filter { (_, v) -> v != ABSENT_MARKER }.associate { (k, v) -> k to v.prune() },
    )
    is JsonArray -> JsonArray(map { it.prune() })
    else -> this
}

/** The JSON body for a request DTO, with [Optional.Absent] keys left out. */
fun <T> encodeBody(serializer: SerializationStrategy<T>, value: T): String =
    RequestJson.encodeToJsonElement(serializer, value).prune().toString()

inline fun <reified T> encodeBody(value: T): String =
    encodeBody(kotlinx.serialization.serializer<T>(), value)
