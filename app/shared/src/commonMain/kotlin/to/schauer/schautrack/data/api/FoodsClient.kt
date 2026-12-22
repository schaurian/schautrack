package to.schauer.schautrack.data.api

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.Timeouts
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.BarcodeFood
import to.schauer.schautrack.data.model.Entry
import to.schauer.schautrack.data.model.Estimate
import to.schauer.schautrack.data.model.Metric
import to.schauer.schautrack.data.model.Optional
import to.schauer.schautrack.data.model.SavedFood
import to.schauer.schautrack.data.model.SavedFoodInput
import to.schauer.schautrack.data.model.SavedFoodList
import to.schauer.schautrack.data.model.SavedFoodPatch
import to.schauer.schautrack.data.model.TrackInput
import to.schauer.schautrack.data.model.encodeBody
import kotlinx.datetime.LocalDate
import kotlin.math.roundToInt

class FoodsClient(private val http: V1Http) : FoodsApi {
    override suspend fun saved(user: Long?): List<SavedFood> {
        val u = http.url("saved-foods") { user?.let { addQueryParameter("user", it.toString()) } }
        return ApiJson.decodeFromString<SavedFoodList>(http.get(u)).data
    }

    override suspend fun create(body: SavedFoodInput, idempotencyKey: String): SavedFood =
        ApiJson.decodeFromString(http.send("POST", http.url("saved-foods"), encodeBody(body), idempotencyKey))

    override suspend fun update(id: Long, patch: SavedFoodPatch): SavedFood =
        ApiJson.decodeFromString(http.send("PATCH", http.url("saved-foods/$id"), encodeBody(patch)))

    override suspend fun delete(id: Long) {
        http.send("DELETE", http.url("saved-foods/$id"), null)
    }

    override suspend fun track(id: Long, date: LocalDate, idempotencyKey: String, quantity: Int): Entry {
        val body = TrackInput(date = Optional.Value(date.toString()), quantity = Optional.Value(quantity))
        return ApiJson.decodeFromString(http.send("POST", http.url("saved-foods/$id/track"), encodeBody(body), idempotencyKey))
    }

    override suspend fun barcode(code: String): BarcodeFood {
        val obj = ApiJson.parseToJsonElement(http.get(http.url("barcode/$code"))).jsonObject
        return parseBarcode(obj)
    }

    override suspend fun estimate(imageDataUri: String, context: String?, idempotencyKey: String): Estimate {
        val body = buildJsonObject {
            put("image", JsonPrimitive(imageDataUri))
            context?.trim()?.takeIf { it.isNotEmpty() }?.let { put("context", JsonPrimitive(it)) }
        }
        // The model can take most of a minute: the one v1 call allowed the long timeout.
        val text = http.send("POST", http.url("ai/estimate"), body.toString(), idempotencyKey, readTimeoutMs = Timeouts.LONG_READ_MS)
        return parseEstimate(ApiJson.parseToJsonElement(text).jsonObject)
    }

    companion object {
        /** `handler/barcode.go`'s keys: name, caloriesPer100g, macrosPer100g{protein,…}, servingSize, servingQuantity, note. */
        fun parseBarcode(obj: JsonObject): BarcodeFood {
            val macros = (obj["macrosPer100g"] as? JsonObject)?.let { m ->
                buildMap {
                    for (metric in Metric.macros) m[metric.key].number()?.let { put(metric, it) }
                }
            }.orEmpty()
            return BarcodeFood(
                name = obj.string("name"),
                caloriesPer100g = obj["caloriesPer100g"].number(),
                macrosPer100g = macros,
                servingSize = obj.string("servingSize"),
                servingQuantity = obj["servingQuantity"].number(),
                note = obj.string("note"),
            )
        }

        /** The free-form estimate `{food, calories, confidence, macros:{protein,…}}`, read leniently. */
        fun parseEstimate(obj: JsonObject): Estimate {
            val m = obj["macros"] as? JsonObject
            val macros = buildMap {
                if (m != null) {
                    for (metric in Metric.macros) {
                        (m[metric.key] ?: m["${metric.key}_g"]).number()?.let { put(metric, it.roundToInt()) }
                    }
                }
            }
            return Estimate(
                food = obj.string("food"),
                calories = obj["calories"].number()?.roundToInt(),
                confidence = obj.string("confidence"),
                macros = macros,
            )
        }

        private fun JsonObject.string(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }

        private fun JsonElement?.number(): Double? {
            val p = this as? JsonPrimitive ?: return null
            return p.doubleOrNull ?: p.contentOrNull?.toDoubleOrNull()
        }
    }
}
