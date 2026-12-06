package to.schauer.schautrack.data

import mockwebserver3.MockResponse
import mockwebserver3.RecordedRequest

/** Response bodies shaped like the real server's (docs/api-v1.md, handler/auth.go). */
object Fixtures {
    fun json(body: String, code: Int = 200, vararg headers: Pair<String, String>): MockResponse =
        MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").apply {
            headers.forEach { (k, v) -> addHeader(k, v) }
        }.body(body).build()

    fun problem(status: Int, type: String, title: String, detail: String): MockResponse =
        MockResponse.Builder().code(status).addHeader("Content-Type", "application/problem+json")
            .body("""{"type":"https://schautrack.com/problems/$type","title":"$title","status":$status,"detail":"$detail","instance":"/api/v1/entries"}""")
            .build()

    fun me(
        today: String = "2026-12-06",
        goal: String = "2000",
        autoCalc: Boolean = false,
        ai: Boolean = true,
        scopes: String = "\"entries:write\",\"weight:write\",\"settings:write\",\"links:read\",\"ai:estimate\"",
    ) = """
        {"user":{"id":7,"email":"ana@example.org","daily_goal":$goal,"timezone":"Europe/Berlin","weight_unit":"kg","language":null},
         "token":{"id":42,"name":"Android app (Google Pixel)","prefix":"stk_abcd","scopes":[$scopes],"expires_at":"2027-12-06T09:00:00Z"},
         "server":{"today":"$today","version":"1.40.0","features":{"ai_estimate":$ai,"barcode":true}},
         "features":{"auto_calc_calories":$autoCalc,"body_fat":false,"macros":true,"notes":false,"todos":false}}
    """.trimIndent()

    fun entry(id: Long, calories: Int, name: String? = "Oats", date: String = "2026-12-06", protein: Int? = 10) = """
        {"id":$id,"date":"$date","calories":$calories,"name":${name?.let { "\"$it\"" } ?: "null"},"local_time":"08:15",
         "created_at":"2026-12-06T07:15:00Z",
         "macros":{"protein_g":${protein ?: "null"},"carbs_g":null,"fat_g":null,"fiber_g":null,"sugar_g":null}}
    """.trimIndent()

    /** GET /api/v1/me as the parity contract (B1) shapes it: goals, modes, toggles, threshold, AI usage. */
    fun meV2(today: String = "2026-12-06", version: String = "2.9.2") = """
        {"user":{"id":7,"email":"ana@example.org","daily_goal":2000,"timezone":"Europe/Berlin","weight_unit":"kg","language":null,
          "goals":{"calories":2000,"protein":150,"carbs":null,"fat":70,"fiber":null,"sugar":null},
          "goal_modes":{"calories":"target","protein":"limit","carbs":"limit","fat":"limit","fiber":"target","sugar":"limit"},
          "enabled":{"calories":true,"protein":true,"carbs":false,"fat":true,"fiber":false,"sugar":false},
          "goal_threshold":15,"onboarding_completed":false,
          "ai":{"used_today":3,"daily_limit":10,"remaining":7}},
         "token":{"id":42,"name":"Android app","prefix":"stk_abcd","scopes":["entries:write","todos:write"],"expires_at":null},
         "server":{"today":"$today","version":"$version","features":{"ai_estimate":true,"barcode":false}},
         "features":{"auto_calc_calories":false,"body_fat":true,"macros":true,"notes":true,"todos":true}}
    """.trimIndent()

    fun meObject(autoCalc: Boolean = false, ai: Boolean = true, goal: Int? = 2000, today: String = "2026-12-06"): Me =
        ApiJson.decodeFromString(me(today = today, goal = goal?.toString() ?: "null", autoCalc = autoCalc, ai = ai))
}

fun RecordedRequest.text(): String = body?.utf8().orEmpty()
