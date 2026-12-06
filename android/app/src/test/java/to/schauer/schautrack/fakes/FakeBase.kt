package to.schauer.schautrack.fakes

/** One recorded call: the method name and its arguments, in order. */
data class Call(val name: String, val args: List<Any?>)

/**
 * Shared plumbing for the API fakes: every call is recorded in [calls] (in
 * order, across methods), and [failNext] queues throwables that the next
 * calls throw, one each, before doing anything else. Canned results are
 * plain `var`s on each fake.
 */
abstract class FakeBase {
    val calls = mutableListOf<Call>()
    private val failures = ArrayDeque<Throwable>()

    /** The next call throws [t] (queue several for several calls). */
    fun failNext(t: Throwable) {
        failures.addLast(t)
    }

    fun calls(name: String): List<Call> = calls.filter { it.name == name }

    protected fun record(name: String, vararg args: Any?) {
        calls += Call(name, args.toList())
        failures.removeFirstOrNull()?.let { throw it }
    }
}
