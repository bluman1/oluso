// Finding and solving the puzzle in a 429 from Oluso. OlusoClient.kt and OlusoInterceptor.kt both use this file.
package oluso

import java.io.IOException
import java.io.InterruptedIOException
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.locks.ReentrantLock

internal const val ALGORITHM = "sha256-leading-zero-bits"
internal const val PASS_COOKIE = "oluso_pass"
private const val TRIES = 3 // a refused answer comes back with a fresh puzzle

/** What names the program that sent a request. A pass works only for the program that earned it. */
internal val PROGRAM_HEADERS = listOf("User-Agent", "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform")

internal class Challenge(val token: String, val difficulty: Int, private val submit: String) {
    /** Where the answer goes: a path on the origin that sent the puzzle, and nowhere else. */
    fun submitTo(origin: URI): URI? {
        val url = try { origin.resolve(submit) } catch (_: IllegalArgumentException) { return null }
        return url.takeIf { it.scheme == origin.scheme && it.host == origin.host && it.port == origin.port }
    }

    companion object {
        /** The puzzle in a response's body, or null when there's none this client can solve. */
        fun find(body: String, maxDifficulty: Int): Challenge? {
            val data = try { Json.parse(body) } catch (_: IllegalArgumentException) { return null }
            val puzzle = (data as? Map<*, *>)?.get("challenge") as? Map<*, *> ?: return null
            val token = puzzle["token"] as? String ?: return null
            val difficulty = puzzle["difficulty"] as? Double ?: return null
            val submit = puzzle["submit"] as? String ?: return null
            if (puzzle["algorithm"] != ALGORITHM || difficulty > maxDifficulty) return null
            return Challenge(token, difficulty.toInt(), submit)
        }
    }
}

/** The first whole number n, as text, for which SHA-256(token + ":" + n) starts with `difficulty` zero bits. Throws
 * InterruptedIOException when the thread is interrupted or `cancelled` returns true. */
fun solve(token: String, difficulty: Int, cancelled: () -> Boolean = { false }): String {
    val sha256 = MessageDigest.getInstance("SHA-256")
    val prefix = "$token:".toByteArray()
    var n = 0L
    while (true) {
        val answer = n.toString()
        sha256.update(prefix)
        if (leadingZeroBits(sha256.digest(answer.toByteArray())) >= difficulty) return answer
        n++
        if (n % 4096 == 0L && (Thread.currentThread().isInterrupted || cancelled())) {
            throw InterruptedIOException("cancelled")
        }
    }
}

fun leadingZeroBits(digest: ByteArray): Int {
    var bits = 0
    for (byte in digest) {
        val value = byte.toInt() and 0xff
        if (value != 0) return bits + Integer.numberOfLeadingZeros(value) - 24
        bits += 8
    }
    return bits
}

/** Answers puzzles for one client, one at a time, so requests challenged together share one answer. */
internal class Answers(private val maxDifficulty: Int) {
    private val lock = ReentrantLock()

    /** How many passes this client has earned. Read it before sending a request. */
    @Volatile var passes = 0
        private set

    /** True once there's a pass newer than `before`. `submit` posts a JSON body and returns the status and body. */
    fun answer(first: Challenge, before: Int, cancelled: () -> Boolean, submit: (String) -> Pair<Int, String>): Boolean {
        try { lock.lockInterruptibly() } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("cancelled")
        }
        try {
            if (passes != before) return true
            var challenge = first
            repeat(TRIES) {
                val answer = solve(challenge.token, challenge.difficulty, cancelled)
                val (status, body) = try {
                    submit("""{"token":${Json.quote(challenge.token)},"answer":"$answer"}""")
                } catch (error: IOException) {
                    if (cancelled()) throw error
                    return false
                }
                if (status == 200) {
                    passes++
                    return true
                }
                challenge = Challenge.find(body, maxDifficulty) ?: return false
            }
            return false
        } finally {
            lock.unlock()
        }
    }
}

/** Enough JSON to read a puzzle, so this file needs no library. Objects are maps and numbers are doubles. */
internal object Json {
    /** Throws IllegalArgumentException when the text isn't JSON. */
    fun parse(text: String): Any? = Reader(text).run { value(0).also { space(); require(at == text.length) { "extra text" } } }

    fun quote(text: String): String = buildString {
        append('"')
        for (c in text) if (c == '"' || c == '\\' || c < ' ') append("\\u%04x".format(c.code)) else append(c)
        append('"')
    }

    private val NUMBER = Regex("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")
    private const val ESCAPES = "\"\"\\\\//b\bf\u000cn\nr\rt\t" // each escape's letter, then what it means

    private class Reader(val text: String) {
        var at = 0

        fun space() { while (at < text.length && text[at] in " \t\r\n") at++ }

        fun take(c: Char): Boolean { space(); return (at < text.length && text[at] == c).also { if (it) at++ } }

        fun value(depth: Int): Any? {
            require(depth < 50) { "too deep" }
            return when {
                take('{') -> LinkedHashMap<String, Any?>().also { map ->
                    if (!take('}')) {
                        do {
                            require(take('"')) { "expected a name" }
                            val name = string()
                            require(take(':')) { "expected a colon" }
                            map[name] = value(depth + 1)
                        } while (take(','))
                        require(take('}')) { "expected a brace" }
                    }
                }
                take('[') -> ArrayList<Any?>().also { list ->
                    if (!take(']')) {
                        do list += value(depth + 1) while (take(','))
                        require(take(']')) { "expected a bracket" }
                    }
                }
                take('"') -> string()
                word("true") -> true
                word("false") -> false
                word("null") -> null
                else -> number()
            }
        }

        fun word(word: String) = text.startsWith(word, at).also { if (it) at += word.length }

        fun number(): Double {
            val end = (at until text.length).firstOrNull { text[it] !in "+-.eE0123456789" } ?: text.length
            val digits = text.substring(at, end)
            require(NUMBER.matches(digits)) { "expected a value" }
            at = end
            return digits.toDouble()
        }

        fun string(): String = buildString {
            while (true) {
                require(at < text.length) { "unfinished text" }
                val c = text[at++]
                if (c == '"') break
                require(c >= ' ') { "a control character" }
                if (c != '\\') { append(c); continue }
                require(at < text.length) { "unfinished text" }
                val letter = text[at++]
                if (letter == 'u') {
                    val digits = text.substring(at, minOf(at + 4, text.length))
                    require(digits.length == 4 && digits.all { it in "0123456789abcdefABCDEF" }) { "a bad escape" }
                    append(digits.toInt(16).toChar())
                    at += 4
                } else {
                    val known = (ESCAPES.indices step 2).firstOrNull { ESCAPES[it] == letter }
                    append(ESCAPES[requireNotNull(known) { "a bad escape" } + 1])
                }
            }
        }
    }
}
