// For apps that use OkHttp. Leave this file out otherwise.
package oluso

import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody

private const val MAX_PUZZLE = 64L * 1024

/** Answers Oluso's challenges. When a response is a 429 with a proof-of-work puzzle, it solves the puzzle, sends the
 * answer, and repeats the request once. Add it with `addInterceptor`, and give the client a cookie jar that keeps the
 * pass, such as PassCookieJar. Cancelling the call stops the solving.
 *
 * `maxDifficulty` is the hardest puzzle to solve, in bits. Each bit doubles the work. */
class OlusoInterceptor(private val maxDifficulty: Int = 24) : Interceptor {
    private val answers = Answers(maxDifficulty)

    @Throws(IOException::class)
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val before = answers.passes
        val first = chain.proceed(request)
        val sent = request.body
        if (first.code != 429 || sent != null && (sent.isOneShot() || sent.isDuplex())) return first
        val peeked = first.peekBody(MAX_PUZZLE)
        val type = peeked.contentType()
        val bytes = peeked.bytes()
        val challenge = Challenge.find(bytes.decodeToString(), maxDifficulty) ?: return first
        val submit = challenge.submitTo(first.request.url.toUri()) ?: return first

        first.close() // OkHttp allows one open response at a time
        val passed = answers.answer(challenge, before, { chain.call().isCanceled() }) { body ->
            val post = Request.Builder().url(submit.toString()).post(body.toRequestBody("application/json".toMediaType()))
            for (name in PROGRAM_HEADERS) request.header(name)?.let { post.header(name, it) }
            chain.proceed(post.build()).use { it.code to it.peekBody(MAX_PUZZLE).string() }
        }
        return if (passed) chain.proceed(request) else first.newBuilder().body(bytes.toResponseBody(type)).build()
    }
}

/** Keeps Oluso's pass in memory, and hands every other cookie to the app's own jar. */
class PassCookieJar(private val jar: CookieJar = CookieJar.NO_COOKIES) : CookieJar {
    private val passes = ConcurrentHashMap<String, Cookie>()

    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        val (pass, rest) = cookies.partition { it.name == PASS_COOKIE }
        pass.lastOrNull()?.let { passes[url.host] = it }
        if (rest.isNotEmpty()) jar.saveFromResponse(url, rest)
    }

    override fun loadForRequest(url: HttpUrl): List<Cookie> {
        val pass = passes[url.host]?.takeIf { it.matches(url) && it.expiresAt > System.currentTimeMillis() }
        return jar.loadForRequest(url) + listOfNotNull(pass)
    }
}
