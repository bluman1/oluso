package oluso

import java.net.CookieManager
import java.net.HttpURLConnection
import java.net.ProtocolException
import java.net.URI

/** Sends requests with HttpURLConnection, and answers Oluso's challenges. When a response is a 429 with a
 * proof-of-work puzzle, it solves the puzzle, sends the answer, and repeats the request once.
 *
 * `send` blocks, so call it off the main thread. Interrupting the thread stops the solving. Keep one client for the
 * app: `cookies` holds the pass.
 *
 * It follows up to five redirects. Cookies and credentials stay with the scheme, host, and port they were for.
 *
 * `maxDifficulty` is the hardest puzzle to solve, in bits. Each bit doubles the work. */
class OlusoClient(
    private val maxDifficulty: Int = 24,
    private val cookies: CookieManager = CookieManager(),
    private val connectTimeout: Int = 10_000,
    private val readTimeout: Int = 30_000,
) {
    class Request(
        val url: URI,
        val method: String = "GET",
        val headers: Map<String, String> = emptyMap(),
        val body: ByteArray? = null,
    )

    class Response(val status: Int, val url: URI, val headers: Map<String, List<String>>, val body: ByteArray)

    private val answers = Answers(maxDifficulty)

    fun send(request: Request): Response {
        val before = answers.passes
        val first = exchange(request)
        if (first.status != 429) return first
        val challenge = Challenge.find(first.body.decodeToString(), maxDifficulty) ?: return first
        val submit = challenge.submitTo(first.url) ?: return first
        val program = request.headers.filterKeys { name -> PROGRAM_HEADERS.any { it.equals(name, ignoreCase = true) } }
        val passed = answers.answer(challenge, before, { false }) { body ->
            val headers = program + ("Content-Type" to "application/json")
            exchange(Request(submit, "POST", headers, body.toByteArray())).let { it.status to it.body.decodeToString() }
        }
        return if (passed) exchange(request) else first
    }

    /** Sends a request and follows its redirects. HttpURLConnection could do that, but it can carry the headers of the
     * first address to the next one, cookies included. */
    private fun exchange(request: Request): Response {
        var next = request
        val ports = HashMap<String, Int>() // the port each host was first asked on
        repeat(MAX_REDIRECTS + 1) {
            val sameServer = ports.getOrPut(next.url.host.orEmpty().lowercase()) { portOf(next.url) } == portOf(next.url)
            val response = once(next, if (sameServer) stored(next.url) else emptyList())
            next = redirect(next, response) ?: return response
        }
        throw ProtocolException("more than $MAX_REDIRECTS redirects")
    }

    /** The request a redirect asks for, or null when the response isn't one to follow. Going from https to http isn't
     * followed, as HttpURLConnection doesn't either. */
    private fun redirect(from: Request, response: Response): Request? {
        if (response.status !in REDIRECTS) return null
        val location = response.headers.entries.firstOrNull { it.key.equals("Location", ignoreCase = true) }?.value?.firstOrNull()
        val to = try { from.url.resolve(location ?: return null) } catch (_: IllegalArgumentException) { return null }
        val followed = to.scheme.equals("https", ignoreCase = true) ||
            to.scheme.equals("http", ignoreCase = true) && from.url.scheme.equals("http", ignoreCase = true)
        if (!followed || to.host == null) return null
        val becomesGet = response.status == 303 && from.method != "HEAD" ||
            (response.status == 301 || response.status == 302) && from.method == "POST"
        val sameOrigin = to.scheme.equals(from.url.scheme, ignoreCase = true) &&
            to.host.equals(from.url.host, ignoreCase = true) && portOf(to) == portOf(from.url)
        val headers = from.headers.filterKeys { name ->
            (sameOrigin || CREDENTIALS.none { it.equals(name, ignoreCase = true) }) &&
                !(becomesGet && name.startsWith("Content-", ignoreCase = true))
        }
        return if (becomesGet) Request(to, "GET", headers) else Request(to, from.method, headers, from.body)
    }

    private fun once(request: Request, stored: List<String>): Response {
        val connection = request.url.toURL().openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.requestMethod = request.method
        connection.connectTimeout = connectTimeout
        connection.readTimeout = readTimeout
        // Java's own Accept header names text/html, which would bring the puzzle as a page.
        connection.setRequestProperty("Accept", "application/json, */*")
        for ((name, value) in request.headers) connection.setRequestProperty(name, value)
        val cookie = (listOfNotNull(connection.getRequestProperty("Cookie")) + stored).joinToString("; ")
        if (cookie.isNotEmpty()) connection.setRequestProperty("Cookie", cookie)
        if (request.body != null) {
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(request.body.size) // also stops Java from silently sending twice
            connection.outputStream.use { it.write(request.body) }
        }
        val status = connection.responseCode
        val headers = connection.headerFields.filterKeys { it != null }
        val body = (if (status >= 400) connection.errorStream else connection.inputStream)?.use { it.readBytes() }
        cookies.put(request.url, headers)
        return Response(status, request.url, headers, body ?: ByteArray(0))
    }

    /** The cookies for an address, as browsers write them. CookieManager.get would write a cookie with a Max-Age in the
     * old $Version form, which servers don't read, and its store can match a host that only ends in the same letters. */
    internal fun stored(url: URI): List<String> {
        val path = url.path.orEmpty().ifEmpty { "/" }
        val host = url.host.orEmpty().lowercase()
        return cookies.cookieStore.get(url).filter {
            val scope = it.path ?: "/"
            val domain = it.domain.orEmpty().lowercase().removePrefix(".").removeSuffix(".local")
            val sameHost = domain == host.removeSuffix(".local")
            (sameHost || it.name != PASS_COOKIE && host.endsWith(".$domain")) &&
                (path == scope || path.startsWith(scope.removeSuffix("/") + "/"))
        }.map { "${it.name}=${it.value}" }
    }

    private fun portOf(url: URI) = if (url.port != -1) url.port else if (url.scheme.equals("https", ignoreCase = true)) 443 else 80

    private companion object {
        const val MAX_REDIRECTS = 5
        val REDIRECTS = setOf(301, 302, 303, 307, 308)
        val CREDENTIALS = listOf("Cookie", "Authorization", "Proxy-Authorization")
    }
}
