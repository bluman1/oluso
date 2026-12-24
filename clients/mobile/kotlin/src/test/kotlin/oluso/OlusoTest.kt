package oluso

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetSocketAddress
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink

private const val TOKEN = "v1.abcdef0123456789.1800000000.8.0011223344556677.0123456789abcdef0123456789abcdef"

private fun puzzle(token: String = TOKEN, difficulty: Any = 8, algorithm: String = ALGORITHM,
                   submit: String = "/.oluso/challenge") =
    """{"error":"Challenge","reference":"ol_1","challenge":{"token":"$token","difficulty":$difficulty,""" +
        """"algorithm":"$algorithm","expires_in":300,"submit":"$submit"}}"""

private fun hex(text: String) = ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** One request the test server got. */
private class Got(val method: String, val path: String, val headers: Map<String, List<String>>, val body: String) {
    fun header(name: String) = headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.first()
}

class OlusoTest {
    private var server: HttpServer? = null
    private val got = CopyOnWriteArrayList<Got>()

    @AfterTest fun stop() { server?.stop(0) }

    /** Serves what `answer` returns, a status and a body. A right answer's response sets the pass cookie. */
    private fun serve(answer: (Got) -> Pair<Int, String>): String {
        val http = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        http.executor = Executors.newCachedThreadPool { work -> Thread(work).apply { isDaemon = true } }
        http.createContext("/") { exchange ->
            val request = Got(exchange.requestMethod, exchange.requestURI.toString(), exchange.requestHeaders.toMap(),
                              exchange.requestBody.readBytes().decodeToString())
            got += request
            val (status, body) = answer(request)
            exchange.responseHeaders.add("Content-Type", "application/json")
            if (request.path == "/.oluso/challenge" && status == 200) {
                exchange.responseHeaders.add("Set-Cookie", "oluso_pass=v1.pass; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax")
            }
            if (status in 300..399) exchange.responseHeaders.add("Location", body)
            exchange.sendResponseHeaders(status, body.length.toLong())
            exchange.responseBody.use { it.write(body.toByteArray()) }
        }
        http.start()
        server = http
        return "http://127.0.0.1:${http.address.port}"
    }

    /** Serves a challenge until the pass comes back, and redirects /to?<status>=<address> there. The test server is
     * 127.0.0.1; localhost is the same server under another host name. */
    private fun redirector(): String = serve { request ->
        val target = Regex("^/to\\?(\\d+)=(.*)$").find(request.path)
        when {
            target != null -> target.groupValues[1].toInt() to target.groupValues[2]
            request.path == "/loop" -> 302 to "/loop"
            request.path == "/gate" && request.header("Cookie") == null -> 429 to puzzle()
            else -> 200 to "{}"
        }
    }

    private fun script(vararg answers: Pair<Int, String>): String {
        val left = ArrayDeque(answers.toList())
        return serve { synchronized(left) { left.removeFirst() } }
    }

    /** Sends one request through each client: status and body. */
    private val clients: Map<String, (String, String, String?) -> Pair<Int, String>> = mapOf(
        "java.net" to { url, method, body ->
            val response = OlusoClient().send(OlusoClient.Request(
                URI(url), method, mapOf("User-Agent" to "Shop/1.0", "Authorization" to "Bearer secret"), body?.toByteArray()))
            response.status to response.body.decodeToString()
        },
        "okhttp" to { url, method, body ->
            val request = Request.Builder().url(url).header("User-Agent", "Shop/1.0").header("Authorization", "Bearer secret")
                .method(method, body?.toRequestBody("text/plain".toMediaType())).build()
            okhttp().newCall(request).execute().use { it.code to it.body!!.string() }
        },
    )

    private fun okhttp() = OkHttpClient.Builder().cookieJar(PassCookieJar()).addInterceptor(OlusoInterceptor()).build()

    private fun each(test: ((String, String, String?) -> Pair<Int, String>) -> Unit) {
        for ((name, client) in clients) {
            got.clear()
            try { test(client) } catch (error: Throwable) { throw AssertionError("$name: ${error.message}", error) }
            server?.stop(0)
        }
    }

    @Test fun `the solver finds the answers Oluso finds`() {
        val vectors = Json.parse(File("../fixtures/challenge-vectors.json").readText()) as Map<*, *>
        assertEquals(ALGORITHM, vectors["algorithm"])
        val solutions = vectors["solutions"] as List<*>
        assertEquals(8, solutions.size)
        for (vector in solutions.map { it as Map<*, *> }) {
            val token = vector["token"] as String
            val difficulty = (vector["difficulty"] as Double).toInt()
            val digest = MessageDigest.getInstance("SHA-256").digest("$token:${vector["answer"]}".toByteArray())
            assertContentEquals(hex(vector["sha256"] as String), digest)
            assertEquals((vector["bits"] as Double).toInt(), leadingZeroBits(digest))
            assertEquals(vector["answer"], solve(token, difficulty))
        }
        for (vector in (vectors["leading_zero_bits"] as List<*>).map { it as Map<*, *> }) {
            assertEquals((vector["bits"] as Double).toInt(), leadingZeroBits(hex(vector["digest"] as String)))
        }
    }

    @Test fun `JSON is read as JSON`() {
        assertEquals(mapOf("a" to listOf(1.0, -2.5e3, true, null), "é\"\n" to mapOf<String, Any?>()),
                     Json.parse(""" { "a" : [ 1, -2.5e3, true, null ], "\u00e9\"\n" : { } } """))
        for (bad in listOf("", "{", "{\"a\":1,}", "[1 2]", "nul", "\"\\x\"", "{} x", "[".repeat(5000), "\"\\u12\"")) {
            assertFailsWith<IllegalArgumentException>(bad.take(20)) { Json.parse(bad) }
        }
        assertNull(Challenge.find("[".repeat(100_000), 24))
    }

    @Test fun `a challenge is answered and the request sent again`() = each { send ->
        val url = script(429 to puzzle(), 200 to """{"ok":true}""", 200 to "done")
        assertEquals(200 to "done", send("$url/orders?x=1", "POST", "order"))
        assertEquals(listOf("POST /orders?x=1", "POST /.oluso/challenge", "POST /orders?x=1"),
                     got.map { "${it.method} ${it.path}" })
        assertEquals(listOf("order", "order"), listOf(got[0].body, got[2].body))
        assertEquals("""{"token":"$TOKEN","answer":"${solve(TOKEN, 8)}"}""", got[1].body)
        assertTrue(got[1].header("Content-Type")!!.startsWith("application/json"))
        // A pass belongs to the program that earned it, so the answer names the same one as the request.
        assertEquals("Shop/1.0", got[1].header("User-Agent"))
        assertNull(got[1].header("Authorization"))
        assertNull(got[0].header("Cookie"))
        assertEquals("oluso_pass=v1.pass", got[2].header("Cookie"))
    }

    @Test fun `a refused answer brings a fresh puzzle, three tries in all`() = each { send ->
        var url = script(429 to puzzle(), 403 to puzzle(TOKEN + "1"), 200 to "{}", 200 to "done")
        assertEquals(200 to "done", send(url, "GET", null))
        assertTrue(got[2].body.contains(TOKEN + "1"))
        got.clear()
        server!!.stop(0)
        url = script(429 to puzzle(), 403 to puzzle(TOKEN + "1"), 403 to puzzle(TOKEN + "2"), 403 to puzzle(TOKEN + "3"))
        assertEquals(429 to puzzle(), send(url, "GET", null))
        assertEquals(4, got.size)
    }

    @Test fun `a second challenge goes back to the caller`() = each { send ->
        val url = script(429 to puzzle(), 200 to "{}", 429 to puzzle("second"))
        assertEquals(429 to puzzle("second"), send(url, "GET", null))
        assertEquals(3, got.size)
    }

    @Test fun `everything else goes back unchanged`() = each { send ->
        val answers = listOf(429 to """{"error":"Too many attempts"}""", 429 to "<html>", 403 to puzzle(),
                             429 to puzzle(algorithm = "md5"), 429 to puzzle(difficulty = 25),
                             429 to puzzle(difficulty = "\"8\""), 429 to puzzle(submit = "https://evil.example/x"),
                             200 to "fine")
        for (answer in answers) {
            got.clear()
            assertEquals(answer, send(script(answer), "GET", null))
            assertEquals(1, got.size)
            server!!.stop(0)
        }
    }

    @Test fun `a page is never asked for`() {
        // Java's own Accept header names text/html first, which would bring the puzzle as a page.
        OlusoClient().send(OlusoClient.Request(URI(script(200 to "ok"))))
        assertEquals("application/json, */*", got[0].header("Accept"))
    }

    @Test fun `a body that can be sent once isn't sent again`() {
        val once = object : RequestBody() {
            override fun contentType() = null
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) { sink.writeUtf8("once") }
        }
        val url = script(429 to puzzle())
        okhttp().newCall(Request.Builder().url(url).post(once).build()).execute().use { assertEquals(429, it.code) }
        assertEquals(1, got.size)
    }

    @Test fun `requests challenged together share one answer`() {
        for (shared in listOf<(String) -> Int>(
            OlusoClient().let { client -> { url -> client.send(OlusoClient.Request(URI(url))).status } },
            okhttp().let { client -> { url -> client.newCall(Request.Builder().url(url).build()).execute().use { it.code } } })) {
            got.clear()
            val url = serve { request ->
                val passed = request.header("Cookie") != null || request.path == "/.oluso/challenge"
                if (!passed) Thread.sleep(50)
                if (passed) 200 to "{}" else 429 to puzzle(difficulty = 14)
            }
            val statuses = CopyOnWriteArrayList<Int>()
            (1..3).map { thread { statuses += shared(url) } }.forEach { it.join() }
            assertEquals(listOf(200, 200, 200), statuses.toList())
            assertEquals(1, got.count { it.path == "/.oluso/challenge" })
            server!!.stop(0)
        }
    }

    @Test fun `a redirect to another host carries no pass and no credentials`() {
        val url = redirector()
        val away = url.replace("127.0.0.1", "localhost")
        val plain = OlusoClient()
        val ok = okhttp()
        val senders = mapOf<String, (String) -> Int>(
            "java.net" to { address -> plain.send(OlusoClient.Request(URI(address),
                headers = mapOf("Authorization" to "Bearer secret"))).status },
            "okhttp" to { address -> ok.newCall(Request.Builder().url(address).header("Authorization", "Bearer secret").build())
                .execute().use { it.code } })
        for ((name, send) in senders) {
            assertEquals(200, send("$url/gate"), name) // earns the pass
            got.clear()
            assertEquals(200, send("$url/to?302=/here"), name)
            assertEquals(listOf("oluso_pass=v1.pass", "oluso_pass=v1.pass"), got.map { it.header("Cookie") }, name)
            got.clear()
            assertEquals(200, send("$url/to?302=$away/there"), name)
            assertEquals(listOf("oluso_pass=v1.pass", null), got.map { it.header("Cookie") }, name)
            assertEquals(listOf("Bearer secret", null), got.map { it.header("Authorization") }, name)
        }
    }

    @Test fun `a redirect to another port carries no pass, and a hand-set cookie stays with its host`() {
        val url = redirector()
        val first = server!!
        val other = redirector() // the same host on another port
        try {
            val client = OlusoClient()
            assertEquals(200, client.send(OlusoClient.Request(URI("$url/gate"))).status)
            got.clear()
            client.send(OlusoClient.Request(URI("$url/to?307=$other/there"), headers = mapOf("cookie" to "mine=1")))
            assertEquals(listOf("mine=1; oluso_pass=v1.pass", null), got.map { it.header("Cookie") })
        } finally { first.stop(0) }
    }

    @Test fun `redirects keep or drop the body as HTTP says, and stop at a limit`() {
        val url = redirector()
        val client = OlusoClient()
        val headers = mapOf("Content-Type" to "text/plain")
        for ((status, expected) in listOf(301 to "GET ", 302 to "GET ", 303 to "GET ", 307 to "POST order", 308 to "POST order")) {
            got.clear()
            val response = client.send(OlusoClient.Request(URI("$url/to?$status=/here"), "POST", headers, "order".toByteArray()))
            assertEquals("$url/here", response.url.toString())
            assertEquals(expected, "${got[1].method} ${got[1].body}")
        }
        got.clear()
        assertFailsWith<java.io.IOException> { client.send(OlusoClient.Request(URI("$url/to?302=/loop"))) }
        assertEquals(6, got.size) // the request and five redirects
        assertEquals(302, client.send(OlusoClient.Request(URI("$url/to?302=file:///etc/hosts"))).status)
    }

    @Test fun `a host that only ends in the same letters gets no cookie`() {
        val jar = java.net.CookieManager()
        jar.put(URI("https://example.com/"), mapOf("Set-Cookie" to listOf("oluso_pass=v1; Path=/; Max-Age=60", "sid=2; Path=/")))
        val client = OlusoClient(cookies = jar)
        assertEquals(listOf("oluso_pass=v1", "sid=2"), client.stored(URI("https://example.com/a")).sorted())
        assertEquals(emptyList(), client.stored(URI("https://evilexample.com/a")))
        assertTrue(client.stored(URI("https://sub.example.com/a")).none { it.startsWith("oluso_pass") })
    }

    @Test fun `a cancelled call stops solving`() {
        val url = script(429 to puzzle(difficulty = 28))
        val client = OkHttpClient.Builder().cookieJar(PassCookieJar()).addInterceptor(OlusoInterceptor(28)).build()
        val call = client.newCall(Request.Builder().url(url).build())
        thread { Thread.sleep(300); call.cancel() }
        val start = System.nanoTime()
        assertFailsWith<java.io.IOException> { call.execute() }
        assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start) < 5)
        assertEquals(1, got.size)
    }

    /** Runs against clients/browser/test/challenge_app.py when OLUSO_TEST_APP_URL has its address. */
    @Test fun `against the real challenge code`() {
        val app = System.getenv("OLUSO_TEST_APP_URL") ?: return println("skipped: set OLUSO_TEST_APP_URL")
        val client = OlusoClient()
        val request = OlusoClient.Request(URI("$app/busy"), "POST", mapOf("User-Agent" to "Shop/1.0"), "order 1".toByteArray())
        client.send(request) // the limit's one free request
        val response = client.send(request)
        assertEquals(200 to """{"method": "POST", "body": "order 1"}""", response.status to response.body.decodeToString())
        val call = Request.Builder().url("$app/busy").header("User-Agent", "Shop/2.0").post("order 2".toRequestBody()).build()
        okhttp().newCall(call).execute().use { assertEquals(200, it.code) }
    }
}
