import CryptoKit
import Foundation
import Network
import XCTest
@testable import Oluso

private struct Vectors: Decodable {
    struct Solution: Decodable { let token: String, difficulty: Int, answer: String, sha256: String, bits: Int }
    struct Digest: Decodable { let digest: String, bits: Int }
    let algorithm: String, solutions: [Solution], leading_zero_bits: [Digest]

    static func load() throws -> Vectors {
        let mobile = (0..<4).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        let data = try Data(contentsOf: mobile.appendingPathComponent("fixtures/challenge-vectors.json"))
        return try JSONDecoder().decode(Vectors.self, from: data)
    }
}

private func bytes(_ hex: String) -> [UInt8] {
    stride(from: 0, to: hex.count, by: 2).map { offset in
        let start = hex.index(hex.startIndex, offsetBy: offset)
        return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
    }
}

private let token = "v1.abcdef0123456789.1800000000.8.0011223344556677.0123456789abcdef0123456789abcdef"

private func puzzle(token: String = token, difficulty: Int = 8, algorithm: String = "sha256-leading-zero-bits",
                    submit: String = "/.oluso/challenge") -> String {
    """
    {"error":"Challenge","reference":"ol_1","challenge":{"token":"\(token)","difficulty":\(difficulty),\
    "algorithm":"\(algorithm)","expires_in":300,"submit":"\(submit)"}}
    """
}

/// The challenge of a site that uses a provider such as Turnstile, which this client can't answer.
private let provided = """
    {"error":"Challenge","reference":"ol_1","challenge":{"token":"\(token)","algorithm":"provider","expires_in":300,\
    "submit":"/.oluso/challenge","provider":{"name":"turnstile","site_key":"k","script":"https://example.com/x.js"}}}
    """

/// A server that answers from a list and keeps what it got.
private actor Script {
    private(set) var requests: [URLRequest] = []
    private var answers: [(Int, String)]

    init(_ answers: [(Int, String)]) { self.answers = answers }

    func answer(_ request: URLRequest) throws -> (Data, URLResponse) {
        requests.append(request)
        if answers.isEmpty { throw URLError(.notConnectedToInternet) }
        let (status, body) = answers.removeFirst()
        return (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil,
                                                 headerFields: ["Content-Type": "application/json"])!)
    }
}

/// A real HTTP server on this Mac, so URLSession handles cookies and redirects itself. It challenges /gate until the
/// pass comes back, and redirects /to?<address> there. localhost is the same server under another host name.
private final class RedirectServer: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "server")
    private var got: [String] = []
    var port: UInt16 { listener.port!.rawValue }
    var requests: [String] { queue.sync { got } }

    init() async throws {
        listener = try NWListener(using: .tcp)
        listener.newConnectionHandler = { [weak self] in self?.accept($0) }
        await withCheckedContinuation { (ready: CheckedContinuation<Void, Never>) in
            listener.stateUpdateHandler = { if case .ready = $0 { ready.resume() } }
            listener.start(queue: queue)
        }
    }

    func stop() { listener.cancel() }
    func forget() { queue.sync { got = [] } }

    /// The value of a header in each request, in order.
    func values(_ name: String) -> [String?] {
        requests.map { request in
            request.components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix(name.lowercased() + ":") }
                .map { $0.dropFirst(name.count + 1).trimmingCharacters(in: .whitespaces) }
        }
    }

    private func accept(_ connection: NWConnection) {
        connection.start(queue: queue)
        read(connection, Data())
    }

    private func read(_ connection: NWConnection, _ before: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, error in
            let all = before + (data ?? Data()), text = String(decoding: all, as: UTF8.self)
            guard let end = text.range(of: "\r\n\r\n") else {
                if !done && error == nil { self.read(connection, all) }
                return
            }
            let length = text.components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("content-length:") }
                .flatMap { Int($0.dropFirst(15).trimmingCharacters(in: .whitespaces)) } ?? 0
            if text[end.upperBound...].utf8.count < length { return self.read(connection, all) }
            self.got.append(text)
            let path = text.split(separator: " ")[1]
            var head = "HTTP/1.1 200 OK", body = "{}"
            if path.hasPrefix("/to?") {
                head = "HTTP/1.1 307 Temporary Redirect\r\nLocation: \(path.dropFirst(4))"
            } else if path == "/.oluso/challenge" {
                head += "\r\nSet-Cookie: oluso_pass=v1.pass; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax"
            } else if path == "/gate", !text.contains("oluso_pass=") {
                head = "HTTP/1.1 429 Too Many Requests"
                body = puzzle()
            }
            let answer = "\(head)\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
            connection.send(content: Data(answer.utf8), completion: .contentProcessed { _ in connection.cancel() })
        }
    }
}

final class OlusoTests: XCTestCase {
    private let url = URL(string: "https://app.example.com/orders?x=1")!

    private func run(_ answers: [(Int, String)], _ request: URLRequest? = nil) async throws
        -> (status: Int, body: String, requests: [URLRequest]) {
        let script = Script(answers)
        let client = OlusoClient(send: { try await script.answer($0) })
        let (data, response) = try await client.data(for: request ?? URLRequest(url: url))
        return ((response as! HTTPURLResponse).statusCode, String(decoding: data, as: UTF8.self), await script.requests)
    }

    func testTheSolverFindsTheAnswersOlusoFinds() async throws {
        let vectors = try Vectors.load()
        XCTAssertEqual(vectors.algorithm, Challenge.algorithm)
        XCTAssertEqual(vectors.solutions.count, 8)
        for vector in vectors.solutions {
            let digest = SHA256.hash(data: Data("\(vector.token):\(vector.answer)".utf8))
            XCTAssertEqual(Array(digest), bytes(vector.sha256))
            XCTAssertEqual(leadingZeroBits(digest), vector.bits)
            let answer = try await solve(token: vector.token, difficulty: vector.difficulty)
            XCTAssertEqual(answer, vector.answer)
        }
        for vector in vectors.leading_zero_bits { XCTAssertEqual(leadingZeroBits(bytes(vector.digest)), vector.bits) }
    }

    func testAChallengeIsAnsweredAndTheRequestSentAgain() async throws {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = Data("order".utf8)
        request.setValue("Shop/1.0", forHTTPHeaderField: "User-Agent")
        request.setValue("Bearer secret", forHTTPHeaderField: "Authorization")
        let result = try await run([(429, puzzle()), (200, #"{"ok":true}"#), (200, "done")], request)
        XCTAssertEqual([result.status, result.requests.count], [200, 3])
        XCTAssertEqual(result.body, "done")
        XCTAssertEqual(result.requests[2], request)
        let submit = result.requests[1]
        XCTAssertEqual(submit.url?.absoluteString, "https://app.example.com/.oluso/challenge")
        XCTAssertEqual(submit.httpMethod, "POST")
        XCTAssertEqual(submit.value(forHTTPHeaderField: "Content-Type"), "application/json")
        // A pass belongs to the program that earned it, so the answer names the same one as the request.
        XCTAssertEqual(submit.value(forHTTPHeaderField: "User-Agent"), "Shop/1.0")
        XCTAssertNil(submit.value(forHTTPHeaderField: "Authorization"))
        let sent = try JSONDecoder().decode([String: String].self, from: submit.httpBody!)
        XCTAssertEqual(sent["token"], token)
        let expected = try await solve(token: token, difficulty: 8)
        XCTAssertEqual(sent["answer"], expected)
    }

    func testARefusedAnswerBringsAFreshPuzzleThreeTriesInAll() async throws {
        let solved = try await run([(429, puzzle()), (403, puzzle(token: token + "1")), (200, "{}"), (200, "done")])
        XCTAssertEqual(solved.status, 200)
        XCTAssertTrue(String(decoding: solved.requests[2].httpBody!, as: UTF8.self).contains(token + "1"))
        let refused = try await run([(429, puzzle())] + (1...3).map { (403, puzzle(token: token + "\($0)")) })
        XCTAssertEqual([refused.status, refused.requests.count], [429, 4])
        XCTAssertEqual(refused.body, puzzle())
    }

    func testASecondChallengeGoesBackToTheCaller() async throws {
        let result = try await run([(429, puzzle()), (200, "{}"), (429, puzzle(token: "second"))])
        XCTAssertEqual([result.status, result.requests.count], [429, 3])
        XCTAssertEqual(result.body, puzzle(token: "second"))
    }

    func testEverythingElseGoesBackUnchanged() async throws {
        let answers = [(429, #"{"error":"Too many attempts","reference":"ol_1"}"#), (429, "<html>"), (403, puzzle()),
                       (429, puzzle(algorithm: "md5")), (429, provided), (429, puzzle(difficulty: 25)),
                       (429, puzzle(submit: "https://evil.example/x")), (200, "fine")]
        for (status, body) in answers {
            let result = try await run([(status, body)])
            XCTAssertEqual(result.status, status)
            XCTAssertEqual(result.body, body)
            XCTAssertEqual(result.requests.count, 1)
        }
    }

    func testABodyThatStreamsIsNotSentAgain() async throws {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBodyStream = InputStream(data: Data("once".utf8))
        let result = try await run([(429, puzzle())], request)
        XCTAssertEqual([result.status, result.requests.count], [429, 1])
    }

    func testWhenTheAnswerCannotBeSentTheFirstResponseGoesBack() async throws {
        let result = try await run([(429, puzzle())])
        XCTAssertEqual([result.status, result.requests.count], [429, 2])
    }

    func testRequestsChallengedTogetherShareOneAnswer() async throws {
        actor Server {
            var submits = 0, held = 0
            func answer(_ request: URLRequest) async throws -> (Data, URLResponse) {
                var status = submits > 0 ? 200 : 429
                if request.url!.path == "/.oluso/challenge" { submits += 1; status = 200 }
                return (Data(puzzle(difficulty: 14).utf8),
                        HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
            }
        }
        let server = Server(), url = self.url
        let client = OlusoClient(send: { try await server.answer($0) })
        try await withThrowingTaskGroup(of: Int.self) { group in
            for _ in 0..<3 {
                group.addTask { (try await client.data(for: URLRequest(url: url)).1 as! HTTPURLResponse).statusCode }
            }
            for try await status in group { XCTAssertEqual(status, 200) }
        }
        let submits = await server.submits
        XCTAssertEqual(submits, 1)
    }

    func testCancellingStopsTheSolving() async throws {
        let script = Script([(429, puzzle(difficulty: 28))]), url = self.url
        let client = OlusoClient(maxDifficulty: 28, send: { try await script.answer($0) })
        let task = Task { try await client.data(for: URLRequest(url: url)) }
        try await Task.sleep(nanoseconds: 50_000_000)
        let start = Date()
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("it wasn't cancelled")
        } catch is CancellationError {}
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
    }

    private func status(_ client: OlusoClient, _ url: String, _ headers: [String: String] = [:]) async throws -> Int {
        var request = URLRequest(url: URL(string: url)!)
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        return (try await client.data(for: request).1 as! HTTPURLResponse).statusCode
    }

    func testARedirectToAnotherHostCarriesNoPass() async throws {
        let server = try await RedirectServer()
        defer { server.stop() }
        let home = "http://127.0.0.1:\(server.port)", away = "http://localhost:\(server.port)"
        let client = OlusoClient(session: URLSession(configuration: .ephemeral))
        let earned = try await status(client, "\(home)/gate")
        XCTAssertEqual(earned, 200)
        server.forget()
        _ = try await status(client, "\(home)/to?/here")
        XCTAssertEqual(server.values("Cookie"), ["oluso_pass=v1.pass", "oluso_pass=v1.pass"])
        server.forget()
        let followed = try await status(client, "\(home)/to?\(away)/there")
        XCTAssertEqual(followed, 200)
        XCTAssertEqual(server.values("Cookie"), ["oluso_pass=v1.pass", nil])
    }

    func testARedirectToAnotherHostDropsHandSetCredentials() async throws {
        let server = try await RedirectServer()
        defer { server.stop() }
        let home = "http://127.0.0.1:\(server.port)", away = "http://localhost:\(server.port)"
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil // an app that keeps the pass itself sets the header by hand
        let client = OlusoClient(session: URLSession(configuration: configuration))
        let headers = ["Cookie": "oluso_pass=v1.pass", "Authorization": "Bearer secret", "X-Kept": "yes"]
        _ = try await status(client, "\(home)/to?/here", headers)
        XCTAssertEqual(server.values("Cookie"), ["oluso_pass=v1.pass", "oluso_pass=v1.pass"])
        server.forget()
        _ = try await status(client, "\(home)/to?\(away)/there", headers)
        XCTAssertEqual(server.values("Cookie"), ["oluso_pass=v1.pass", nil])
        XCTAssertEqual(server.values("Authorization"), ["Bearer secret", nil])
        XCTAssertEqual(server.values("X-Kept"), ["yes", "yes"])
    }

    func testARedirectToAnotherPortCarriesNoPass() async throws {
        let server = try await RedirectServer(), other = try await RedirectServer()
        defer { server.stop(); other.stop() }
        let client = OlusoClient(session: URLSession(configuration: .ephemeral))
        _ = try await status(client, "http://127.0.0.1:\(server.port)/gate")
        _ = try await status(client, "http://127.0.0.1:\(server.port)/to?http://127.0.0.1:\(other.port)/there")
        XCTAssertEqual(other.values("Cookie"), [nil])
        // Going through another host on the way doesn't change that.
        _ = try await status(client, "http://127.0.0.1:\(server.port)/to?http://localhost:\(server.port)"
                             + "/to?http://127.0.0.1:\(other.port)/there")
        XCTAssertEqual(other.values("Cookie"), [nil, nil])
    }

    func testTheSessionsOwnDelegateStillDecidesRedirects() async throws {
        final class Refuses: NSObject, URLSessionTaskDelegate {
            func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                            newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
                completionHandler(nil)
            }
        }
        let server = try await RedirectServer()
        defer { server.stop() }
        let session = URLSession(configuration: .ephemeral, delegate: Refuses(), delegateQueue: nil)
        let stopped = try await status(OlusoClient(session: session), "http://127.0.0.1:\(server.port)/to?/here")
        XCTAssertEqual(stopped, 307)
        XCTAssertEqual(server.requests.count, 1)
    }

    /// Runs against clients/browser/test/challenge_app.py when OLUSO_TEST_APP_URL has its address.
    func testAgainstTheRealChallengeCode() async throws {
        guard let address = ProcessInfo.processInfo.environment["OLUSO_TEST_APP_URL"], let app = URL(string: address)
        else { throw XCTSkip("set OLUSO_TEST_APP_URL to run this") }
        let session = URLSession(configuration: .ephemeral), client = OlusoClient(session: session)
        var request = URLRequest(url: app.appendingPathComponent("busy"))
        request.httpMethod = "POST"
        request.httpBody = Data("order 1".utf8)
        _ = try await client.data(for: request) // the limit's one free request
        let (_, stopped) = try await session.data(for: request)
        XCTAssertEqual((stopped as! HTTPURLResponse).statusCode, 429)
        let (data, response) = try await client.data(for: request)
        XCTAssertEqual((response as! HTTPURLResponse).statusCode, 200)
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: data), ["method": "POST", "body": "order 1"])
        let (_, passed) = try await session.data(for: request) // the pass is in the session's cookies
        XCTAssertEqual((passed as! HTTPURLResponse).statusCode, 200)
    }
}
