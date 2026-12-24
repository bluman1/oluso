import Foundation

/// Sends requests, and answers Oluso's challenges. When a response is a 429 with a proof-of-work puzzle, it solves the
/// puzzle, sends the answer, and repeats the request once. The session's cookie storage keeps the pass.
public actor OlusoClient {
    public typealias Send = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    private struct Work {
        let task: Task<Bool, Never>
        var waiting: Set<UUID>
    }

    private static let tries = 3 // a refused answer comes back with a fresh puzzle
    /// What names the program that sent a request. A pass works only for the program that earned it.
    private static let programHeaders = ["User-Agent", "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform"]

    private let send: Send
    private let maxDifficulty: Int
    private var answering: [URL: Work] = [:] // requests challenged together share one answer

    /// - Parameters:
    ///   - session: The session that sends every request. It must store cookies, as sessions do by default.
    ///   - maxDifficulty: The hardest puzzle to solve, in bits. Each bit doubles the work.
    public init(session: URLSession = .shared, maxDifficulty: Int = 24) {
        self.init(maxDifficulty: maxDifficulty, send: { try await session.data(for: $0, delegate: Redirects(session)) })
    }

    /// For an app with its own networking layer. `send` must keep cookies from one request to the next, and must not
    /// carry them, or credentials, to another host when it follows a redirect.
    public init(maxDifficulty: Int = 24, send: @escaping Send) {
        self.maxDifficulty = maxDifficulty
        self.send = send
    }

    /// Use this in place of `URLSession.data(for:)`.
    public func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let first = try await send(request)
        guard let response = first.1 as? HTTPURLResponse, response.statusCode == 429,
              request.httpBodyStream == nil, // a stream can't be sent twice
              let challenge = Challenge.find(in: first.0, maxDifficulty: maxDifficulty),
              let submit = Self.submitURL(challenge, from: response.url ?? request.url)
        else { return first }
        let passed = await answered(challenge, at: submit, for: request)
        try Task.checkCancellation()
        return passed ? try await send(request) : first
    }

    /// Waits for the answer to this address's puzzle, starting it if nobody has. When the last request waiting for it
    /// is cancelled, the solving stops.
    private func answered(_ challenge: Challenge, at submit: URL, for request: URLRequest) async -> Bool {
        let id = UUID()
        if answering[submit] == nil {
            let program = Self.programHeaders.compactMap { name in
                request.value(forHTTPHeaderField: name).map { (name, $0) }
            }
            let task = Task.detached { [send, maxDifficulty] in
                await Self.answer(challenge, at: submit, program: program, maxDifficulty: maxDifficulty, send: send)
            }
            answering[submit] = Work(task: task, waiting: [])
        }
        answering[submit]!.waiting.insert(id)
        let task = answering[submit]!.task
        let passed = await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            Task { await self.leave(id, submit) }
        }
        leave(id, submit)
        return passed
    }

    private func leave(_ id: UUID, _ submit: URL) {
        guard answering[submit]?.waiting.remove(id) != nil, answering[submit]!.waiting.isEmpty else { return }
        answering.removeValue(forKey: submit)?.task.cancel()
    }

    private static func answer(_ first: Challenge, at submit: URL, program: [(String, String)], maxDifficulty: Int,
                               send: Send) async -> Bool {
        var challenge = first
        for _ in 0..<tries {
            guard let answer = try? await solve(token: challenge.token, difficulty: challenge.difficulty),
                  let body = try? JSONEncoder().encode(["token": challenge.token, "answer": answer]) else { return false }
            var request = URLRequest(url: submit)
            request.httpMethod = "POST"
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            for (name, value) in program { request.setValue(value, forHTTPHeaderField: name) }
            guard let (data, response) = try? await send(request) else { return false }
            if (response as? HTTPURLResponse)?.statusCode == 200 { return true }
            guard let next = Challenge.find(in: data, maxDifficulty: maxDifficulty) else { return false }
            challenge = next
        }
        return false
    }

    /// Where the answer goes: a path on the origin that sent the puzzle, and nowhere else.
    private static func submitURL(_ challenge: Challenge, from origin: URL?) -> URL? {
        guard let origin, let url = URL(string: challenge.submit, relativeTo: origin)?.absoluteURL,
              url.scheme == origin.scheme, url.host == origin.host, url.port == origin.port else { return nil }
        return url
    }
}
