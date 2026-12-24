import CryptoKit
import Foundation

/// The puzzle in a 429 from Oluso.
struct Challenge: Decodable {
    static let algorithm = "sha256-leading-zero-bits"

    let token: String
    let difficulty: Int
    let algorithm: String
    let submit: String

    /// The puzzle in a response's body, or nil when there's none this client can solve.
    static func find(in body: Data, maxDifficulty: Int) -> Challenge? {
        struct Envelope: Decodable { let challenge: Challenge }
        guard let challenge = try? JSONDecoder().decode(Envelope.self, from: body).challenge,
              challenge.algorithm == algorithm, challenge.difficulty <= maxDifficulty else { return nil }
        return challenge
    }
}

/// The first whole number n, as text, for which SHA-256(token + ":" + n) starts with `difficulty` zero bits. Throws
/// `CancellationError` when its task is cancelled.
public func solve(token: String, difficulty: Int) async throws -> String {
    var prefix = SHA256()
    prefix.update(data: Data("\(token):".utf8))
    var n = 0
    while true {
        let answer = String(n)
        var hash = prefix
        hash.update(data: Data(answer.utf8))
        if leadingZeroBits(hash.finalize()) >= difficulty { return answer }
        n += 1
        if n % 4096 == 0 {
            try Task.checkCancellation()
            await Task.yield()
        }
    }
}

public func leadingZeroBits(_ digest: some Sequence<UInt8>) -> Int {
    var bits = 0
    for byte in digest {
        if byte != 0 { return bits + byte.leadingZeroBitCount }
        bits += 8
    }
    return bits
}
