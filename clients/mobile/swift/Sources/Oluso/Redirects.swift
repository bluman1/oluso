import Foundation

/// Keeps cookies and credentials with the server they were for. URLSession carries the headers an app set by hand to
/// wherever a redirect leads, and its cookie storage gives a host's cookies to every port.
final class Redirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private static let credentials = ["Cookie", "Authorization", "Proxy-Authorization"]

    private let sessionDelegate: URLSessionTaskDelegate?

    init(_ session: URLSession) { sessionDelegate = session.delegate as? URLSessionTaskDelegate }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        let from = response.url, first = task.originalRequest?.url
        let trim: @Sendable (URLRequest) -> URLRequest = { Self.trimmed(Self.trimmed($0, from: first), from: from) }
        let finish: @Sendable (URLRequest?) -> Void = { completionHandler($0.map(trim)) }
        // A task's delegate stands in for the session's, so the session's own answer has to be asked for.
        if sessionDelegate?.urlSession?(session, task: task, willPerformHTTPRedirection: response,
                                        newRequest: trim(request), completionHandler: finish) == nil {
            finish(request)
        }
    }

    static func trimmed(_ request: URLRequest, from: URL?) -> URLRequest {
        let to = request.url
        let sameHost = to?.host?.lowercased() == from?.host?.lowercased()
        if sameHost, to?.scheme?.lowercased() == from?.scheme?.lowercased(), port(to) == port(from) { return request }
        var request = request
        for name in credentials { request.setValue(nil, forHTTPHeaderField: name) }
        // On another host, the storage picks that host's own cookies. On another port or scheme, it would pick these.
        if sameHost { request.httpShouldHandleCookies = false }
        return request
    }

    private static func port(_ url: URL?) -> Int? { url?.port ?? (url?.scheme?.lowercased() == "https" ? 443 : 80) }
}
