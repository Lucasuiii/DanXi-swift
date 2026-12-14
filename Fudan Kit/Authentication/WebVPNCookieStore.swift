import Foundation

/// Preserves WebVPN session cookies across app launches and manages route node health.
public enum WebVPNCookieStore {
    public static let domain = "webvpn.fudan.edu.cn"
    public static let loginURL = URL(string: "https://webvpn.fudan.edu.cn/login?cas_login=true")!
    private static let routeCookieName = "route"
    private static let storageKey = "webvpn-cookies"

    public static func isWebVPNHost(_ host: String?) -> Bool {
        host?.lowercased() == domain
    }

    public static func save() {
        let cookies = (HTTPCookieStorage.shared.cookies ?? [])
            // Exclude transient load-balancer route cookies so stale or unhealthy nodes are not pinned across launches.
            .filter { isWebVPNCookie($0) && $0.name != routeCookieName }
            .map(PersistedCookie.init)

        if let data = try? JSONEncoder().encode(cookies) {
            UserDefaults.standard.set(data, forKey: storageKey)
        }
    }

    public static func restore() {
        guard let data = UserDefaults.standard.data(forKey: storageKey),
              let cookies = try? JSONDecoder().decode([PersistedCookie].self, from: data) else {
            return
        }

        cookies.filter { $0.name != routeCookieName }
            .compactMap(\.cookie)
            .forEach(HTTPCookieStorage.shared.setCookie)
    }

    public static func clear() {
        UserDefaults.standard.removeObject(forKey: storageKey)
        dropRouteCookies()
    }

    public static func hasRouteCookie(in storage: HTTPCookieStorage = .shared) -> Bool {
        (storage.cookies ?? []).contains { isWebVPNCookie($0) && $0.name == routeCookieName }
    }

    public static func dropRouteCookies(from storage: HTTPCookieStorage = .shared) {
        for cookie in storage.cookies ?? [] where isWebVPNCookie(cookie) && cookie.name == routeCookieName {
            storage.deleteCookie(cookie)
        }
    }

    /// Probes `/login?cas_login=true` after clearing the sticky `route` cookie until the load balancer assigns a healthy backend node.
    @discardableResult
    public static func selectHealthyRoute(
        attempts: Int = 12,
        probeTimeout: TimeInterval = 2.0,
        storage: HTTPCookieStorage = .shared
    ) async throws -> Bool {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = storage
        config.timeoutIntervalForRequest = probeTimeout
        let session = URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        return try await selectHealthyRoute(attempts: attempts, storage: storage) { request in
            try await session.data(for: request)
        }
    }

    static func selectHealthyRoute(
        attempts: Int = 12,
        storage: HTTPCookieStorage = .shared,
        perform: (URLRequest) async throws -> (Data, URLResponse)
    ) async throws -> Bool {
        guard attempts > 0 else { return false }
        let probeRequest = constructRequest(loginURL)

        for _ in 0..<attempts {
            try Task.checkCancellation()
            dropRouteCookies(from: storage)
            do {
                let (_, response) = try await perform(probeRequest)
                if let http = response as? HTTPURLResponse, (200..<400).contains(http.statusCode) {
                    return true
                }
            } catch let error as URLError where isTransientError(error) {
                continue
            }
        }

        dropRouteCookies(from: storage)
        return false
    }

    static func isTransientError(_ error: Error) -> Bool {
        guard let urlError = error as? URLError else { return false }
        return [.timedOut, .cannotConnectToHost, .networkConnectionLost].contains(urlError.code)
    }

    private static func isWebVPNCookie(_ cookie: HTTPCookie) -> Bool {
        let host = cookie.domain.lowercased()
        return host == domain || host == ".\(domain)"
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private struct PersistedCookie: Codable {
    let name: String
    let value: String
    let domain: String
    let path: String
    let expiresDate: Date?
    let isSecure: Bool

    init(_ cookie: HTTPCookie) {
        name = cookie.name
        value = cookie.value
        domain = cookie.domain
        path = cookie.path
        expiresDate = cookie.expiresDate
        isSecure = cookie.isSecure
    }

    var cookie: HTTPCookie? {
        var properties: [HTTPCookiePropertyKey: Any] = [
            .name: name,
            .value: value,
            .domain: domain,
            .path: path,
        ]
        if let expiresDate {
            properties[.expires] = expiresDate
        }
        if isSecure {
            properties[.secure] = "TRUE"
        }
        return HTTPCookie(properties: properties)
    }
}
