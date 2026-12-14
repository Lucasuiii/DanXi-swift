import Foundation
import Utils

/// An actor that coordinates Single Sign-On (SSO) authentication against a
/// central authorization server and fetching from business services that may
/// redirect to that server when unauthenticated.
public actor Authenticator {
    public static let shared = Authenticator()

    // MARK: - State

    /// A mutex-like task reference for serializing login attempts.
    private var task: Task<(), Never>?
    private var routeTask: Task<Bool, Error>?
    private var routeEpoch = 0

    /// Cache of last successful *business host* login time. Used as a soft TTL
    /// (2 hours) to avoid hitting the auth center on every request.
    private var loginStatus: [String: Date]

    /// The secondary account keeps its own cookies for both SSO and eCard.
    private var secondarySession: URLSession?
    private var activeSecondaryCredential: Credential?

    /// The host for the unified authentication center.
    private static let loginHost = "id.fudan.edu.cn"
    private static let secondaryHost = "ecard.fudan.edu.cn"

    /// How long a successful login is considered valid for a given business host.
    private let loginValidity: TimeInterval = 2 * 60 * 60 // 2 hours

    // MARK: - Init

    private init() {
        self.loginStatus = [:]
        self.task = nil
    }

    // MARK: - Public API

    public func authenticateRequest(request: URLRequest) async throws -> (Data, URLResponse) {
        guard let url = request.url else { throw LocatableError() }
        return try await authenticateRequest(request: request, loginURL: url, forceRelogin: false)
    }

    public func authenticateRequest(request: URLRequest, loginURL: URL, forceRelogin: Bool = false) async throws -> (Data, URLResponse) {
        guard let host = request.url?.host() else { throw LocatableError() }

        if forceRelogin && WebVPNCookieStore.isWebVPNHost(loginURL.host) {
            _ = try await ensureHealthyRoute(force: true)
        }

        if !forceRelogin, isLogged(host: host), let direct = try await directFetchWithRouteRecovery(request: request) {
            return direct
        }

        _ = try await performAuthenticate(url: loginURL)

        if let retried = try await directFetchWithRouteRecovery(request: request) {
            return retried
        }

        throw CampusError.loginFailed
    }
    
    /// Redeem the one-time ticket only once, then reuse the normal service session.
    func completeLogin(callback: URL, credential: Credential) async throws {
        try Task.checkCancellation()
        guard let host = callback.host, CredentialStore.shared.credential == credential else { throw SecondaryAuthentication.Failure.expired }
        guard let (_, response) = try await directFetch(request: constructRequest(callback)),
              response.url?.host == host, let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode) else { throw CampusError.loginFailed }
        try Task.checkCancellation()
        guard CredentialStore.shared.credential == credential else { throw SecondaryAuthentication.Failure.expired }
        loginStatus[host] = Date()
    }

    public func resetLoginStatus() {
        loginStatus.removeAll()
        WebVPNCookieStore.dropRouteCookies()
        routeEpoch += 1
    }

    // MARK: - Internals

    private func isLogged(host: String) -> Bool {
        guard let last = loginStatus[host] else { return false }
        return Date().timeIntervalSince(last) < loginValidity
    }

    private func session(for url: URL) -> URLSession? {
        guard url.host?.lowercased() == Self.secondaryHost else { return nil }
        let credential = CredentialStore.shared.secondaryCredential
        if credential != activeSecondaryCredential {
            secondarySession?.invalidateAndCancel()
            secondarySession = credential.map { _ in URLSession(configuration: .ephemeral) }
            activeSecondaryCredential = credential
            loginStatus.removeValue(forKey: Self.secondaryHost)
        }
        return secondarySession
    }

    private func withSerialTask<T>(operation: @escaping () async throws -> T) async throws -> T {
        if let task = self.task { await task.value }
        let t = Task { try await operation() }
        self.task = Task { _ = try? await t.value }
        defer { self.task = nil }
        return try await t.value
    }

    private func ensureHealthyRoute(from seenEpoch: Int? = nil, force: Bool = false) async throws -> Bool {
        if !force, (seenEpoch.map { $0 != routeEpoch } ?? false) || WebVPNCookieStore.hasRouteCookie() {
            return true
        }
        if force, let seenEpoch, seenEpoch != routeEpoch {
            return true
        }
        if let routeTask {
            return try await routeTask.value
        }

        let t = Task {
            if !force, (seenEpoch.map { $0 != routeEpoch } ?? false) || WebVPNCookieStore.hasRouteCookie() {
                return true
            }
            if force, let seenEpoch, seenEpoch != routeEpoch {
                return true
            }
            let ok = try await WebVPNCookieStore.selectHealthyRoute()
            if ok {
                routeEpoch += 1
            } else {
                loginStatus.removeValue(forKey: WebVPNCookieStore.domain)
            }
            return ok
        }
        self.routeTask = t
        defer { self.routeTask = nil }
        return try await t.value
    }

    /// Perform the SSO login against the authorization center.
    private func performAuthenticate(url: URL) async throws -> (Data, URLResponse) {
        guard let host = url.host() else { throw LocatableError() }
        let session = session(for: url)
        let isWebVPN = WebVPNCookieStore.isWebVPNHost(host)

        if isWebVPN {
            _ = try? await ensureHealthyRoute()
        }

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await withSerialTask {
                try await AuthenticationAPI.authenticate(url, session: session)
            }
        } catch where isWebVPN && WebVPNCookieStore.isTransientError(error) {
            guard try await ensureHealthyRoute(force: true) else { throw error }
            (data, response) = try await withSerialTask {
                try await AuthenticationAPI.authenticate(url, session: session)
            }
        }

        guard response.url?.host != Self.loginHost else {
            throw CampusError.loginFailed
        }
        
        self.loginStatus[host] = Date()
        return (data, response)
    }

    private func directFetchWithRouteRecovery(request: URLRequest) async throws -> (Data, URLResponse)? {
        guard WebVPNCookieStore.isWebVPNHost(request.url?.host) else {
            return try await directFetch(request: request)
        }

        let epoch = routeEpoch
        if !WebVPNCookieStore.hasRouteCookie() {
            _ = try? await ensureHealthyRoute(from: epoch)
        }

        do {
            let result = try await directFetch(request: request)
            if let (_, response) = result,
               let http = response as? HTTPURLResponse,
               (500..<600).contains(http.statusCode),
               try await ensureHealthyRoute(from: epoch, force: true) {
                return try await directFetch(request: request)
            }
            return result
        } catch where WebVPNCookieStore.isTransientError(error) {
            guard try await ensureHealthyRoute(from: epoch, force: true) else { throw error }
            return try await directFetch(request: request)
        }
    }

    
    private func directFetch(request: URLRequest) async throws -> (Data, URLResponse)? {
        let (data, response): (Data, URLResponse)
        if let url = request.url, let session = session(for: url) {
            (data, response) = try await session.data(for: request)
        } else {
            (data, response) = try await URLSession.campusSession.data(for: request)
        }

        if response.url?.host != Self.loginHost {
            return (data, response)
        }
        
        return nil
    }
}

// MARK: - Convenient Wrappers

extension Authenticator {
    public func authenticate(_ url: URL, loginURL: URL? = nil) async throws -> Data {
        let request = constructRequest(url)
        
        return if let loginURL {
            try await authenticateRequest(request: request, loginURL: loginURL).0
        } else {
            try await authenticateRequest(request: request).0
        }
    }
    
    public func authenticate(_ request: URLRequest, loginURL: URL? = nil) async throws -> Data {
        if let loginURL {
            try await authenticateRequest(request: request, loginURL: loginURL).0
        } else {
            try await authenticateRequest(request: request).0
        }
    }
}
