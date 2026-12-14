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
    private var routeTask: Task<Int?, Error>?
    private var routeTaskID: UUID?
    private var routeEpoch = 0
    private var resetEpoch = 0
    private var expectedRouteCookie: HTTPCookie?

    private let cookieStorage: HTTPCookieStorage
    private let selectRoute: () async throws -> Bool
    private let authenticateEndpoint: (URL, URLSession?) async throws -> (Data, URLResponse)
    private let fetchData: (URLRequest, URLSession?) async throws -> (Data, URLResponse)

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
        self.cookieStorage = .shared
        self.selectRoute = { try await WebVPNCookieStore.selectHealthyRoute() }
        self.authenticateEndpoint = { try await AuthenticationAPI.authenticate($0, session: $1) }
        self.fetchData = { request, session in
            if let session {
                return try await session.data(for: request)
            }
            return try await URLSession.campusSession.data(for: request)
        }
    }

    init(
        cookieStorage: HTTPCookieStorage = .shared,
        selectRoute: @escaping () async throws -> Bool,
        authenticateEndpoint: @escaping (URL, URLSession?) async throws -> (Data, URLResponse),
        fetchData: @escaping (URLRequest, URLSession?) async throws -> (Data, URLResponse)
    ) {
        self.loginStatus = [:]
        self.task = nil
        self.cookieStorage = cookieStorage
        self.selectRoute = selectRoute
        self.authenticateEndpoint = authenticateEndpoint
        self.fetchData = fetchData
    }

    // MARK: - Public API

    public func authenticateRequest(request: URLRequest) async throws -> (Data, URLResponse) {
        guard let url = request.url else { throw LocatableError() }
        return try await authenticateRequest(request: request, loginURL: url, forceRelogin: false)
    }

    public func authenticateRequest(request: URLRequest, loginURL: URL, forceRelogin: Bool = false) async throws -> (Data, URLResponse) {
        guard let host = request.url?.host() else { throw LocatableError() }

        if forceRelogin && WebVPNCookieStore.isWebVPNHost(loginURL.host) {
            guard try await ensureHealthyRoute(force: true) != nil else {
                throw URLError(.timedOut)
            }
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
        resetEpoch += 1
        loginStatus.removeAll()
        routeTask?.cancel()
        routeTask = nil
        routeTaskID = nil
        expectedRouteCookie = nil
        WebVPNCookieStore.dropRouteCookies(from: cookieStorage)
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

    private func ensureHealthyRoute(from seenEpoch: Int? = nil, force: Bool = false) async throws -> Int? {
        try Task.checkCancellation()

        // Always await an in-flight route probe first before inspecting cookies or epochs.
        if let activeTask = routeTask {
            let epoch = try await activeTask.value
            try Task.checkCancellation()
            guard let epoch, WebVPNCookieStore.hasRouteCookie(in: cookieStorage) else {
                return nil
            }
            if !force || seenEpoch.map({ $0 != epoch }) ?? true {
                return epoch
            }
        }

        if let active = WebVPNCookieStore.routeCookie(in: cookieStorage) {
            if !force {
                if expectedRouteCookie == nil {
                    expectedRouteCookie = active
                } else if let expected = expectedRouteCookie, active.value != expected.value {
                    cookieStorage.setCookie(expected)
                }
                return routeEpoch
            }
            if let seenEpoch, seenEpoch != routeEpoch {
                if let expected = expectedRouteCookie, active.value != expected.value {
                    cookieStorage.setCookie(expected)
                }
                return routeEpoch
            }
        }

        let startResetEpoch = resetEpoch
        let taskID = UUID()
        let probe = self.selectRoute
        let t = Task<Int?, Error> {
            defer {
                if self.routeTaskID == taskID {
                    self.routeTask = nil
                    self.routeTaskID = nil
                }
            }
            try Task.checkCancellation()
            let ok: Bool
            do {
                ok = try await probe()
            } catch {
                if Task.isCancelled || self.resetEpoch != startResetEpoch {
                    WebVPNCookieStore.dropRouteCookies(from: self.cookieStorage)
                    self.expectedRouteCookie = nil
                }
                throw error
            }

            // Discard results from an in-flight probe if resetLoginStatus() ran while suspended.
            guard self.resetEpoch == startResetEpoch else {
                WebVPNCookieStore.dropRouteCookies(from: self.cookieStorage)
                self.expectedRouteCookie = nil
                return nil
            }
            try Task.checkCancellation()

            if ok, let chosen = WebVPNCookieStore.routeCookie(in: self.cookieStorage) {
                self.expectedRouteCookie = chosen
                self.routeEpoch += 1
                return self.routeEpoch
            }

            self.expectedRouteCookie = nil
            self.loginStatus.removeValue(forKey: WebVPNCookieStore.domain)
            return nil
        }
        self.routeTask = t
        self.routeTaskID = taskID
        return try await t.value
    }

    private func restoreExpectedRouteIfOverwritten() {
        guard let expected = expectedRouteCookie else { return }
        if WebVPNCookieStore.routeCookie(in: cookieStorage)?.value != expected.value {
            cookieStorage.setCookie(expected)
        }
    }

    /// Perform the SSO login against the authorization center.
    private func performAuthenticate(url: URL) async throws -> (Data, URLResponse) {
        guard let host = url.host() else { throw LocatableError() }
        let session = session(for: url)
        let isWebVPN = WebVPNCookieStore.isWebVPNHost(host)
        let startResetEpoch = resetEpoch

        if isWebVPN {
            guard try await ensureHealthyRoute() != nil else {
                throw URLError(.timedOut)
            }
        }

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await withSerialTask {
                try await self.authenticateEndpoint(url, session)
            }
        } catch where isWebVPN && WebVPNCookieStore.isTransientError(error) {
            guard resetEpoch == startResetEpoch else { throw CancellationError() }
            guard try await ensureHealthyRoute(force: true) != nil else { throw error }
            (data, response) = try await withSerialTask {
                try await self.authenticateEndpoint(url, session)
            }
        }

        guard response.url?.host != Self.loginHost else {
            throw CampusError.loginFailed
        }

        if let http = response as? HTTPURLResponse, !(200..<400).contains(http.statusCode) {
            if isWebVPN, (500..<600).contains(http.statusCode) {
                WebVPNCookieStore.dropRouteCookies(from: cookieStorage)
                expectedRouteCookie = nil
                routeEpoch += 1
            }
            throw CampusError.loginFailed
        }

        guard resetEpoch == startResetEpoch else {
            throw CancellationError()
        }

        self.loginStatus[host] = Date()
        return (data, response)
    }

    private func directFetchWithRouteRecovery(request: URLRequest) async throws -> (Data, URLResponse)? {
        guard WebVPNCookieStore.isWebVPNHost(request.url?.host) else {
            return try await directFetch(request: request)
        }

        // Prepare route first, then snapshot the generation actually used by this request.
        guard let usedEpoch = try await ensureHealthyRoute() else {
            throw URLError(.timedOut)
        }
        restoreExpectedRouteIfOverwritten()

        let canReplay = Self.isSafeToReplay(request)
        do {
            let result = try await directFetch(request: request)
            if let (_, response) = result,
               let http = response as? HTTPURLResponse,
               (500..<600).contains(http.statusCode) {
                let recovered = try await tryRecoverRoute(usedEpoch: usedEpoch)
                if recovered && canReplay {
                    restoreExpectedRouteIfOverwritten()
                    return try await directFetch(request: request)
                }
            }
            return result
        } catch where WebVPNCookieStore.isTransientError(error) {
            let recovered = try await tryRecoverRoute(usedEpoch: usedEpoch)
            if recovered && canReplay {
                restoreExpectedRouteIfOverwritten()
                return try await directFetch(request: request)
            }
            throw error
        }
    }

    private func tryRecoverRoute(usedEpoch: Int) async throws -> Bool {
        do {
            return try await recoverRouteAfterFailure(usedEpoch: usedEpoch)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            return false
        }
    }

    private func recoverRouteAfterFailure(usedEpoch: Int) async throws -> Bool {
        try Task.checkCancellation()
        if routeEpoch != usedEpoch {
            restoreExpectedRouteIfOverwritten()
            return WebVPNCookieStore.hasRouteCookie(in: cookieStorage)
        }
        return try await ensureHealthyRoute(from: usedEpoch, force: true) != nil
    }

    private static func isSafeToReplay(_ request: URLRequest) -> Bool {
        let method = (request.httpMethod ?? "GET").uppercased()
        return method == "GET" || method == "HEAD" || method == "OPTIONS"
    }

    private func directFetch(request: URLRequest) async throws -> (Data, URLResponse)? {
        let (data, response): (Data, URLResponse)
        if let url = request.url, let session = session(for: url) {
            (data, response) = try await fetchData(request, session)
        } else {
            (data, response) = try await fetchData(request, nil)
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
