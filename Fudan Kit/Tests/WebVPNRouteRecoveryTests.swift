import Foundation
import XCTest
@testable import FudanKit

final class WebVPNRouteRecoveryTests: XCTestCase {
    private let targetURL = URL(string: "https://webvpn.fudan.edu.cn/https/test/api/v1/holes")!

    override func setUp() {
        super.setUp()
        clearWebVPNCookies()
        WebVPNCookieStore.clear()
    }

    override func tearDown() {
        clearWebVPNCookies()
        WebVPNCookieStore.clear()
        super.tearDown()
    }

    // MARK: - P1: Safe Replay

    func testPostAndPatchAreNotReplayedOnTimeoutOr5xxButTriggerRouteRecovery() async throws {
        for method in ["POST", "PATCH", "DELETE"] {
            clearWebVPNCookies()
            setRouteCookie("route-bad")

            var selectCalls = 0
            var fetchCalls = 0
            var loginGetDone = false
            let authWithWarmSession = Authenticator(
                selectRoute: {
                    selectCalls += 1
                    self.setRouteCookie(loginGetDone ? "route-recovered" : "route-initial")
                    return true
                },
                authenticateEndpoint: { _, _ in
                    (Data(), self.httpResponse(url: self.targetURL, status: 200))
                },
                fetchData: { request, _ in
                    fetchCalls += 1
                    if !loginGetDone {
                        loginGetDone = true
                        return (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
                    }
                    XCTAssertEqual(request.httpMethod, method)
                    if method == "POST" {
                        throw URLError(.timedOut)
                    }
                    return (Data("bad-gateway".utf8), self.httpResponse(url: self.targetURL, status: 502))
                }
            )

            _ = try await authWithWarmSession.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
            fetchCalls = 0
            selectCalls = 0

            var req = URLRequest(url: targetURL)
            req.httpMethod = method
            if method == "POST" {
                do {
                    _ = try await authWithWarmSession.authenticateRequest(request: req, loginURL: WebVPNCookieStore.loginURL)
                    XCTFail("Expected URLError(.timedOut) for \(method)")
                } catch let error as URLError {
                    XCTAssertEqual(error.code, .timedOut)
                }
            } else {
                let (_, response) = try await authWithWarmSession.authenticateRequest(request: req, loginURL: WebVPNCookieStore.loginURL)
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 502)
            }

            XCTAssertEqual(fetchCalls, 1, "\(method) must never be automatically replayed")
            XCTAssertEqual(selectCalls, 1, "\(method) failure should still rotate the unhealthy route")
            XCTAssertEqual(WebVPNCookieStore.routeCookie()?.value, "route-recovered")
        }
    }

    func testSafeMethodsReplayOnceAfterTimeoutOr5xx() async throws {
        for method in ["GET", "HEAD"] {
            clearWebVPNCookies()
            var selectCalls = 0
            var fetchCalls = 0

            let auth = Authenticator(
                selectRoute: {
                    selectCalls += 1
                    self.setRouteCookie("route-\(selectCalls)")
                    return true
                },
                authenticateEndpoint: { _, _ in
                    (Data(), self.httpResponse(url: self.targetURL, status: 200))
                },
                fetchData: { _, _ in
                    fetchCalls += 1
                    if fetchCalls == 1 {
                        return (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
                    }
                    if fetchCalls == 2 {
                        return (Data("err".utf8), self.httpResponse(url: self.targetURL, status: 503))
                    }
                    return (Data("recovered".utf8), self.httpResponse(url: self.targetURL, status: 200))
                }
            )

            _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)

            var req = URLRequest(url: targetURL)
            req.httpMethod = method
            let (data, response) = try await auth.authenticateRequest(request: req, loginURL: WebVPNCookieStore.loginURL)
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
            XCTAssertEqual(String(data: data, encoding: .utf8), "recovered")
            XCTAssertEqual(fetchCalls, 3)
            XCTAssertEqual(selectCalls, 2)
        }
    }

    // MARK: - P1: Single-flight & Generation Consistency

    func testConcurrentFailuresShareOneRouteProbeAndSnapshotEpochAfterPrep() async throws {
        let probeStarted = expectation(description: "probe started")
        var probeContinuation: CheckedContinuation<Bool, Error>?
        var selectCalls = 0
        var routeUsedByRequests: [String] = []
        let lock = NSLock()

        let auth = Authenticator(
            selectRoute: {
                selectCalls += 1
                if selectCalls == 1 {
                    self.setRouteCookie("route-1")
                    return true
                }
                return try await withCheckedThrowingContinuation { cont in
                    probeContinuation = cont
                    probeStarted.fulfill()
                }
            },
            authenticateEndpoint: { _, _ in
                (Data(), self.httpResponse(url: self.targetURL, status: 200))
            },
            fetchData: { _, _ in
                let currentRoute = WebVPNCookieStore.routeCookie()?.value ?? "none"
                lock.withLock { routeUsedByRequests.append(currentRoute) }
                if currentRoute == "route-1" {
                    throw URLError(.timedOut)
                }
                return (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
            }
        )

        // Warm login: fetchData hits route-1 -> times out -> rotates to route-2.
        // Start a task that awaits the second probe so we can also test single-flight across concurrent callers.
        let firstTask = Task {
            try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        }
        await fulfillment(of: [probeStarted], timeout: 2.0)

        // Second concurrent caller arrives while routeTask is active: must await the in-flight probe, not start a third.
        let secondTask = Task {
            try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        }
        await Task.yield()

        setRouteCookie("route-2")
        probeContinuation?.resume(returning: true)

        let (_, r1) = try await firstTask.value
        let (_, r2) = try await secondTask.value
        XCTAssertEqual((r1 as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual((r2 as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(selectCalls, 2)
        XCTAssertTrue(routeUsedByRequests.contains("route-2"))
    }

    func testStaleSetCookieFromOlderRequestDoesNotPoisonRotatedRoute() async throws {
        var selectCalls = 0
        var fetchCalls = 0

        let auth = Authenticator(
            selectRoute: {
                selectCalls += 1
                self.setRouteCookie(selectCalls == 1 ? "route-1" : "route-2")
                return true
            },
            authenticateEndpoint: { _, _ in
                (Data(), self.httpResponse(url: self.targetURL, status: 200))
            },
            fetchData: { _, _ in
                fetchCalls += 1
                if fetchCalls == 1 {
                    return (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
                }
                if fetchCalls == 2 {
                    // Simulate URLSession applying an old Set-Cookie: route=route-1 on a 502 response
                    self.setRouteCookie("route-1")
                    return (Data("502".utf8), self.httpResponse(url: self.targetURL, status: 502))
                }
                XCTAssertEqual(WebVPNCookieStore.routeCookie()?.value, "route-2")
                return (Data("ok-2".utf8), self.httpResponse(url: self.targetURL, status: 200))
            }
        )

        _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        let (data, response) = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(String(data: data, encoding: .utf8), "ok-2")
        XCTAssertEqual(WebVPNCookieStore.routeCookie()?.value, "route-2")
    }

    // MARK: - P2: SSO 5xx, Probe Validity, Bounds, Cancellation, Reset

    func testSSO5xxDoesNotMarkLoginStatusAsAuthenticated() async throws {
        var authCalls = 0
        var fetchCalls = 0

        let auth = Authenticator(
            selectRoute: {
                self.setRouteCookie("route-1")
                return true
            },
            authenticateEndpoint: { _, _ in
                authCalls += 1
                if authCalls == 1 {
                    return (Data(), self.httpResponse(url: self.targetURL, status: 502))
                }
                return (Data(), self.httpResponse(url: self.targetURL, status: 200))
            },
            fetchData: { _, _ in
                fetchCalls += 1
                return (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
            }
        )

        do {
            _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
            XCTFail("Expected CampusError.loginFailed on 502 SSO callback")
        } catch CampusError.loginFailed {
            XCTAssertNil(WebVPNCookieStore.routeCookie(), "5xx during SSO should clear bad route")
        }

        // Next call must still authenticate rather than treating host as logged in
        let (_, response) = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(authCalls, 2)
        XCTAssertEqual(fetchCalls, 1)
    }

    func testProbeRejects302WithoutAllocatedRouteCookieAndRespectsMaxDuration() async throws {
        var calls = 0
        var fakeNow = Date(timeIntervalSince1970: 1000)

        let missingRouteOK = try await WebVPNCookieStore.selectHealthyRoute(
            attempts: 3,
            maxDuration: 10.0,
            clock: { fakeNow }
        ) { _ in
            calls += 1
            // 302 without Set-Cookie route must not count as healthy
            return (Data(), self.httpResponse(url: WebVPNCookieStore.loginURL, status: 302))
        }
        XCTAssertFalse(missingRouteOK)
        XCTAssertEqual(calls, 3)

        calls = 0
        fakeNow = Date(timeIntervalSince1970: 1000)
        let timedBudgetOK = try await WebVPNCookieStore.selectHealthyRoute(
            attempts: 10,
            maxDuration: 3.0,
            clock: { fakeNow }
        ) { _ in
            calls += 1
            fakeNow = fakeNow.addingTimeInterval(1.5)
            throw URLError(.timedOut)
        }
        XCTAssertFalse(timedBudgetOK)
        XCTAssertEqual(calls, 2, "Must stop once maxDuration budget is exhausted")
    }

    func testResetDuringInFlightRouteProbeDiscardsStaleRouteState() async throws {
        let probeStarted = expectation(description: "probe started")
        var probeContinuation: CheckedContinuation<Bool, Error>?

        let auth = Authenticator(
            selectRoute: {
                try await withCheckedThrowingContinuation { cont in
                    probeContinuation = cont
                    probeStarted.fulfill()
                }
            },
            authenticateEndpoint: { _, _ in
                (Data(), self.httpResponse(url: self.targetURL, status: 200))
            },
            fetchData: { _, _ in
                (Data("ok".utf8), self.httpResponse(url: self.targetURL, status: 200))
            }
        )

        let task = Task {
            try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        }
        await fulfillment(of: [probeStarted], timeout: 2.0)

        await auth.resetLoginStatus()
        setRouteCookie("stale-probe-route")
        probeContinuation?.resume(returning: true)

        do {
            _ = try await task.value
            XCTFail("Expected cancellation or timeout after reset")
        } catch is CancellationError {
            // Expected: Task cancelled by resetLoginStatus()
        } catch let error as URLError where error.code == .timedOut {
            // Also acceptable if continuation resumed after resetEpoch advanced
        }
        XCTAssertNil(WebVPNCookieStore.routeCookie(), "Stale route cookie must not persist after reset")
    }

    // MARK: - Helpers

    private func setRouteCookie(_ value: String) {
        let cookie = HTTPCookie(properties: [
            .name: "route",
            .value: value,
            .domain: ".webvpn.fudan.edu.cn",
            .path: "/",
        ])!
        HTTPCookieStorage.shared.setCookie(cookie)
    }

    private func clearWebVPNCookies() {
        for cookie in HTTPCookieStorage.shared.cookies ?? [] where WebVPNCookieStore.isWebVPNHost(cookie.domain.trimmingCharacters(in: CharacterSet(charactersIn: "."))) {
            HTTPCookieStorage.shared.deleteCookie(cookie)
        }
    }

    private func httpResponse(url: URL, status: Int) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
    }
}
