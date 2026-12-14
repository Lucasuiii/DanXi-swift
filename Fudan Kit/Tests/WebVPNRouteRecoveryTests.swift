import Foundation
import XCTest
@testable import FudanKit

final class WebVPNRouteRecoveryTests: XCTestCase {
    private let targetURL = URL(string: "https://webvpn.fudan.edu.cn/https/test/api/v1/holes")!

    override func setUp() { super.setUp(); WebVPNCookieStore.clear() }
    override func tearDown() { WebVPNCookieStore.clear(); super.tearDown() }

    // 1. 坏节点换线及 GET 重试成功（含 SSO 5xx 不污染 loginStatus）
    func testBadNodeRecoveryAndSafeGetReplay() async throws {
        var selectCalls = 0, authCalls = 0, fetchCalls = 0
        let auth = makeAuthenticator(
            selectRoute: { selectCalls += 1; self.setRouteCookie("route-\(selectCalls)"); return true },
            authenticateEndpoint: { _, _ in authCalls += 1; return (Data(), self.httpResponse(status: authCalls == 1 ? 502 : 200)) },
            fetchData: { _, _ in
                fetchCalls += 1
                if fetchCalls == 1 { return (Data("ok".utf8), self.httpResponse(status: 200)) }
                if fetchCalls == 2 { throw URLError(.timedOut) }
                return (Data("recovered".utf8), self.httpResponse(status: 200))
            }
        )

        do {
            _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
            XCTFail("Expected CampusError.loginFailed on 502 SSO")
        } catch CampusError.loginFailed {}

        _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        let (data, response) = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(String(data: data, encoding: .utf8), "recovered")
        XCTAssertEqual(authCalls, 2); XCTAssertEqual(fetchCalls, 3); XCTAssertGreaterThanOrEqual(selectCalls, 3)
    }

    // 2. POST 失败后不自动重放，但仍触发路由恢复
    func testPostFailureDoesNotAutoReplay() async throws {
        var selectCalls = 0, fetchCalls = 0, warmedUp = false
        let auth = makeAuthenticator(
            selectRoute: { selectCalls += 1; self.setRouteCookie(warmedUp ? "route-good" : "route-bad"); return true },
            fetchData: { _, _ in
                fetchCalls += 1
                if !warmedUp { warmedUp = true; return (Data("ok".utf8), self.httpResponse(status: 200)) }
                throw URLError(.timedOut)
            }
        )

        _ = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        var post = URLRequest(url: targetURL); post.httpMethod = "POST"
        do {
            _ = try await auth.authenticateRequest(request: post, loginURL: WebVPNCookieStore.loginURL)
            XCTFail("Expected URLError(.timedOut)")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut)
        }
        XCTAssertEqual(fetchCalls, 2); XCTAssertEqual(selectCalls, 2)
        XCTAssertEqual(routeCookieValue(), "route-good")
    }

    // 3. 并发请求共享选路任务，且 epoch 正确
    func testConcurrentRequestsShareRouteProbeAndEpoch() async throws {
        let probeStarted = expectation(description: "probe started")
        var continuation: CheckedContinuation<Bool, Error>?
        var selectCalls = 0

        let auth = makeAuthenticator(
            selectRoute: {
                selectCalls += 1
                if selectCalls == 1 { self.setRouteCookie("route-1"); return true }
                return try await withCheckedThrowingContinuation { continuation = $0; probeStarted.fulfill() }
            },
            fetchData: { _, _ in
                if self.routeCookieValue() == "route-1" { throw URLError(.timedOut) }
                return (Data("ok".utf8), self.httpResponse(status: 200))
            }
        )

        let first = Task { try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL) }
        await fulfillment(of: [probeStarted], timeout: 2.0)
        let second = Task { try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL) }
        await Task.yield()

        setRouteCookie("route-2")
        continuation?.resume(returning: true)
        let (_, r1) = try await first.value, (_, r2) = try await second.value
        XCTAssertEqual((r1 as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual((r2 as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(selectCalls, 2)
    }

    // 4. reset 期间旧探针退出且不得污染新路由
    func testResetWaitsForOldProbeWithoutPollutingNewRoute() async throws {
        let probeStarted = expectation(description: "probe started")
        var continuation: CheckedContinuation<Bool, Error>?
        var selectCalls = 0

        let auth = makeAuthenticator(
            selectRoute: {
                selectCalls += 1
                if selectCalls == 1 {
                    return try await withCheckedThrowingContinuation { continuation = $0; probeStarted.fulfill() }
                }
                self.setRouteCookie("route-fresh"); return true
            },
            fetchData: { _, _ in (Data("ok".utf8), self.httpResponse(status: 200)) }
        )

        let inFlight = Task { try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL) }
        await fulfillment(of: [probeStarted], timeout: 2.0)
        let resetTask = Task { await auth.resetLoginStatus() }
        await Task.yield()
        setRouteCookie("route-stale")
        continuation?.resume(returning: true)
        await resetTask.value

        _ = try? await inFlight.value
        XCTAssertNil(routeCookieValue(), "reset must wait for old probe and clear stale route")

        let (_, response) = try await auth.authenticateRequest(request: URLRequest(url: targetURL), loginURL: WebVPNCookieStore.loginURL)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(routeCookieValue(), "route-fresh")
    }

    private func makeAuthenticator(
        selectRoute: @escaping () async throws -> Bool,
        authenticateEndpoint: ((URL, URLSession?) async throws -> (Data, URLResponse))? = nil,
        fetchData: @escaping (URLRequest, URLSession?) async throws -> (Data, URLResponse)
    ) -> Authenticator {
        Authenticator(
            selectRoute: selectRoute,
            authenticateEndpoint: authenticateEndpoint ?? { _, _ in (Data(), self.httpResponse(status: 200)) },
            fetchData: fetchData
        )
    }

    private func setRouteCookie(_ value: String) {
        HTTPCookieStorage.shared.setCookie(HTTPCookie(properties: [
            .name: "route", .value: value, .domain: ".webvpn.fudan.edu.cn", .path: "/",
        ])!)
    }

    private func routeCookieValue() -> String? {
        HTTPCookieStorage.shared.cookies?.first {
            WebVPNCookieStore.isWebVPNHost($0.domain.trimmingCharacters(in: CharacterSet(charactersIn: "."))) && $0.name == "route"
        }?.value
    }

    private func httpResponse(status: Int) -> HTTPURLResponse {
        HTTPURLResponse(url: targetURL, statusCode: status, httpVersion: nil, headerFields: nil)!
    }
}
