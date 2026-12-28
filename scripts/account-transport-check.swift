import Foundation

/// Intercept transport calls in memory; no system network or Keychain is used.
private final class AccountTransportFixture: URLProtocol, @unchecked Sendable {
    static let calls = LockedState<[URLRequest]>(initialState: [])
    static let accepted = LockedState(initialState: true)

    /// Intercept every request for this fixture session.
    override class func canInit(with request: URLRequest) -> Bool { true }
    /// Keep the production request unchanged for inspection.
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    /// This synchronous fixture has no background work to cancel.
    override func stopLoading() {}
    /// Return a synthetic pairing result without opening a socket.
    override func startLoading() {
        Self.calls.withLock { $0.append(request) }
        let accepted = Self.accepted.withLock { $0 }
        let body = accepted ? "{\"device_token\":\"fixture-device\"}" : "{\"error\":\"pairing_code_invalid\"}"
        let response = HTTPURLResponse(url: request.url!, statusCode: accepted ? 200 : 401,
                                       httpVersion: "HTTP/1.1", headerFields: ["Set-Cookie": "phone_session=fixture; Path=/"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

/// Exercise account pairing against the production HTTP and revocation policy.
@main private struct AccountTransportChecks {
    /// Use an ephemeral session with an in-memory protocol implementation.
    static func client(_ base: URL) -> DaemonClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [AccountTransportFixture.self]
        return DaemonClient(base: base, configuration: config, probeConfiguration: config)
    }

    /// Verify saved accounts cannot bypass revocation, TLS or redirect policy.
    static func main() async throws {
        let address = "https://account-transport-check.invalid"
        let base = URL(string: address)!
        defer { PairingRevocation.authorized(address: address) }
        PairingRevocation.mark(address: address)
        do {
            _ = try await client(base).pair(accountToken: "synthetic-account-token")
            preconditionFailure("revoked pairing accepted account reuse")
        } catch DaemonError.pairingRevoked {}
        precondition(AccountTransportFixture.calls.withLock { $0.isEmpty })
        print("PASS: an existing account token cannot bypass persistent pairing revocation")

        PairingRevocation.authorized(address: address)
        do {
            _ = try await client(URL(string: "http://account-transport-check.invalid")!).pair(accountToken: "synthetic-account-token")
            preconditionFailure("account token accepted plaintext transport")
        } catch DaemonError.notIphoneUse {}
        precondition(AccountTransportFixture.calls.withLock { $0.isEmpty })
        let token = try await client(base).pair(accountToken: "synthetic-account-token")
        precondition(token == "fixture-device")
        let sent = AccountTransportFixture.calls.withLock { $0 }
        precondition(sent.count == 1 && sent[0].url == base.appendingPathComponent("pair"))
        precondition(sent[0].value(forHTTPHeaderField: "Authorization") == nil)
        precondition(sent[0].value(forHTTPHeaderField: "Cookie") == nil)
        print("PASS: account pairing sends credentials only to its original HTTPS endpoint")

        PairingRevocation.mark(address: address)
        AccountTransportFixture.accepted.withLock { $0 = false }
        do {
            _ = try await client(base).pair(code: "synthetic-new-code")
            preconditionFailure("invalid scanned code accepted")
        } catch DaemonError.pairingCodeInvalid {}
        precondition(PairingRevocation.requiresAuthorization(address: address, freshCredential: false))
        AccountTransportFixture.accepted.withLock { $0 = true }
        _ = try await client(base).pair(code: "synthetic-new-code")
        precondition(!PairingRevocation.requiresAuthorization(address: address, freshCredential: false))
        print("PASS: only an accepted fresh scan clears revocation; rejected scans preserve it")

        let session = URLSession(configuration: .ephemeral)
        let task = session.dataTask(with: base)
        let response = HTTPURLResponse(url: base, statusCode: 302, httpVersion: nil, headerFields: [:])!
        let redirect = await NoRedirect().urlSession(session, task: task,
            willPerformHTTPRedirection: response, newRequest: URLRequest(url: URL(string: "https://unrelated.invalid")!))
        precondition(redirect == nil)
        session.invalidateAndCancel()
        print("PASS: account HTTP delegate rejects redirects before credential forwarding")
    }
}
