import Foundation
import Testing
@testable import iSCSIKit

@Suite("Security regressions (iSCSIKit unit)")
struct SecurityRegressionTests {
    @Test("IQN.sanitizeIdentifier strips non-ASCII so defaultInitiatorName is always valid")
    func nonASCIIHostIdentifierProducesValidIQN() {
        let iqn = IQN.defaultInitiatorName(hostIdentifier: "Herko’s-Mäc-日本-01")
        #expect(IQN.isValid(iqn), "got invalid IQN: \(iqn)")
    }

    @Test("TextParameters rejects NUL and '=' injection and strips NUL in encode()")
    func textParameterInjectionBlocked() throws {
        var params = TextParameters()
        params.append("CHAP_N", "alice\0AuthMethod=None")
        #expect(throws: PDUError.self) { try params.validate() }
        #expect(throws: PDUError.self) { _ = try params.encodeValidated() }

        let decoded = try TextParameters.decode(params.encode())
        #expect(decoded.pairs.count == 1)
        #expect(decoded["AuthMethod"] == nil)

        var badKey = TextParameters()
        badKey.append("A=B", "1")
        #expect(throws: PDUError.self) { try badKey.validate() }
    }

    @Test("CHAP.Credentials.validated rejects NUL and control characters in names")
    func chapNameRejectsControlChars() {
        #expect(throws: CHAP.CredentialError.invalidName(label: "CHAP user name")) {
            _ = try CHAP.Credentials.validated(name: "alice\0AuthMethod=None", secret: "twelve-chars-minimum")
        }
        #expect(throws: CHAP.CredentialError.invalidName(label: "mutual CHAP user name")) {
            _ = try CHAP.Credentials.validated(
                name: "alice",
                secret: "twelve-chars-minimum",
                mutualName: "target\nfake",
                mutualSecret: "different-twelve-chars"
            )
        }
    }

    @Test("LoginStateMachine enforces requiresAuthentication and never offers None")
    func loginStateMachineEnforcesRequiresAuth() throws {
        var config = LoginConfig(
            initiatorName: "iqn.2026-08.com.example:mac",
            sessionType: .normal,
            targetName: "iqn.2026-08.com.example:disk0",
            chap: nil
        )
        config.requiresAuthentication = true
        var sm = LoginStateMachine(config: config, cmdSN: 1)
        #expect(throws: NegotiationError.self) { _ = try sm.startChecked() }

        let req = sm.start()
        let offered = try TextParameters.decode(req.dataSegment)
        #expect(offered["AuthMethod"] != "None")

        var resp = LoginResponsePDU()
        resp.isid = req.isid
        resp.currentStage = .securityNegotiation
        resp.nextStage = .loginOperationalNegotiation
        resp.transit = true
        resp.dataSegment = TextParameters([("AuthMethod", "None")]).encode()
        #expect(throws: NegotiationError.self) { _ = try sm.receive(resp) }
    }

    @Test("LoginStateMachine validates ISID/CSG/size on redirects and StatSN/nextStage on responses")
    func loginStateMachineStrictValidation() throws {
        let cfg = LoginConfig(
            initiatorName: "iqn.2026-08.com.example:mac",
            sessionType: .normal,
            targetName: "iqn.2026-08.com.example:disk0"
        )

        // Redirect with mismatched ISID is rejected.
        var sm1 = LoginStateMachine(config: cfg, cmdSN: 1)
        let req1 = sm1.start()
        var badRedirect = LoginResponsePDU()
        badRedirect.statusClass = 1
        badRedirect.statusDetail = 1
        badRedirect.currentStage = .securityNegotiation
        badRedirect.isid = ISID(Data([0x80, 1, 2, 3, 4, 5]))
        if badRedirect.isid == req1.isid { badRedirect.isid = ISID(Data([0x80, 9, 9, 9, 9, 9])) }
        badRedirect.dataSegment = TextParameters([("TargetAddress", "10.0.0.1:3260")]).encode()
        #expect(throws: NegotiationError.self) { _ = try sm1.receive(badRedirect) }

        // Empty non-transit login response with wrong StatSN is rejected.
        var sm2 = LoginStateMachine(config: cfg, cmdSN: 1)
        let req2 = sm2.start()
        var r1 = LoginResponsePDU()
        r1.isid = req2.isid
        r1.currentStage = .securityNegotiation
        r1.nextStage = .loginOperationalNegotiation
        r1.transit = true
        r1.statSN = 10
        r1.dataSegment = TextParameters([("AuthMethod", "None")]).encode()
        _ = try sm2.receive(r1)

        var badStatSN = LoginResponsePDU()
        badStatSN.isid = req2.isid
        badStatSN.currentStage = .loginOperationalNegotiation
        badStatSN.nextStage = .loginOperationalNegotiation
        badStatSN.transit = false
        badStatSN.statSN = 10 // repeated instead of 11
        #expect(throws: NegotiationError.self) { _ = try sm2.receive(badStatSN) }

        // Backwards nextStage on operational transit is rejected.
        var badStage = LoginResponsePDU()
        badStage.isid = req2.isid
        badStage.currentStage = .loginOperationalNegotiation
        badStage.nextStage = .securityNegotiation
        badStage.transit = true
        badStage.statSN = 11
        #expect(throws: NegotiationError.self) { _ = try sm2.receive(badStage) }
    }

    @Test("Discovery.parse filters spoofed NQNs and malformed target names")
    func discoveryFiltersInvalidAndNQNNames() {
        var params = TextParameters()
        params.append("TargetName", "nqn.2026-08.evil.example:nvme0")
        params.append("TargetAddress", "10.0.0.2:4420,1")
        params.append("TargetName", "not-a-valid-name\u{0007}")
        params.append("TargetAddress", "10.0.0.3:3260,1")
        params.append("TargetName", "iqn.2026-08.test.example:disk0")
        params.append("TargetAddress", "10.0.0.4:3260,1")

        let targets = Discovery.parse(params)
        #expect(targets.count == 1)
        #expect(targets[0].name == "iqn.2026-08.test.example:disk0")
        #expect(targets[0].addresses == ["10.0.0.4:3260,1"])
    }

    @Test("TracingTransport redacts split security-stage CHAP fragments and stops buffering on desync")
    func tracingTransportRedactsSplitChapAndBoundsDesync() async throws {
        final class Sink: @unchecked Sendable {
            private let lock = NSLock()
            var lines: [String] = []
            func append(_ s: String) { lock.lock(); lines.append(s); lock.unlock() }
        }
        struct NullTransport: ConnectionTransport {
            func send(_ data: Data) async throws {}
            func receive() async throws -> Data? { nil }
            func close() async {}
        }

        let sink = Sink()
        let transport = TracingTransport(NullTransport(), label: "sec") { sink.append($0) }

        // Simulate a C-bit split of CHAP_R=0xdeadbeef across two CSG=0 login PDUs.
        var part1 = LoginRequestPDU()
        part1.currentStage = .securityNegotiation
        part1.continued = true
        part1.dataSegment = Data("CHAP_".utf8)
        var part2 = LoginRequestPDU()
        part2.currentStage = .securityNegotiation
        part2.continued = false
        part2.dataSegment = Data("R=0xdeadbeefcafebabe\0".utf8)

        let ser = PDUSerializer()
        try await transport.send(ser.serialize(part1))
        try await transport.send(ser.serialize(part2))

        let joined = sink.lines.joined(separator: "\n")
        #expect(!joined.contains("deadbeefcafebabe"), "split CHAP_R leaked into trace: \(joined)")

        // Now force framing error (oversized data segment length) and ensure subsequent
        // sends do not throw or emit repeated errors.
        var corrupt = Data(count: 48)
        corrupt.setU8(0xFF, 5)
        corrupt.setU8(0xFF, 6)
        corrupt.setU8(0xFF, 7)
        try await transport.send(corrupt)
        try await transport.send(Data(repeating: 0xAA, count: 65536))
        #expect(sink.lines.contains { $0.contains("trace disabled") })
    }
}
