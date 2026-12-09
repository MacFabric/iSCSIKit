import Foundation
import Testing
@testable import iSCSIKit
@testable import iSCSIMockTarget

@Suite("Security regressions (iSCSIKit integration)", .timeLimit(.minutes(1)))
struct SecurityRegressionIntegrationTests {
    /// Minimal scripted peer for testing hostile full-feature-phase PDUs.
    private final class ScriptedPeer {
        let transport: MemoryPipe
        var deframer = PDUDeframer()
        let serializer = PDUSerializer()
        var statSN: UInt32 = 10
        var expCmdSN: UInt32 = 1
        var maxCmdSN: UInt32 = 32

        init(_ transport: MemoryPipe) { self.transport = transport }

        func nextPDU() async throws -> AnyPDU {
            while true {
                if let raw = try deframer.next() { return try AnyPDU.decode(raw) }
                guard let chunk = try await transport.receive() else { throw TransportError.closed }
                deframer.append(chunk)
            }
        }

        func send(_ pdu: some ProtocolDataUnit) async throws {
            try await transport.send(serializer.serialize(pdu))
        }

        func takeStatSN() -> UInt32 { defer { statSN &+= 1 }; return statSN }

        func acceptLogin(initialR2T: Bool = true, immediateData: Bool = false) async throws {
            guard case .loginRequest(let req1) = try await nextPDU() else { throw TransportError.closed }
            expCmdSN = req1.cmdSN
            maxCmdSN = req1.cmdSN &+ 31
            var r1 = LoginResponsePDU()
            r1.isid = req1.isid
            r1.currentStage = .securityNegotiation
            r1.nextStage = .loginOperationalNegotiation
            r1.transit = true
            r1.statSN = takeStatSN()
            r1.expCmdSN = expCmdSN
            r1.maxCmdSN = maxCmdSN
            r1.dataSegment = TextParameters([("AuthMethod", "None")]).encode()
            try await send(r1)

            guard case .loginRequest(let req2) = try await nextPDU() else { throw TransportError.closed }
            var r2 = LoginResponsePDU()
            r2.isid = req2.isid
            r2.tsih = 1
            r2.currentStage = .loginOperationalNegotiation
            r2.nextStage = .fullFeaturePhase
            r2.transit = true
            r2.statSN = takeStatSN()
            r2.expCmdSN = expCmdSN
            r2.maxCmdSN = maxCmdSN
            r2.dataSegment = TextParameters([
                ("HeaderDigest", "None"),
                ("DataDigest", "None"),
                ("InitialR2T", initialR2T ? "Yes" : "No"),
                ("ImmediateData", immediateData ? "Yes" : "No"),
                ("MaxBurstLength", "262144"),
                ("FirstBurstLength", "65536"),
                ("MaxRecvDataSegmentLength", "8192"),
            ]).encode()
            try await send(r2)
        }
    }

    private func openScripted(initialR2T: Bool = true, immediateData: Bool = false) async throws
        -> (ISCSIConnection, ScriptedPeer) {
        let (initiatorSide, targetSide) = MemoryPipe.pair()
        let peer = ScriptedPeer(targetSide)
        var config = standardLogin()
        config.desired.offerDigests = false
        let connection = ISCSIConnection(transport: initiatorSide, login: config)
        async let login = connection.login()
        try await peer.acceptLogin(initialR2T: initialR2T, immediateData: immediateData)
        _ = try await login
        return (connection, peer)
    }

    @Test("S-17: repeated overlapping R2T for the same offset is rejected")
    func overlappingR2TRejected() async throws {
        let (connection, peer) = try await openScripted()
        let payload = Data(repeating: 0xAB, count: 4096)
        let write = Task {
            try await connection.execute(SCSITask(
                lun: 0, cdb: CDB.write16(lba: 0, blocks: 8), direction: .write(payload)))
        }
        guard case .scsiCommand(let cmd) = try await peer.nextPDU() else {
            Issue.record("expected SCSI command"); return
        }

        // First R2T asks for 0..<2048; second repeats 0..<2048 (overlapping!).
        for sn: UInt32 in [0, 1] {
            var r2t = R2TPDU()
            r2t.initiatorTaskTag = cmd.initiatorTaskTag
            r2t.targetTransferTag = 10 + sn
            r2t.r2tSN = sn
            r2t.bufferOffset = 0
            r2t.desiredDataTransferLength = 2048
            r2t.expCmdSN = peer.expCmdSN
            r2t.maxCmdSN = peer.maxCmdSN
            try await peer.send(r2t)
        }
        await #expect(throws: ConnectionError.self) { _ = try await write.value }
        await connection.close()
    }

    @Test("S-17: 1-byte R2T splitting is rejected")
    func tinyR2TRejected() async throws {
        let (connection, peer) = try await openScripted()
        let payload = Data(repeating: 0xCD, count: 4096)
        let write = Task {
            try await connection.execute(SCSITask(
                lun: 0, cdb: CDB.write16(lba: 0, blocks: 8), direction: .write(payload)))
        }
        guard case .scsiCommand(let cmd) = try await peer.nextPDU() else {
            Issue.record("expected SCSI command"); return
        }
        var r2t = R2TPDU()
        r2t.initiatorTaskTag = cmd.initiatorTaskTag
        r2t.targetTransferTag = 99
        r2t.r2tSN = 0
        r2t.bufferOffset = 0
        r2t.desiredDataTransferLength = 1
        r2t.expCmdSN = peer.expCmdSN
        r2t.maxCmdSN = peer.maxCmdSN
        try await peer.send(r2t)

        await #expect(throws: ConnectionError.self) { _ = try await write.value }
        await connection.close()
    }

    @Test("S-18: non-final TextResponse with closed command window fails instead of deadlocking")
    func textContinuationWithClosedWindowDoesNotDeadlock() async throws {
        // Verify a non-final TextResponse when the command window is closed fails
        // cleanly instead of self-deadlocking runReadLoop.
        let (initSide, tgtSide) = MemoryPipe.pair()
        let tightPeer = ScriptedPeer(tgtSide)
        var config = standardLogin()
        config.desired.offerDigests = false
        let conn2 = ISCSIConnection(transport: initSide, login: config)
        let loginTask = Task { try await conn2.login() }
        guard case .loginRequest(let req1) = try await tightPeer.nextPDU() else { return }
        var r1 = LoginResponsePDU()
        r1.isid = req1.isid; r1.currentStage = .securityNegotiation
        r1.nextStage = .loginOperationalNegotiation; r1.transit = true
        r1.statSN = tightPeer.takeStatSN(); r1.expCmdSN = req1.cmdSN; r1.maxCmdSN = req1.cmdSN
        r1.dataSegment = TextParameters([("AuthMethod", "None")]).encode()
        try await tightPeer.send(r1)
        guard case .loginRequest(let req2) = try await tightPeer.nextPDU() else { return }
        var r2 = LoginResponsePDU()
        r2.isid = req2.isid; r2.tsih = 1; r2.currentStage = .loginOperationalNegotiation
        r2.nextStage = .fullFeaturePhase; r2.transit = true
        r2.statSN = tightPeer.takeStatSN(); r2.expCmdSN = req1.cmdSN; r2.maxCmdSN = req1.cmdSN
        r2.dataSegment = TextParameters([("HeaderDigest", "None"), ("DataDigest", "None")]).encode()
        try await tightPeer.send(r2)
        _ = try await loginTask.value

        let ex2 = Task {
            try await withDeadline(.seconds(2)) {
                try await conn2.textExchange(TextParameters([("SendTargets", "All")]))
            }
        }
        guard case .textRequest(let treq) = try await tightPeer.nextPDU() else { return }
        var tresp = TextResponsePDU()
        tresp.final = false
        tresp.initiatorTaskTag = treq.initiatorTaskTag
        tresp.targetTransferTag = 0x1234
        tresp.statSN = tightPeer.takeStatSN()
        tresp.expCmdSN = req1.cmdSN
        tresp.maxCmdSN = req1.cmdSN // window is closed for the continuation!
        try await tightPeer.send(tresp)

        await #expect(throws: ConnectionError.self) { _ = try await ex2.value }
        await conn2.close()
    }

    @Test("S-18: empty F=0 TextResponse loop stops at maxTextRounds")
    func emptyTextContinuationLoopTerminates() async throws {
        let (connection, peer) = try await openScripted()
        let exchange = Task {
            try await withDeadline(.seconds(5)) {
                try await connection.textExchange(TextParameters([("SendTargets", "All")]))
            }
        }
        guard case .textRequest(let firstReq) = try await peer.nextPDU() else { return }
        var req = firstReq
        for _ in 0 ... ISCSIConnection.maxTextRounds + 5 {
            var resp = TextResponsePDU()
            resp.final = false
            resp.initiatorTaskTag = req.initiatorTaskTag
            resp.targetTransferTag = 0x5678
            resp.statSN = peer.takeStatSN()
            peer.expCmdSN &+= 1
            peer.maxCmdSN &+= 1
            resp.expCmdSN = peer.expCmdSN
            resp.maxCmdSN = peer.maxCmdSN
            try? await peer.send(resp)
            guard let next = try? await peer.nextPDU(), case .textRequest(let cont) = next else {
                break
            }
            req = cont
        }
        await #expect(throws: ConnectionError.self) { _ = try await exchange.value }
        await connection.close()
    }

    @Test("S-22: cancelling a read mid-Data-In stops writing into the caller's ReadBuffer")
    func cancelMidDataInDoesNotOverwriteReadBuffer() async throws {
        let (connection, peer) = try await openScripted()
        let buffer = ReadBuffer(count: 4096)
        buffer.zero(0 ..< 4096)

        let readTask = Task {
            try await connection.execute(SCSITask(
                lun: 0,
                cdb: CDB.read16(lba: 0, blocks: 8),
                direction: .read(expectedLength: 4096),
                readDestination: buffer.whole
            ))
        }
        guard case .scsiCommand(let cmd) = try await peer.nextPDU() else { return }

        var dataIn = DataInPDU()
        dataIn.final = true
        dataIn.statusPresent = true
        dataIn.status = 0x00
        dataIn.initiatorTaskTag = cmd.initiatorTaskTag
        dataIn.statSN = peer.takeStatSN()
        dataIn.expCmdSN = peer.expCmdSN
        dataIn.maxCmdSN = peer.maxCmdSN
        dataIn.dataSN = 0
        dataIn.bufferOffset = 0
        dataIn.dataSegment = Data(repeating: 0xAA, count: 4096)
        let wire = peer.serializer.serialize(dataIn)

        // Deliver header + first 512 bytes only so drain() caches placement and suspends.
        try await peer.transport.send(wire.prefix(48 + 512))
        try await Task.sleep(for: .milliseconds(50))

        // Cancel the task and reset the caller's buffer to a known sentinel.
        readTask.cancel()
        _ = await readTask.result
        buffer.write(Data(repeating: 0x55, count: 4096), at: 0)

        // Deliver the remaining bytes of that Data-In PDU.
        try await peer.transport.send(wire.dropFirst(48 + 512))
        try await Task.sleep(for: .milliseconds(50))

        // The caller's sentinel must not have been overwritten by the discarded tail.
        #expect(buffer.data() == Data(repeating: 0x55, count: 4096))
        await connection.close()
    }

    @Test("S-24: single-chunk ISCSIBlockDevice.read rejects GOOD read with residual underflow")
    func singleChunkShortReadRejected() async throws {
        let (initSide, tgtSide) = MemoryPipe.pair()
        let peer = ScriptedPeer(tgtSide)
        var config = standardLogin()
        config.desired.offerDigests = false
        let session = ISCSISession(login: config, policy: testPolicy(retries: 0)) { initSide }

        let server = Task {
            try await peer.acceptLogin()
            // Answer READ CAPACITY(16).
            if case .scsiCommand(let capCmd) = try await peer.nextPDU() {
                var capData = Data(count: 32)
                capData.setBE64(1023, 0)
                capData.setBE32(512, 8)
                var d = DataInPDU()
                d.final = true; d.statusPresent = true; d.status = 0x00
                d.initiatorTaskTag = capCmd.initiatorTaskTag
                d.statSN = peer.takeStatSN()
                d.expCmdSN = peer.expCmdSN; d.maxCmdSN = peer.maxCmdSN
                d.dataSegment = capData
                try await peer.send(d)
            }
            // Answer single-chunk READ(16) of 4096 bytes with GOOD + full underflow (0 bytes).
            if case .scsiCommand(let readCmd) = try await peer.nextPDU() {
                var resp = SCSIResponsePDU()
                resp.status = 0x00
                resp.residualUnderflow = true
                resp.residualCount = readCmd.expectedDataTransferLength
                resp.initiatorTaskTag = readCmd.initiatorTaskTag
                resp.statSN = peer.takeStatSN()
                resp.expCmdSN = peer.expCmdSN; resp.maxCmdSN = peer.maxCmdSN
                try await peer.send(resp)
            }
        }

        try await session.activate()
        let device = ISCSIBlockDevice(session: session, lun: 0, maxTransferBytes: 256 << 10)
        await #expect(throws: BlockDeviceError.notReady) {
            _ = try await device.read(offset: 0, length: 4096)
        }
        server.cancel()
        try? await session.logout()
    }

    @Test("S-26: concurrent ISCSISession.activate() coalesces onto a single connection")
    func concurrentActivateCoalesces() async throws {
        let fleet = TargetFleet(configs: [MockTargetConfig()])
        actor Counter {
            var count = 0
            func inc() { count += 1 }
        }
        let connects = Counter()
        let session = ISCSISession(login: standardLogin(), policy: testPolicy()) {
            await connects.inc()
            try await Task.sleep(for: .milliseconds(30))
            return await fleet.makeTransport()
        }
        async let a = session.activate()
        async let b = session.activate()
        _ = try await (a, b)
        #expect(await connects.count == 1)
        try await session.logout()
        await fleet.shutdown()
    }

    @Test("D-09: MockTarget handles oversized WRITE(16) and empty HeaderDigest safely")
    func mockTargetHandlesHostileInputs() async throws {
        let (connection, peer) = try await openScripted()
        await connection.close()
        _ = peer

        let (clientSide, targetSide) = MemoryPipe.pair()
        let target = MockTarget(transport: targetSide)
        let serve = Task { await target.run() }

        let ser = PDUSerializer()
        var deframer = PDUDeframer()
        func recv() async throws -> AnyPDU {
            while true {
                if let raw = try deframer.next() { return try AnyPDU.decode(raw) }
                guard let chunk = try await clientSide.receive() else { throw TransportError.closed }
                deframer.append(chunk)
            }
        }

        // Login with empty HeaderDigest= value (previously trapped on offers[0]).
        var l1 = LoginRequestPDU()
        l1.currentStage = .securityNegotiation
        l1.nextStage = .loginOperationalNegotiation
        l1.transit = true
        l1.dataSegment = TextParameters([
            ("InitiatorName", "iqn.2026-08.test:init"),
            ("TargetName", "iqn.2026-08.test.example:disk0"),
            ("SessionType", "Normal"),
            ("AuthMethod", "None"),
        ]).encode()
        try await clientSide.send(ser.serialize(l1))
        _ = try await recv()

        var l2 = LoginRequestPDU()
        l2.currentStage = .loginOperationalNegotiation
        l2.nextStage = .fullFeaturePhase
        l2.transit = true
        l2.dataSegment = TextParameters([("HeaderDigest", "")]).encode()
        try await clientSide.send(ser.serialize(l2))
        guard case .loginResponse(let lr2) = try await recv(), lr2.isSuccess else {
            Issue.record("expected login success"); return
        }

        // Send WRITE(16) asking for UInt32.max blocks: must get CHECK CONDITION, not OOM/trap.
        var write = SCSICommandPDU()
        write.write = true
        write.final = true
        write.initiatorTaskTag = 42
        write.cmdSN = 0
        write.cdb = CDB.write16(lba: 0, blocks: UInt32.max)
        try await clientSide.send(ser.serialize(write))
        guard case .scsiResponse(let resp) = try await recv() else {
            Issue.record("expected SCSI Response"); return
        }
        #expect(resp.status == 0x02)
        await clientSide.close()
        await serve.value
    }
}
