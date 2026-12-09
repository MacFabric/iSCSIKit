import Foundation

/// Wraps a transport and prints a one-line summary of every PDU in each
/// direction. Enable by wrapping, or via `ISCSI_DEBUG=1` at a call site.
public final class TracingTransport: ConnectionTransport, ConnectionPathReporting, @unchecked Sendable {
    private let inner: any ConnectionTransport
    private let label: String
    private let sink: @Sendable (String) -> Void
    // Deframers to interpret the byte stream we're relaying. Track negotiated
    // digests from LoginResponse PDUs and stop buffering if framing ever fails,
    // so tracing can never retain unbounded I/O traffic in memory.
    private let lock = NSLock()
    private static let maxTracePDUBytes = 4 << 20
    private var txFramer = PDUDeframer(maxDataSegmentLength: TracingTransport.maxTracePDUBytes)
    private var rxFramer = PDUDeframer(maxDataSegmentLength: TracingTransport.maxTracePDUBytes)
    private var txDesynced = false
    private var rxDesynced = false
    private var pendingDigests = DigestConfig()

    public var connectedPath: ConnectedPath {
        (inner as? any ConnectionPathReporting)?.connectedPath ?? ConnectedPath()
    }

    public init(
        _ inner: any ConnectionTransport,
        label: String = "iscsi",
        sink: @escaping @Sendable (String) -> Void = { FileHandle.standardError.write(Data(($0 + "\n").utf8)) }
    ) {
        self.inner = inner
        self.label = label
        self.sink = sink
    }

    public func send(_ data: Data) async throws {
        trace(direction: "→", data: data, framer: \.txFramer, desynced: \.txDesynced)
        try await inner.send(data)
    }

    public func receive() async throws -> Data? {
        let data = try await inner.receive()
        if let data, !data.isEmpty {
            trace(direction: "←", data: data, framer: \.rxFramer, desynced: \.rxDesynced)
        }
        return data
    }

    public func close() async {
        sink("[\(label)] close")
        await inner.close()
    }

    private func trace(
        direction: String,
        data: Data,
        framer keyPath: ReferenceWritableKeyPath<TracingTransport, PDUDeframer>,
        desynced desyncKeyPath: ReferenceWritableKeyPath<TracingTransport, Bool>
    ) {
        lock.lock()
        guard !self[keyPath: desyncKeyPath] else {
            lock.unlock()
            return
        }
        self[keyPath: keyPath].append(data)
        var lines: [String] = []
        do {
            while let raw = try self[keyPath: keyPath].next() {
                lines.append(summary(raw))
                if raw.opcode == .loginResponse {
                    observeLoginResponseDigests(raw)
                }
            }
            if self[keyPath: keyPath].buffered > Self.maxTracePDUBytes + 4096 {
                self[keyPath: desyncKeyPath] = true
                self[keyPath: keyPath] = PDUDeframer(maxDataSegmentLength: Self.maxTracePDUBytes)
                lines.append("buffer limit exceeded; trace disabled")
            }
        } catch {
            // Drop buffered bytes and stop tracing this direction so a framing
            // error never grows ReceiveQueue without bound.
            self[keyPath: desyncKeyPath] = true
            self[keyPath: keyPath] = PDUDeframer(maxDataSegmentLength: Self.maxTracePDUBytes)
            lines.append("framing lost (\(error)); trace disabled")
        }
        lock.unlock()
        for line in lines {
            sink("[\(label)] \(direction) \(line)")
        }
    }

    private func observeLoginResponseDigests(_ raw: RawPDU) {
        let flags = raw.bhs.u8(1)
        let statusClass = raw.bhs.u8(36)
        guard statusClass == 0 else { return }
        if !raw.data.isEmpty, let text = try? TextParameters.decode(raw.data) {
            if let hd = text["HeaderDigest"] {
                pendingDigests.headerDigest = hd == "CRC32C"
            }
            if let dd = text["DataDigest"] {
                pendingDigests.dataDigest = dd == "CRC32C"
            }
        }
        let transit = (flags & 0x80) != 0
        let nsg = flags & 0x03
        if transit && nsg == LoginStage.fullFeaturePhase.rawValue {
            txFramer.digests = pendingDigests
            rxFramer.digests = pendingDigests
        }
    }

    /// Keys whose values must never reach a log: `CHAP_R` beside `CHAP_I` and
    /// `CHAP_C` is the full input for an offline attack on the secret, and the
    /// realistic leak is a `--debug` trace pasted into a bug report. Redaction
    /// lives here, not at call sites, so no caller can forget it.
    private static let sensitiveKeys: Set<String> = [
        "CHAP_R", "CHAP_C", "CHAP_N", "CHAP_I", "CHAP_A",
    ]

    /// Keys safe to show unredacted during login security stage (CSG=0).
    /// Anything else in CSG=0 — including keys split across C-bit boundaries
    /// (e.g. `CHAP_` / `R=...`) — is redacted unconditionally.
    private static let safeSecurityStageKeys: Set<String> = [
        "INITIATORNAME", "TARGETNAME", "SESSIONTYPE", "AUTHMETHOD",
        "TARGETPORTALGROUPTAG", "TARGETALIAS", "TARGETADDRESS",
    ]

    private static func redactIfSensitive(key: String, value: String, securityStage: Bool) -> String {
        let upper = key.uppercased()
        let redact = sensitiveKeys.contains(upper)
            || (securityStage && !safeSecurityStageKeys.contains(upper))
        guard redact else { return value }
        // Length, not content: it is the one property worth having in a trace
        // (a truncated or empty challenge is a real bug) and it discloses
        // nothing useful about the secret.
        return "<redacted \(value.utf8.count)B>"
    }

    private func summary(_ raw: RawPDU) -> String {
        let opName = raw.opcode.map { "\($0)" } ?? String(format: "op=0x%02x", raw.opcodeByte)
        var parts = [opName, String(format: "itt=0x%08x", raw.initiatorTaskTag)]
        let isLogin = raw.opcode == .loginRequest || raw.opcode == .loginResponse
        let isSecurityStage = isLogin && ((raw.bhs.u8(1) >> 2) & 0x03) == LoginStage.securityNegotiation.rawValue
        let isContinued = isLogin && (raw.bhs.u8(1) & 0x40) != 0
        if raw.data.count > 0 {
            if isSecurityStage && isContinued {
                parts.append("{<redacted \(raw.data.count)B>}")
            } else if let text = try? TextParameters.decode(raw.data), !text.isEmpty {
                let kv = text.pairs
                    .map { "\($0.key)=\(Self.redactIfSensitive(key: $0.key, value: $0.value, securityStage: isSecurityStage))" }
                    .joined(separator: " ")
                parts.append("{\(kv)}")
            } else {
                parts.append("data=\(raw.data.count)B")
            }
        }
        if raw.opcode == .loginResponse {
            let sc = raw.bhs.u8(36)
            let sd = raw.bhs.u8(37)
            parts.append(String(format: "status=%d/%d", sc, sd))
        }
        return parts.joined(separator: " ")
    }
}
