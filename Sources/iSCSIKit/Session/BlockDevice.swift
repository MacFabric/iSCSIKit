import Foundation

/// Concrete block device over an `ISCSISession`. Reads/writes are chunked so a
/// single request never exceeds the target's MaxBurstLength, and each chunk is
/// its own SCSI task (so the session's recovery/retry applies per chunk).
public actor ISCSIBlockDevice: BlockDeviceBackend {
    private let session: ISCSISession
    private let lun: UInt64
    private var cachedBlockSize: Int = 0
    private var cachedBlockCount: UInt64 = 0
    private var capacityKnown = false

    /// Cap per-SCSI-command transfer; also bounds memory per request. Not
    /// tied to MaxBurstLength, and need not be: a command larger than a burst
    /// is simply answered with several R2Ts. 256 KiB, not 1 MiB: large commands collapse
    /// under queue depth on real targets, and 256 KiB was never slower
    /// anywhere tested. See docs/queue-depth.md.
    private let maxTransferBytes: Int

    /// When true, every WRITE carries Force Unit Access. Backend A gets no
    /// barrier signal from FSKit, so with a volatile target cache an
    /// acknowledged-but-cached write breaks APFS's ordering guarantees;
    /// write-through keeps each acknowledged write durable, at a throughput
    /// cost.
    private let writeThrough: Bool

    public init(session: ISCSISession, lun: UInt64 = 0, maxTransferBytes: Int = 256 << 10,
                writeThrough: Bool = false) {
        self.session = session
        self.lun = lun
        self.maxTransferBytes = maxTransferBytes
        self.writeThrough = writeThrough
    }

    /// Reads the caching mode page (0x08) and reports whether the target's
    /// write cache is enabled (WCE). If it is, cached writes are volatile and
    /// `writeThrough` (or an explicit flush) is required for durability.
    ///
    /// Returns nil when the target does not provide the page.
    public func writeCacheEnabled() async throws -> Bool? {
        let result = try await executeRetryingTransientStatus(SCSITask(
            lun: lunAddress,
            cdb: CDB.modeSense10(pageCode: 0x08),
            direction: .read(expectedLength: 192)
        ))
        guard result.isGood else { return nil }
        return ModeSense.writeCacheEnabled(inResponse: result.data)
    }

    private var lunAddress: UInt64 { SCSITask.lunField(lun) }

    /// Executes a task, retrying the statuses that mean "not now" rather
    /// than "no":
    ///
    /// * UNIT ATTENTION (sense key 0x06): targets report it on the first
    ///   non-INQUIRY command of a fresh I_T nexus and after resets. Reporting
    ///   clears it, so retry at once — re-login re-arms it.
    /// * BUSY (0x08) and TASK SET FULL (0x28): SAM's "retry later", sent by a
    ///   target under queue pressure.
    /// * NOT READY, logical unit becoming ready (02h/04h/01h): what a LUN
    ///   reports for a moment after a NAS failover.
    ///
    /// The last three wait between attempts, doubling from 50 ms, for about
    /// 3 s in all; then the status goes up as the I/O error it is.
    private func executeRetryingTransientStatus(_ task: SCSITask) async throws -> SCSITaskResult {
        var unitAttentions = 0
        var delay = Duration.milliseconds(50)
        var waited = Duration.zero
        while true {
            let result = try await session.execute(task)
            switch TransientStatus.classify(result) {
            case nil:
                return result
            case .unitAttention:
                guard unitAttentions < 2 else { return result }
                unitAttentions += 1
            case .retryLater:
                guard waited < Self.transientRetryBudget else { return result }
                try await Task.sleep(for: delay)
                waited += delay
                delay *= 2
            }
        }
    }

    /// How long `executeRetryingTransientStatus` keeps asking a BUSY target.
    static let transientRetryBudget: Duration = .seconds(3)

    /// Parse and sanity-check a READ CAPACITY(16) Data-In. Pure and `static`
    /// so the fuzzer can reach a parser of attacker-controlled bytes without a
    /// session. The power-of-two block-size rule is load-bearing: it is what
    /// keeps `BlockAligner.alignUp`'s wrapping `&+` from rolling over near
    /// 2^64 (regression-tested); relaxing it silently reopens that.
    public static func geometry(fromReadCapacity16 data: Data) throws
        -> (blockSize: Int, blockCount: UInt64) {
        guard data.count >= 12 else {
            throw BlockDeviceError.invalidGeometry(
                blockSize: 0, blockCount: 0,
                reason: "READ CAPACITY(16) returned \(data.count) bytes, needs at least 12")
        }
        let lastLBA = data.beU64(0)
        let blockSize = Int(data.beU32(8))

        guard lastLBA != .max else {
            throw BlockDeviceError.invalidGeometry(
                blockSize: blockSize, blockCount: 0,
                reason: "last LBA is 2^64-1, so the block count would overflow")
        }
        let blockCount = lastLBA &+ 1

        guard blockSize >= 512, blockSize <= 1 << 20, blockSize.nonzeroBitCount == 1 else {
            throw BlockDeviceError.invalidGeometry(
                blockSize: blockSize, blockCount: blockCount,
                reason: "block size must be a power of two between 512 and 1048576")
        }
        guard blockCount > 0 else {
            throw BlockDeviceError.invalidGeometry(
                blockSize: blockSize, blockCount: 0, reason: "zero blocks")
        }
        guard !blockSize.multipliedReportingOverflow(by: Int(clamping: blockCount)).overflow,
              !UInt64(blockSize).multipliedReportingOverflow(by: blockCount).overflow else {
            throw BlockDeviceError.invalidGeometry(
                blockSize: blockSize, blockCount: blockCount,
                reason: "block size x block count exceeds 2^64 bytes")
        }
        return (blockSize, blockCount)
    }

    /// READ CAPACITY(16) to learn geometry; cached after first call.
    public func readCapacity() async throws -> (blockSize: Int, blockCount: UInt64) {
        if capacityKnown { return (cachedBlockSize, cachedBlockCount) }
        let result = try await executeRetryingTransientStatus(SCSITask(
            lun: lunAddress,
            cdb: CDB.readCapacity16(),
            direction: .read(expectedLength: 32)
        ))
        guard result.isGood, result.data.count >= 12 else {
            throw BlockDeviceError.scsiError(status: result.status, sense: result.sense.flatMap(SenseData.init))
        }
        let (blockSize, blockCount) = try Self.geometry(fromReadCapacity16: result.data)
        cachedBlockSize = blockSize
        cachedBlockCount = blockCount
        capacityKnown = true
        return (cachedBlockSize, cachedBlockCount)
    }

    public var blockSize: Int {
        get async { capacityKnown ? cachedBlockSize : ((try? await readCapacity().blockSize) ?? 0) }
    }

    public var blockCount: UInt64 {
        get async { capacityKnown ? cachedBlockCount : ((try? await readCapacity().blockCount) ?? 0) }
    }

    public func read(offset: UInt64, length: Int) async throws -> Data {
        let (bs, count) = try await readCapacity()
        try validate(offset: offset, length: length, blockSize: bs, capacity: count)
        if length == 0 { return Data() }
        let blocksPerChunk = max(1, maxTransferBytes / bs)
        let firstLBA = offset / UInt64(bs)
        let totalBlocks = length / bs

        // One command: the overwhelmingly common case, and not worth a task
        // group.
        if totalBlocks <= blocksPerChunk {
            return try await readChunk(lba: firstLBA, blocks: totalBlocks, blockSize: bs)
        }

        // Several commands, issued concurrently: sequential chunks would make
        // splitting strictly worse than not splitting. Each is given its own
        // part of one buffer and receives into it, so the pieces arrive
        // already in place and completion order is irrelevant.
        let buffer = ReadBuffer(count: length)
        var plan: [(lba: UInt64, blocks: Int, region: ReadBuffer.Region)] = []
        var lba = firstLBA
        var remaining = totalBlocks
        while remaining > 0 {
            let blocks = min(remaining, blocksPerChunk)
            plan.append((lba, blocks, ReadBuffer.Region(
                buffer: buffer, offset: Int(lba - firstLBA) * bs, count: blocks * bs)))
            lba += UInt64(blocks)
            remaining -= blocks
        }

        try await withThrowingTaskGroup(of: Void.self) { group in
            var next = 0
            func addNext() {
                let chunk = plan[next]
                next += 1
                group.addTask { [self] in
                    _ = try await readChunk(lba: chunk.lba, blocks: chunk.blocks,
                                            blockSize: bs, into: chunk.region)
                }
            }
            while next < min(Self.maxChunksInFlight, plan.count) { addNext() }
            while try await group.next() != nil {
                if next < plan.count { addNext() }
            }
        }
        return buffer.data()
    }

    /// One READ(16). With `region`, the data is received there and the
    /// returned `Data` is empty; without, the result is the command's own
    /// buffer. Either way a block read must deliver every requested byte — a
    /// short GOOD read (residual underflow) is refused rather than returning
    /// truncated data.
    private func readChunk(lba: UInt64, blocks: Int, blockSize bs: Int,
                           into region: ReadBuffer.Region? = nil) async throws -> Data {
        let expectedBytes = blocks * bs
        let result = try await executeRetryingTransientStatus(SCSITask(
            lun: lunAddress,
            cdb: CDB.read16(lba: lba, blocks: UInt32(blocks)),
            direction: .read(expectedLength: UInt32(expectedBytes)),
            readDestination: region
        ))
        guard result.isGood else {
            throw BlockDeviceError.scsiError(
                status: result.status, sense: result.sense.flatMap(SenseData.init))
        }
        if result.residualCount != 0 && !result.residualIsOverflow {
            throw BlockDeviceError.notReady
        }
        if region == nil && result.data.count != expectedBytes {
            throw BlockDeviceError.notReady
        }
        return result.data
    }

    /// Chunks of one write pipeline concurrently: they are disjoint by
    /// construction, and disjoint FUA writes are each still durable when
    /// acknowledged, so write-through loses nothing. The gain only applies to
    /// requests larger than `maxTransferBytes` — the extension holds `ioLock`
    /// across each FSKit write.
    public func write(offset: UInt64, data: Data) async throws {
        let (bs, count) = try await readCapacity()
        try validate(offset: offset, length: data.count, blockSize: bs, capacity: count)
        let blocksPerChunk = max(1, maxTransferBytes / bs)

        // Ranges, not payloads: each chunk is a slice of the caller's buffer
        // all the way to the transport, so splitting a request copies none
        // of it.
        var plan: [(lba: UInt64, bytes: Range<Data.Index>)] = []
        var lba = offset / UInt64(bs)
        var cursor = data.startIndex
        var remaining = data.count / bs
        while remaining > 0 {
            let blocks = min(remaining, blocksPerChunk)
            let byteLen = blocks * bs
            plan.append((lba, cursor ..< cursor + byteLen))
            lba += UInt64(blocks)
            cursor += byteLen
            remaining -= blocks
        }

        // The common case should not pay for a one-member task group.
        if plan.count == 1 {
            try await writeChunk(lba: plan[0].lba,
                                 payload: data[plan[0].bytes], blockSize: bs)
            return
        }

        // Bounded: one request should not take the whole command window from
        // every other (docs/queue-depth.md). It once bounded memory too, when
        // each chunk was a copy.
        try await withThrowingTaskGroup(of: Void.self) { group in
            var next = 0
            func addNext() {
                let chunk = plan[next]
                next += 1
                group.addTask { [self] in
                    try await writeChunk(lba: chunk.lba,
                                         payload: data[chunk.bytes], blockSize: bs)
                }
            }
            while next < min(Self.maxChunksInFlight, plan.count) { addNext() }
            while try await group.next() != nil {
                if next < plan.count { addNext() }
            }
        }
    }

    /// Commands one request may have outstanding, whatever its size.
    static let maxChunksInFlight = 8

    /// One WRITE(16). On failure the group cancels its siblings, so which
    /// chunks reached the medium is indeterminate; `DaemonStore.write` drops
    /// the whole overlap from its cache on any error for that reason.
    private func writeChunk(lba: UInt64, payload: Data, blockSize bs: Int) async throws {
        let result = try await executeRetryingTransientStatus(SCSITask(
            lun: lunAddress,
            cdb: CDB.write16(lba: lba, blocks: UInt32(payload.count / bs), fua: writeThrough),
            direction: .write(payload)
        ))
        guard result.isGood else {
            throw BlockDeviceError.scsiError(
                status: result.status, sense: result.sense.flatMap(SenseData.init))
        }
    }

    public func flush() async throws {
        let result = try await executeRetryingTransientStatus(SCSITask(lun: lunAddress, cdb: CDB.synchronizeCache16()))
        guard result.isGood else {
            throw BlockDeviceError.scsiError(status: result.status, sense: result.sense.flatMap(SenseData.init))
        }
    }

    private func validate(offset: UInt64, length: Int, blockSize: Int, capacity: UInt64) throws {
        try BlockRequest.validate(offset: offset, length: length,
                                  blockSize: blockSize, capacity: capacity)
    }
}

/// The statuses `executeRetryingTransientStatus` retries. Pure, for tests.
enum TransientStatus: Equatable {
    /// UNIT ATTENTION: retry at once, twice at most.
    case unitAttention
    /// BUSY, TASK SET FULL, or NOT READY becoming ready: retry after a wait.
    case retryLater

    static func classify(_ result: SCSITaskResult) -> TransientStatus? {
        switch result.status {
        case 0x08, 0x28:
            return .retryLater
        case 0x02:
            guard let sense = result.sense.flatMap(SenseData.init) else { return nil }
            if sense.key == 0x06 { return .unitAttention }
            if sense.key == 0x02, sense.asc == 0x04, sense.ascq == 0x01 { return .retryLater }
            return nil
        default:
            return nil
        }
    }
}
