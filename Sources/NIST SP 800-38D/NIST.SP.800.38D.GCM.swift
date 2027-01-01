internal import CPU
public import Cardinal
public import NIST_FIPS_197
public import NIST_SP_800

extension NIST.SP.`800`.`38D` {
    public struct GCM: Sendable {
        @usableFromInline
        let key: NIST.FIPS.`197`.Key

        private let held: CPU.Secret.Held<UInt128>

        public init(key: NIST.FIPS.`197`.Key) {
            var zero = NIST.FIPS.`197`.Block(0)
            key.encrypt(&zero)
            defer { CPU.Secret.wipe(&zero) }
            self.key = key
            self.held = CPU.Secret.Held(UInt128(zero))
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    private var subkey: UInt128 { held.value }

    public static let maximumTextLength = Int(clamping: 0xF_FFFF_FFE0 as UInt64)

    public static let tagLengths: [Int] = [4, 8, 12, 13, 14, 15, 16]

    public static var tagLength: Int { 16 }

    public func seal(
        _ plaintext: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) {
        guard output.freeCapacity >= Self.tagLength, output.freeCapacity - Self.tagLength >= plaintext.count else {
            throw .capacity(output.freeCapacity)
        }
        let tag = try encrypt(plaintext, initializationVector: initializationVector, authenticating: data, into: &output)
        Self.append(tag, to: &output)
    }

    public func open(
        _ sealed: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) {
        guard sealed.count >= Self.tagLength else { throw .textLength(sealed.count) }
        try open(
            sealed.extracting(droppingLast: Self.tagLength),
            tag: sealed.extracting(last: Self.tagLength),
            initializationVector: initializationVector,
            authenticating: data,
            into: &output
        )
    }

    func encrypt(
        _ plaintext: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) -> UInt128 {
        guard plaintext.count <= Self.maximumTextLength else { throw .textLength(plaintext.count) }
        guard output.freeCapacity >= plaintext.count else { throw .capacity(output.freeCapacity) }
        let counter = try preCounter(initializationVector)
        crypt(plaintext, from: Self.increment(counter), into: &output)
        return tag(output.span.extracting(last: plaintext.count), authenticating: data, counter: counter)
    }

    func open(
        _ ciphertext: Span<UInt8>,
        tag: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) {
        guard Self.tagLengths.contains(tag.count) else { throw .tagLength(tag.count) }
        guard ciphertext.count <= Self.maximumTextLength else { throw .textLength(ciphertext.count) }
        guard output.freeCapacity >= ciphertext.count else { throw .capacity(output.freeCapacity) }
        let counter = try preCounter(initializationVector)
        var expected = self.tag(ciphertext, authenticating: data, counter: counter)
        var difference: UInt8 = 0
        for index in tag.indices {
            difference |= UInt8(truncatingIfNeeded: expected >> 120) ^ tag[index]
            expected <<= 8
        }
        guard CPU.Secret.release(difference) == 0 else { throw .authentication }
        crypt(ciphertext, from: Self.increment(counter), into: &output)
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    public func encrypt(
        _ plaintext: [UInt8],
        initializationVector: [UInt8],
        authenticating data: [UInt8] = []
    ) throws(NIST.SP.`800`.`38D`.Error) -> NIST.SP.`800`.`38D`.Sealed {
        var tag: UInt128 = 0
        let ciphertext = try [UInt8](capacity: plaintext.count) {
            (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
            tag = try encrypt(
                plaintext.span,
                initializationVector: initializationVector.span,
                authenticating: data.span,
                into: &output
            )
        }
        return NIST.SP.`800`.`38D`.Sealed(
            ciphertext: ciphertext,
            tag: [UInt8](capacity: Self.tagLength) { output in Self.append(tag, to: &output) }
        )
    }

    public func decrypt(
        _ sealed: NIST.SP.`800`.`38D`.Sealed,
        initializationVector: [UInt8],
        authenticating data: [UInt8] = [],
        tagLength: Cardinal = 16
    ) throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
        guard Cardinal(UInt(sealed.tag.count)) == tagLength else { throw .tagLength(sealed.tag.count) }
        return try [UInt8](capacity: sealed.ciphertext.count) {
            (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
            try open(
                sealed.ciphertext.span,
                tag: sealed.tag.span,
                initializationVector: initializationVector.span,
                authenticating: data.span,
                into: &output
            )
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    static func block(_ bytes: Span<UInt8>) -> UInt128 {
        var value: UInt128 = 0
        for index in 0..<16 {
            value = value << 8 | UInt128(index < bytes.count ? bytes[index] : 0)
        }
        return value
    }

    static func load(_ bytes: Span<UInt8>, at offset: Int) -> UInt128 {
        bytes.bytes.load(fromByteOffset: offset, as: UInt128.self, .bigEndian)
    }

    static func write(_ block: UInt128, to bytes: inout MutableSpan<UInt8>, at offset: Int) {
        var raw = bytes.mutableBytes
        raw.storeBytes(of: block, toByteOffset: offset, as: UInt128.self, .bigEndian)
    }

    static func append(_ block: UInt128, to output: inout OutputSpan<UInt8>) {
        var rest = block
        for _ in 0..<16 {
            output.append(UInt8(truncatingIfNeeded: rest >> 120))
            rest <<= 8
        }
    }

    @inlinable
    static func multiply(_ left: UInt64, _ right: UInt64) -> UInt128 {
        let x0 = left & 0x1084_2108_4210_8421
        let x1 = left & 0x2108_4210_8421_0842
        let x2 = left & 0x4210_8421_0842_1084
        let x3 = left & 0x8421_0842_1084_2108
        let x4 = left & 0x0842_1084_2108_4210
        let y0 = right & 0x1084_2108_4210_8421
        let y1 = right & 0x2108_4210_8421_0842
        let y2 = right & 0x4210_8421_0842_1084
        let y3 = right & 0x8421_0842_1084_2108
        let y4 = right & 0x0842_1084_2108_4210
        var high0: UInt64 = 0
        var low0: UInt64 = 0
        Self.accumulate(x0, y0, high: &high0, low: &low0)
        Self.accumulate(x1, y4, high: &high0, low: &low0)
        Self.accumulate(x2, y3, high: &high0, low: &low0)
        Self.accumulate(x3, y2, high: &high0, low: &low0)
        Self.accumulate(x4, y1, high: &high0, low: &low0)
        var high1: UInt64 = 0
        var low1: UInt64 = 0
        Self.accumulate(x0, y1, high: &high1, low: &low1)
        Self.accumulate(x1, y0, high: &high1, low: &low1)
        Self.accumulate(x2, y4, high: &high1, low: &low1)
        Self.accumulate(x3, y3, high: &high1, low: &low1)
        Self.accumulate(x4, y2, high: &high1, low: &low1)
        var high2: UInt64 = 0
        var low2: UInt64 = 0
        Self.accumulate(x0, y2, high: &high2, low: &low2)
        Self.accumulate(x1, y1, high: &high2, low: &low2)
        Self.accumulate(x2, y0, high: &high2, low: &low2)
        Self.accumulate(x3, y4, high: &high2, low: &low2)
        Self.accumulate(x4, y3, high: &high2, low: &low2)
        var high3: UInt64 = 0
        var low3: UInt64 = 0
        Self.accumulate(x0, y3, high: &high3, low: &low3)
        Self.accumulate(x1, y2, high: &high3, low: &low3)
        Self.accumulate(x2, y1, high: &high3, low: &low3)
        Self.accumulate(x3, y0, high: &high3, low: &low3)
        Self.accumulate(x4, y4, high: &high3, low: &low3)
        var high4: UInt64 = 0
        var low4: UInt64 = 0
        Self.accumulate(x0, y4, high: &high4, low: &low4)
        Self.accumulate(x1, y3, high: &high4, low: &low4)
        Self.accumulate(x2, y2, high: &high4, low: &low4)
        Self.accumulate(x3, y1, high: &high4, low: &low4)
        Self.accumulate(x4, y0, high: &high4, low: &low4)
        let high =
            (high0 & 0x2108_4210_8421_0842)
            | (high1 & 0x4210_8421_0842_1084)
            | (high2 & 0x8421_0842_1084_2108)
            | (high3 & 0x0842_1084_2108_4210)
            | (high4 & 0x1084_2108_4210_8421)
        let low =
            (low0 & 0x1084_2108_4210_8421)
            | (low1 & 0x2108_4210_8421_0842)
            | (low2 & 0x4210_8421_0842_1084)
            | (low3 & 0x8421_0842_1084_2108)
            | (low4 & 0x0842_1084_2108_4210)
        return UInt128(high) << 64 | UInt128(low)
    }

    @inlinable
    static func accumulate(_ left: UInt64, _ right: UInt64, high: inout UInt64, low: inout UInt64) {
        let product = left.multipliedFullWidth(by: right)
        high ^= product.high
        low ^= product.low
    }

    @inlinable
    static func multiply(_ left: UInt128, _ right: UInt128) -> UInt128 {
        let leftLow = UInt64(truncatingIfNeeded: left)
        let leftHigh = UInt64(truncatingIfNeeded: left >> 64)
        let rightLow = UInt64(truncatingIfNeeded: right)
        let rightHigh = UInt64(truncatingIfNeeded: right >> 64)
        let low = multiply(leftLow, rightLow)
        let high = multiply(leftHigh, rightHigh)
        let middle = multiply(leftLow ^ leftHigh, rightLow ^ rightHigh) ^ low ^ high
        var upper = high ^ middle >> 64
        var lower = low ^ middle << 64
        upper = upper << 1 | lower >> 127
        lower <<= 1
        let folded = lower ^ lower << 127 ^ lower << 126 ^ lower << 121
        return upper ^ folded ^ folded >> 1 ^ folded >> 2 ^ folded >> 7
    }

    static func increment(_ counter: UInt128) -> UInt128 {
        let high = counter & ~UInt128(UInt32.max)
        let low = UInt32(truncatingIfNeeded: counter) &+ 1
        return high | UInt128(low)
    }

    func hash(_ bytes: Span<UInt8>, into state: inout UInt128) {
        let subkey = subkey
        for index in 0..<(bytes.count / 16) {
            state = Self.multiply(state ^ Self.load(bytes, at: 16 * index), subkey)
        }
        let tail = bytes.extracting(last: bytes.count % 16)
        guard !tail.isEmpty else { return }
        state = Self.multiply(state ^ Self.block(tail), subkey)
    }

    func crypt(_ text: Span<UInt8>, from counter: UInt128, into output: inout OutputSpan<UInt8>) {
        output.append(repeating: 0, count: text.count)
        var written = output.mutableSpan
        var target = written._mutatingExtracting(last: text.count)
        var counter = counter
        var storage = InlineArray<32, NIST.FIPS.`197`.Block>(repeating: NIST.FIPS.`197`.Block(0))
        defer { CPU.Secret.wipe(&storage) }
        for offset in stride(from: 0, to: text.count, by: 512) {
            let input = text.extracting(droppingFirst: offset).extracting(first: 512)
            let blocks = (input.count + 15) / 16
            var whole = storage.mutableSpan
            var stream = whole._mutatingExtracting(first: blocks)
            for block in stream.indices {
                stream[block] = NIST.FIPS.`197`.Block(counter)
                counter = Self.increment(counter)
            }
            key.encrypt(&stream)
            var rest = target._mutatingExtracting(droppingFirst: offset)
            for block in 0..<(input.count / 16) {
                Self.write(Self.load(input, at: 16 * block) ^ UInt128(stream[block]), to: &rest, at: 16 * block)
            }
            for slot in 0..<(input.count % 16) {
                let index = 16 * (input.count / 16) + slot
                let mask = UInt128(stream[input.count / 16]) >> UInt128(120 - 8 * slot)
                rest[index] = input[index] ^ UInt8(truncatingIfNeeded: mask)
            }
        }
    }

    func preCounter(_ initializationVector: Span<UInt8>) throws(NIST.SP.`800`.`38D`.Error) -> UInt128 {
        guard !initializationVector.isEmpty else { throw .initializationVector }
        guard initializationVector.count != 12 else {
            return Self.block(initializationVector) | 1
        }
        var state: UInt128 = 0
        hash(initializationVector, into: &state)
        return Self.multiply(state ^ (UInt128(initializationVector.count) &* 8), subkey)
    }

    func tag(_ ciphertext: Span<UInt8>, authenticating data: Span<UInt8>, counter: UInt128) -> UInt128 {
        var state: UInt128 = 0
        hash(data, into: &state)
        hash(ciphertext, into: &state)
        let lengths = UInt128(UInt64(data.count) &* 8) << 64 | UInt128(UInt64(ciphertext.count) &* 8)
        var mask = NIST.FIPS.`197`.Block(counter)
        key.encrypt(&mask)
        defer { CPU.Secret.wipe(&mask) }
        return Self.multiply(state ^ lengths, subkey) ^ UInt128(mask)
    }
}
