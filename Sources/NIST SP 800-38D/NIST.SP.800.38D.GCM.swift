public import NIST_FIPS_197
public import NIST_SP_800

extension NIST.SP.`800`.`38D` {
    public struct GCM: Sendable {
        @usableFromInline
        let key: NIST.FIPS.`197`.Key

        @usableFromInline
        let subkey: UInt128

        public init(key: NIST.FIPS.`197`.Key) {
            var zero = InlineArray<16, UInt8>(repeating: 0)
            var span = zero.mutableSpan
            key.encrypt(&span)
            self.key = key
            self.subkey = Self.element(zero.span, at: 0)
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    public static let maximumTextLength = (1 << 32 - 2) * 16

    public static let tagLengths: [Int] = [4, 8, 12, 13, 14, 15, 16]

    public static let tagLength = 16

    public func seal(
        _ plaintext: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) {
        guard plaintext.count <= Self.maximumTextLength else { throw .textLength(plaintext.count) }
        precondition(output.freeCapacity >= plaintext.count + Self.tagLength, "the output has no room for the sealed text")
        let counter = try preCounter(initializationVector)
        var state: UInt128 = 0
        hash(data, into: &state)
        var stream = InlineArray<128, UInt8>(repeating: 0)
        var next = Self.increment(counter)
        var offset = 0
        while offset < plaintext.count {
            let count = min(128, plaintext.count - offset)
            keystream(&stream, from: &next)
            for index in 0..<count {
                let byte = plaintext[offset + index] ^ stream[index]
                stream[index] = byte
                output.append(byte)
            }
            for index in count..<128 {
                stream[index] = 0
            }
            for block in stride(from: 0, to: count, by: 16) {
                state = Self.multiply(state ^ Self.element(stream.span, at: block), subkey)
            }
            offset += count
        }
        let tag = tag(state, data: data.count, text: plaintext.count, counter: counter)
        for index in 0..<16 {
            output.append(UInt8(truncatingIfNeeded: tag >> UInt128(8 * (15 - index))))
        }
    }

    public func open(
        _ sealed: Span<UInt8>,
        initializationVector: Span<UInt8>,
        authenticating data: Span<UInt8>,
        into output: inout OutputSpan<UInt8>
    ) throws(NIST.SP.`800`.`38D`.Error) {
        guard sealed.count >= Self.tagLength else { throw .textLength(sealed.count) }
        let split = sealed.count - Self.tagLength
        try open(
            sealed.extracting(0..<split),
            tag: sealed.extracting(split..<sealed.count),
            initializationVector: initializationVector,
            authenticating: data,
            into: &output
        )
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
        precondition(output.freeCapacity >= ciphertext.count, "the output has no room for the plaintext")
        let counter = try preCounter(initializationVector)
        var state: UInt128 = 0
        hash(data, into: &state)
        hash(ciphertext, into: &state)
        let expected = self.tag(state, data: data.count, text: ciphertext.count, counter: counter)
        var difference: UInt8 = 0
        for index in tag.indices {
            difference |= UInt8(truncatingIfNeeded: expected >> UInt128(8 * (15 - index))) ^ tag[index]
        }
        guard difference == 0 else { throw .authentication }
        var stream = InlineArray<128, UInt8>(repeating: 0)
        var next = Self.increment(counter)
        var offset = 0
        while offset < ciphertext.count {
            let count = min(128, ciphertext.count - offset)
            keystream(&stream, from: &next)
            for index in 0..<count {
                output.append(ciphertext[offset + index] ^ stream[index])
            }
            offset += count
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    public func encrypt(
        _ plaintext: [UInt8],
        initializationVector: [UInt8],
        authenticating data: [UInt8] = []
    ) throws(NIST.SP.`800`.`38D`.Error) -> NIST.SP.`800`.`38D`.Sealed {
        let sealed = try [UInt8](capacity: plaintext.count + Self.tagLength) {
            (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
            try seal(plaintext.span, initializationVector: initializationVector.span, authenticating: data.span, into: &output)
        }
        return NIST.SP.`800`.`38D`.Sealed(
            ciphertext: Array(sealed[..<plaintext.count]),
            tag: Array(sealed[plaintext.count...])
        )
    }

    public func decrypt(
        _ sealed: NIST.SP.`800`.`38D`.Sealed,
        initializationVector: [UInt8],
        authenticating data: [UInt8] = []
    ) throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
        try [UInt8](capacity: sealed.ciphertext.count) {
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
    @usableFromInline
    static func element(_ bytes: Span<UInt8>, at offset: Int) -> UInt128 {
        if offset + 16 <= bytes.count {
            var high: UInt64 = 0
            var low: UInt64 = 0
            for index in 0..<8 {
                high = high << 8 | UInt64(bytes[offset + index])
                low = low << 8 | UInt64(bytes[offset + 8 + index])
            }
            return UInt128(high) << 64 | UInt128(low)
        }
        var value: UInt128 = 0
        for index in 0..<16 {
            let position = offset + index
            let byte: UInt8 = position < bytes.count ? bytes[position] : 0
            value = value << 8 | UInt128(byte)
        }
        return value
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

    @usableFromInline
    static func increment(_ counter: UInt128) -> UInt128 {
        let high = counter & ~UInt128(UInt32.max)
        let low = UInt32(truncatingIfNeeded: counter) &+ 1
        return high | UInt128(low)
    }

    func hash(_ bytes: Span<UInt8>, into state: inout UInt128) {
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            state = Self.multiply(state ^ Self.element(bytes, at: offset), subkey)
        }
    }

    func keystream(_ stream: inout InlineArray<128, UInt8>, from counter: inout UInt128) {
        for block in 0..<8 {
            for index in 0..<16 {
                stream[16 * block + index] = UInt8(truncatingIfNeeded: counter >> UInt128(8 * (15 - index)))
            }
            counter = Self.increment(counter)
        }
        var span = stream.mutableSpan
        key.encrypt(&span)
    }

    func preCounter(_ initializationVector: Span<UInt8>) throws(NIST.SP.`800`.`38D`.Error) -> UInt128 {
        guard !initializationVector.isEmpty else { throw .initializationVector }
        guard initializationVector.count != 12 else {
            return Self.element(initializationVector, at: 0) | 1
        }
        var state: UInt128 = 0
        hash(initializationVector, into: &state)
        state = Self.multiply(state ^ (UInt128(initializationVector.count) &* 8), subkey)
        return state
    }

    func tag(_ state: UInt128, data: Int, text: Int, counter: UInt128) -> UInt128 {
        let lengths = UInt128(UInt64(data) &* 8) << 64 | UInt128(UInt64(text) &* 8)
        let state = Self.multiply(state ^ lengths, subkey)
        var mask = InlineArray<16, UInt8>(repeating: 0)
        for index in 0..<16 {
            mask[index] = UInt8(truncatingIfNeeded: counter >> UInt128(8 * (15 - index)))
        }
        var span = mask.mutableSpan
        key.encrypt(&span)
        return Self.element(mask.span, at: 0) ^ state
    }
}
