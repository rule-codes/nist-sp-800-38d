public import NIST_SP_800
public import NIST_FIPS_197

extension NIST.SP.`800`.`38D` {
    public struct GCM: Sendable {
        @usableFromInline
        let key: NIST.FIPS.`197`.Key

        @usableFromInline
        let subkey: UInt128

        public init(key: NIST.FIPS.`197`.Key) {
            var zero = NIST.FIPS.`197`.Block()
            key.encrypt(&zero)
            self.key = key
            self.subkey = Self.element(zero.bytes, at: 0)
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    public static let maximumTextLength = (1 << 32 - 2) * 16

    public static let tagLengths: [Int] = [4, 8, 12, 13, 14, 15, 16]

    public func encrypt(
        _ plaintext: [UInt8],
        initializationVector: [UInt8],
        authenticating data: [UInt8] = []
    ) throws(NIST.SP.`800`.`38D`.Error) -> NIST.SP.`800`.`38D`.Sealed {
        guard plaintext.count <= Self.maximumTextLength else { throw .textLength(plaintext.count) }
        let counter = try preCounter(initializationVector)
        let ciphertext = counterMode(plaintext, from: Self.increment(counter))
        let tag = tag(ciphertext: ciphertext, data: data, counter: counter)
        return NIST.SP.`800`.`38D`.Sealed(ciphertext: ciphertext, tag: tag)
    }

    public func decrypt(
        _ sealed: NIST.SP.`800`.`38D`.Sealed,
        initializationVector: [UInt8],
        authenticating data: [UInt8] = []
    ) throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
        guard Self.tagLengths.contains(sealed.tag.count) else { throw .tagLength(sealed.tag.count) }
        guard sealed.ciphertext.count <= Self.maximumTextLength else { throw .textLength(sealed.ciphertext.count) }
        let counter = try preCounter(initializationVector)
        let expected = tag(ciphertext: sealed.ciphertext, data: data, counter: counter)
        var difference: UInt8 = 0
        for index in sealed.tag.indices {
            difference |= expected[index] ^ sealed.tag[index]
        }
        guard difference == 0 else { throw .authentication }
        return counterMode(sealed.ciphertext, from: Self.increment(counter))
    }
}

extension NIST.SP.`800`.`38D`.GCM {
    @usableFromInline
    static let reduction: UInt128 = 0xe1 << 120

    @usableFromInline
    static func element(_ bytes: [UInt8], at offset: Int) -> UInt128 {
        var value: UInt128 = 0
        for index in 0..<16 {
            let position = offset + index
            let byte: UInt8 = position < bytes.count ? bytes[position] : 0
            value = value << 8 | UInt128(byte)
        }
        return value
    }

    @usableFromInline
    static func block(_ value: UInt128) -> NIST.FIPS.`197`.Block {
        var bytes = [UInt8](repeating: 0, count: 16)
        for index in 0..<16 {
            bytes[index] = UInt8(truncatingIfNeeded: value >> UInt128(8 * (15 - index)))
        }
        return NIST.FIPS.`197`.Block(bytes)
    }

    @usableFromInline
    static func multiply(_ left: UInt128, _ right: UInt128) -> UInt128 {
        var product: UInt128 = 0
        var multiple = right
        for bit in 0..<128 {
            let set = (left >> UInt128(127 - bit)) & 1
            product ^= multiple & (0 &- set)
            let low = multiple & 1
            multiple = (multiple >> 1) ^ (reduction & (0 &- low))
        }
        return product
    }

    @usableFromInline
    static func increment(_ counter: UInt128) -> UInt128 {
        let high = counter & ~UInt128(UInt32.max)
        let low = UInt32(truncatingIfNeeded: counter) &+ 1
        return high | UInt128(low)
    }

    func hash(_ bytes: [UInt8], into state: inout UInt128) {
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            state = Self.multiply(state ^ Self.element(bytes, at: offset), subkey)
        }
    }

    func preCounter(_ initializationVector: [UInt8]) throws(NIST.SP.`800`.`38D`.Error) -> UInt128 {
        guard !initializationVector.isEmpty else { throw .initializationVector }
        guard initializationVector.count != 12 else {
            return Self.element(initializationVector, at: 0) | 1
        }
        var state: UInt128 = 0
        hash(initializationVector, into: &state)
        state = Self.multiply(state ^ (UInt128(initializationVector.count) &* 8), subkey)
        return state
    }

    func counterMode(_ input: [UInt8], from initial: UInt128) -> [UInt8] {
        var output = input
        var counter = initial
        for offset in stride(from: 0, to: input.count, by: 16) {
            var stream = Self.block(counter)
            key.encrypt(&stream)
            let bytes = stream.bytes
            for index in offset..<min(offset + 16, input.count) {
                output[index] ^= bytes[index - offset]
            }
            counter = Self.increment(counter)
        }
        return output
    }

    func tag(ciphertext: [UInt8], data: [UInt8], counter: UInt128) -> [UInt8] {
        var state: UInt128 = 0
        hash(data, into: &state)
        hash(ciphertext, into: &state)
        let lengths = UInt128(UInt64(data.count) &* 8) << 64 | UInt128(UInt64(ciphertext.count) &* 8)
        state = Self.multiply(state ^ lengths, subkey)
        var mask = Self.block(counter)
        key.encrypt(&mask)
        return Self.block(Self.element(mask.bytes, at: 0) ^ state).bytes
    }
}
