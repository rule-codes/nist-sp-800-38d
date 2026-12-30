import Cardinal
import Testing

@testable import NIST_SP_800_38D

extension NIST.SP.`800`.`38D`.GCM {
    @Suite
    struct Test {

        struct Vector: Sendable, CustomTestStringConvertible {
            let name: String
            let key: String
            let initializationVector: String
            let plaintext: String
            let data: String
            let ciphertext: String
            let tag: String

            var testDescription: String { name }
        }

        static let key128 = "feffe9928665731c6d6a8f9467308308"
        static let key256 = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
        static let plaintext =
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        static let shortPlaintext = String(plaintext.dropLast(8))
        static let data = "feedfacedeadbeeffeedfacedeadbeefabaddad2"

        static let vectors: [Vector] = [
            Vector(
                name: "AES-128, test case 1",
                key: String(repeating: "0", count: 32),
                initializationVector: String(repeating: "0", count: 24),
                plaintext: "",
                data: "",
                ciphertext: "",
                tag: "58e2fccefa7e3061367f1d57a4e7455a"
            ),
            Vector(
                name: "AES-128, test case 2",
                key: String(repeating: "0", count: 32),
                initializationVector: String(repeating: "0", count: 24),
                plaintext: String(repeating: "0", count: 32),
                data: "",
                ciphertext: "0388dace60b6a392f328c2b971b2fe78",
                tag: "ab6e47d42cec13bdf53a67b21257bddf"
            ),
            Vector(
                name: "AES-128, test case 3",
                key: key128,
                initializationVector: "cafebabefacedbaddecaf888",
                plaintext: plaintext,
                data: "",
                ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                    + "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
                tag: "4d5c2af327cd64a62cf35abd2ba6fab4"
            ),
            Vector(
                name: "AES-128, test case 4",
                key: key128,
                initializationVector: "cafebabefacedbaddecaf888",
                plaintext: shortPlaintext,
                data: data,
                ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                    + "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                tag: "5bc94fbc3221a5db94fae95ae7121a47"
            ),
            Vector(
                name: "AES-128, test case 5, 64-bit initialization vector",
                key: key128,
                initializationVector: "cafebabefacedbad",
                plaintext: shortPlaintext,
                data: data,
                ciphertext: "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
                    + "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
                tag: "3612d2e79e3b0785561be14aaca2fccb"
            ),
            Vector(
                name: "AES-128, test case 6, 480-bit initialization vector",
                key: key128,
                initializationVector: "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
                    + "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
                plaintext: shortPlaintext,
                data: data,
                ciphertext: "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
                    + "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
                tag: "619cc5aefffe0bfa462af43c1699d050"
            ),
            Vector(
                name: "AES-256, test case 13",
                key: String(repeating: "0", count: 64),
                initializationVector: String(repeating: "0", count: 24),
                plaintext: "",
                data: "",
                ciphertext: "",
                tag: "530f8afbc74536b9a963b4f1c4cb738b"
            ),
            Vector(
                name: "AES-256, test case 14",
                key: String(repeating: "0", count: 64),
                initializationVector: String(repeating: "0", count: 24),
                plaintext: String(repeating: "0", count: 32),
                data: "",
                ciphertext: "cea7403d4d606b6e074ec5d3baf39d18",
                tag: "d0d1c8a799996bf0265b98b5d48ab919"
            ),
            Vector(
                name: "AES-256, test case 15",
                key: key256,
                initializationVector: "cafebabefacedbaddecaf888",
                plaintext: plaintext,
                data: "",
                ciphertext: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                    + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
                tag: "b094dac5d93471bdec1a502270e3cc6c"
            ),
            Vector(
                name: "AES-256, test case 16",
                key: key256,
                initializationVector: "cafebabefacedbaddecaf888",
                plaintext: shortPlaintext,
                data: data,
                ciphertext: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                    + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                tag: "76fc6ece0f4e1768cddf8853bb2d551b"
            ),
        ]

        @Test(arguments: vectors)
        func `authenticated encryption gives the known ciphertext and tag`(_ vector: Vector) throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(vector.key)))
            let sealed = try gcm.encrypt(
                hex(vector.plaintext),
                initializationVector: hex(vector.initializationVector),
                authenticating: hex(vector.data)
            )
            #expect(sealed.ciphertext == hex(vector.ciphertext))
            #expect(sealed.tag == hex(vector.tag))
        }

        @Test(arguments: vectors)
        func `authenticated decryption gives the known plaintext`(_ vector: Vector) throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(vector.key)))
            let sealed = NIST.SP.`800`.`38D`.Sealed(ciphertext: hex(vector.ciphertext), tag: hex(vector.tag))
            let plaintext = try gcm.decrypt(
                sealed,
                initializationVector: hex(vector.initializationVector),
                authenticating: hex(vector.data)
            )
            #expect(plaintext == hex(vector.plaintext))
            let truncated = NIST.SP.`800`.`38D`.Sealed(ciphertext: sealed.ciphertext, tag: Array(sealed.tag.prefix(12)))
            #expect(
                try gcm.decrypt(
                    truncated,
                    initializationVector: hex(vector.initializationVector),
                    authenticating: hex(vector.data),
                    tagLength: 12
                ) == hex(vector.plaintext)
            )
        }

        @Test
        func `a changed tag, ciphertext or associated data fails authentication`() throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
            let initializationVector = hex("cafebabefacedbaddecaf888")
            let sealed = try gcm.encrypt(
                hex(Self.shortPlaintext),
                initializationVector: initializationVector,
                authenticating: hex(Self.data)
            )
            var tag = sealed.tag
            tag[15] ^= 1
            #expect(throws: NIST.SP.`800`.`38D`.Error.authentication) {
                try gcm.decrypt(
                    NIST.SP.`800`.`38D`.Sealed(ciphertext: sealed.ciphertext, tag: tag),
                    initializationVector: initializationVector,
                    authenticating: hex(Self.data)
                )
            }
            var ciphertext = sealed.ciphertext
            ciphertext[0] ^= 1
            #expect(throws: NIST.SP.`800`.`38D`.Error.authentication) {
                try gcm.decrypt(
                    NIST.SP.`800`.`38D`.Sealed(ciphertext: ciphertext, tag: sealed.tag),
                    initializationVector: initializationVector,
                    authenticating: hex(Self.data)
                )
            }
            #expect(throws: NIST.SP.`800`.`38D`.Error.authentication) {
                try gcm.decrypt(sealed, initializationVector: initializationVector, authenticating: [])
            }
        }

        @Test
        func `an empty initialization vector or a tag of another length is refused`() throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
            #expect(throws: NIST.SP.`800`.`38D`.Error.initializationVector) {
                try gcm.encrypt([1, 2, 3], initializationVector: [])
            }
            let sealed = NIST.SP.`800`.`38D`.Sealed(ciphertext: [], tag: [UInt8](repeating: 0, count: 11))
            #expect(throws: NIST.SP.`800`.`38D`.Error.tagLength(11)) {
                try gcm.decrypt(sealed, initializationVector: hex("cafebabefacedbaddecaf888"))
            }
        }

        static func random(_ count: Int) -> [UInt8] {
            var generator = SystemRandomNumberGenerator()
            return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        }

        static func seal(
            _ gcm: NIST.SP.`800`.`38D`.GCM,
            _ plaintext: [UInt8],
            initializationVector: [UInt8],
            data: [UInt8]
        ) throws -> [UInt8] {
            try [UInt8](capacity: plaintext.count + 16) {
                (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
                try gcm.seal(plaintext.span, initializationVector: initializationVector.span, authenticating: data.span, into: &output)
            }
        }

        @Test(arguments: [16, 32])
        func `sealing and opening into spans equal the array forms`(_ keyLength: Int) throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(Self.random(keyLength)))
            for count in Array(0...70) + [16384] {
                let plaintext = Self.random(count)
                let initializationVector = Self.random(12)
                let data = Self.random(count % 23)
                let sealed = try Self.seal(gcm, plaintext, initializationVector: initializationVector, data: data)
                let expected = try gcm.encrypt(plaintext, initializationVector: initializationVector, authenticating: data)
                #expect(sealed == expected.ciphertext + expected.tag)
                let opened = try [UInt8](capacity: count) {
                    (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
                    try gcm.open(sealed.span, initializationVector: initializationVector.span, authenticating: data.span, into: &output)
                }
                #expect(opened == plaintext)
            }
        }

        @Test
        func `an open that fails leaves the output as it was`() throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(Self.random(16)))
            let initializationVector = Self.random(12)
            var sealed = try Self.seal(gcm, Self.random(100), initializationVector: initializationVector, data: [])
            sealed[50] ^= 1
            var written = -1
            let output = [UInt8](capacity: 200) { (output: inout OutputSpan<UInt8>) in
                output.append(7)
                #expect(throws: NIST.SP.`800`.`38D`.Error.authentication) {
                    try gcm.open(sealed.span, initializationVector: initializationVector.span, authenticating: [UInt8]().span, into: &output)
                }
                written = output.count
            }
            #expect(written == 1)
            #expect(output == [7])
        }

        @Test(arguments: [(0, 0), (0, 15), (1, 16), (100, 115)])
        func `sealing into an output without room for the text and the tag writes nothing`(_ count: Int, _ room: Int) throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
            let (vector, none): ([UInt8], [UInt8]) = ([1], [])
            let plaintext = [UInt8](repeating: 1, count: count)
            let written = [UInt8](capacity: room) { (output: inout OutputSpan<UInt8>) in
                #expect(throws: NIST.SP.`800`.`38D`.Error.capacity(room)) {
                    try gcm.seal(plaintext.span, initializationVector: vector.span, authenticating: none.span, into: &output)
                }
            }
            #expect(written.isEmpty)
        }

        @Test
        func `opening into an output without room for the text writes nothing`() throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
            let (vector, none): ([UInt8], [UInt8]) = ([1], [])
            let sealed = try Self.seal(gcm, [UInt8](repeating: 1, count: 100), initializationVector: vector, data: [])
            let written = [UInt8](capacity: 99) { (output: inout OutputSpan<UInt8>) in
                #expect(throws: NIST.SP.`800`.`38D`.Error.capacity(99)) {
                    try gcm.open(sealed.span, initializationVector: vector.span, authenticating: none.span, into: &output)
                }
            }
            #expect(written.isEmpty)
        }

        @Test
        func `a sealed text shorter than its tag is refused`() throws {
            let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
            let (vector, none): ([UInt8], [UInt8]) = ([1], [])
            let short = [UInt8](repeating: 0, count: 15)
            #expect(throws: NIST.SP.`800`.`38D`.Error.textLength(15)) {
                try [UInt8](capacity: 16) { (output: inout OutputSpan<UInt8>) throws(NIST.SP.`800`.`38D`.Error) in
                    try gcm.open(short.span, initializationVector: vector.span, authenticating: none.span, into: &output)
                }
            }
        }

        #if _pointerBitWidth(_64)
            @Test
            func `a text of 2^36 - 32 bytes is the longest one accepted`() throws {
                #expect(NIST.SP.`800`.`38D`.GCM.maximumTextLength == 68_719_476_704)
                let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
                let (vector, none): ([UInt8], [UInt8]) = ([1], [])
                let tag = [UInt8](repeating: 0, count: 16)
                let maximum = NIST.SP.`800`.`38D`.GCM.maximumTextLength
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 1) { buffer in
                    for (count, expected) in [
                        (maximum, NIST.SP.`800`.`38D`.Error.capacity(0)), (maximum + 1, .textLength(maximum + 1)),
                    ] {
                        let text = unsafe Span(_unsafeStart: UnsafePointer(buffer.baseAddress!), count: count)
                        var output = OutputSpan<UInt8>()
                        #expect(throws: expected) {
                            try gcm.encrypt(text, initializationVector: vector.span, authenticating: none.span, into: &output)
                        }
                        #expect(throws: expected) {
                            try gcm.open(
                                text,
                                tag: tag.span,
                                initializationVector: vector.span,
                                authenticating: none.span,
                                into: &output
                            )
                        }
                    }
                }
            }
        #endif

        @Test(arguments: [0, 1, 15, 16, 17, 511, 512, 513, 1040])
        func `encryption and the tag follow section 7.1 block by block`(_ count: Int) throws {
            let key = try NIST.FIPS.`197`.Key(hex(Self.key128))
            let plaintext = (0..<count).map { UInt8(truncatingIfNeeded: 31 &* $0 &+ 7) }
            let data = (0..<(count % 37)).map { UInt8($0) }
            func block(_ bytes: some Swift.Sequence<UInt8>) -> UInt128 {
                let bytes = Array(bytes)
                return (bytes + [UInt8](repeating: 0, count: 16 - bytes.count)).reduce(0) { $0 << 8 | UInt128($1) }
            }
            func encrypted(_ block: UInt128) throws -> [UInt8] {
                try key.encrypt((0..<16).map { UInt8(truncatingIfNeeded: block >> UInt128(120 - 8 * $0)) })
            }
            let subkey = block(try encrypted(0))
            let counter = (block(hex("cafebabefacedbaddecaf888")) | 0xFFFF_FFFF) - 0xFFFF_FFFE
            var ciphertext: [UInt8] = []
            for start in stride(from: 0, to: count, by: 16) {
                let stream = try encrypted(counter + 1 + UInt128(start / 16))
                ciphertext += zip(plaintext[start...], stream).map { $0 ^ $1 }
            }
            var state: UInt128 = 0
            for text in [data, ciphertext] {
                for start in stride(from: 0, to: text.count, by: 16) {
                    state = Self.reference(state ^ block(text[start...].prefix(16)), subkey)
                }
            }
            state = Self.reference(state ^ (UInt128(8 * data.count) << 64 | UInt128(8 * count)), subkey)
            let sealed = try NIST.SP.`800`.`38D`.GCM(key: key).encrypt(
                plaintext,
                initializationVector: hex("cafebabefacedbaddecaf888"),
                authenticating: data
            )
            #expect(sealed.ciphertext == ciphertext)
            #expect(block(sealed.tag) == state ^ block(try encrypted(counter)))
        }

        static func reference(_ left: UInt128, _ right: UInt128) -> UInt128 {
            var product: UInt128 = 0
            var multiple = right
            for bit in 0..<128 {
                if (left >> UInt128(127 - bit)) & 1 == 1 {
                    product ^= multiple
                }
                multiple = multiple & 1 == 1 ? (multiple >> 1) ^ (0xe1 << 120) : multiple >> 1
            }
            return product
        }

        @Test
        func `the multiplication of GHASH equals the bit-by-bit one of section 6.3`() {
            var generator = SystemRandomNumberGenerator()
            var values: [UInt128] = [0, 1, .max, 1 << 127, 0xe1 << 120]
            for _ in 0..<200 {
                values.append(UInt128.random(in: .min ... .max, using: &generator))
            }
            for left in values {
                let right = UInt128.random(in: .min ... .max, using: &generator)
                #expect(NIST.SP.`800`.`38D`.GCM.multiply(left, right) == Self.reference(left, right))
                #expect(NIST.SP.`800`.`38D`.GCM.multiply(left, left) == Self.reference(left, left))
            }
        }
    }
}

extension NIST.SP.`800`.`38D`.GCM.Test {
    static func check(_ test: Wycheproof.Test) throws {
        let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(test.key)))
        let sealed = NIST.SP.`800`.`38D`.Sealed(ciphertext: hex(test.ciphertext), tag: hex(test.tag))
        let initializationVector = hex(test.initializationVector)
        let data = hex(test.associated)
        if test.result == .valid {
            #expect(try gcm.decrypt(sealed, initializationVector: initializationVector, authenticating: data) == hex(test.message))
            let produced = try gcm.encrypt(hex(test.message), initializationVector: initializationVector, authenticating: data)
            #expect(produced == sealed)
        } else {
            #expect(throws: NIST.SP.`800`.`38D`.Error.self) {
                try gcm.decrypt(sealed, initializationVector: initializationVector, authenticating: data)
            }
        }
    }

    @Test(arguments: Wycheproof.gcm)
    func `Wycheproof AES-GCM vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test)
    }

    @Test(arguments: Wycheproof.gmac)
    func `Wycheproof AES-GMAC vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test)
    }

    @Test
    func `a tag cut short is refused unless that length was asked for`() throws {
        let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(Self.key128)))
        let initializationVector = hex("cafebabefacedbaddecaf888")
        let sealed = try gcm.encrypt([1, 2, 3], initializationVector: initializationVector)
        let short = NIST.SP.`800`.`38D`.Sealed(ciphertext: sealed.ciphertext, tag: Array(sealed.tag.prefix(4)))
        #expect(throws: NIST.SP.`800`.`38D`.Error.tagLength(4)) {
            try gcm.decrypt(short, initializationVector: initializationVector)
        }
        #expect(try gcm.decrypt(short, initializationVector: initializationVector, tagLength: 4) == [1, 2, 3])
    }
}
