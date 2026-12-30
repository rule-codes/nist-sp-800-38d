import Byte
import Cardinal
import Foundation
import NIST_FIPS_197
import NIST_SP_800_38D
import Test_Differential
import Testing

@Suite
struct `NIST.SP.800-38D Differential Tests` {
    static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

    static let seed =
        ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
        ?? .random(in: .min ... .max)

    static func bytes(_ input: [Byte], from start: Int, count: Int) -> [UInt8] {
        guard !input.isEmpty else { return [UInt8](repeating: 0, count: count) }
        return (start..<start + count).map { input[$0 % input.count].bitPattern &+ UInt8(truncatingIfNeeded: $0 / input.count &* 167) }
    }

    struct Case {
        var key: [UInt8]
        var vector: [UInt8]
        var associated: [UInt8]
        var plaintext: [UInt8]
        var tagLength: Int
        var changed: Int

        init(_ input: [Byte], key length: Int) {
            let choices = bytes(input, from: 0, count: 8)
            let vectorLength = choices[0] % 4 == 0 ? 1 + Int(choices[1] % 64) : 12
            key = bytes(input, from: 8, count: length)
            vector = bytes(input, from: 8 + length, count: vectorLength)
            let start = 8 + length + vectorLength
            let rest = max(0, input.count - start)
            let split = Int(choices[2]) % (rest + 1)
            associated = bytes(input, from: start, count: split)
            plaintext = bytes(input, from: start + split, count: rest - split)
            tagLength = choices[3] % 2 == 0 ? 16 : NIST.SP.`800`.`38D`.GCM.tagLengths[Int(choices[4]) % NIST.SP.`800`.`38D`.GCM.tagLengths.count]
            changed = Int(choices[5]) << 8 | Int(choices[6])
        }

        func tampered(_ sealed: [UInt8]) -> (sealed: [UInt8], associated: [UInt8]) {
            var whole = sealed + associated
            whole[changed % whole.count] ^= 1 << UInt8(changed % 8)
            return (Array(whole.prefix(sealed.count)), Array(whole.dropFirst(sealed.count)))
        }
    }

    static func mine(_ input: [Byte], key length: Int) -> [Byte] {
        let example = Case(input, key: length)
        do throws(NIST.FIPS.`197`.Error) {
            let cipher = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(example.key))
            do throws(NIST.SP.`800`.`38D`.Error) {
                let sealed = try cipher.encrypt(example.plaintext, initializationVector: example.vector, authenticating: example.associated)
                let tag = Array(sealed.tag.prefix(example.tagLength))
                let opened = try cipher.decrypt(
                    .init(ciphertext: sealed.ciphertext, tag: tag),
                    initializationVector: example.vector,
                    authenticating: example.associated,
                    tagLength: Cardinal(UInt(example.tagLength))
                )
                let other = example.tampered(sealed.ciphertext + tag)
                var accepted: UInt8 = 1
                do throws(NIST.SP.`800`.`38D`.Error) {
                    _ = try cipher.decrypt(
                        .init(
                            ciphertext: Array(other.sealed.dropLast(example.tagLength)),
                            tag: Array(other.sealed.suffix(example.tagLength))
                        ),
                        initializationVector: example.vector,
                        authenticating: other.associated,
                        tagLength: Cardinal(UInt(example.tagLength))
                    )
                } catch {
                    accepted = 0
                }
                return (sealed.ciphertext + tag + opened + [accepted]).map { Byte(bitPattern: $0) }
            } catch {
                return []
            }
        } catch {
            return []
        }
    }

    static func reference(
        _ input: [Byte],
        key length: Int,
        with cipher: Test::Test.Differential.Libcrypto.Cipher
    ) throws(Test::Test.Differential.Libcrypto.Error) -> [Byte] {
        let example = Case(input, key: length)
        let key = example.key.map { Byte(bitPattern: $0) }
        let vector = example.vector.map { Byte(bitPattern: $0) }
        let associated = example.associated.map { Byte(bitPattern: $0) }
        let plaintext = example.plaintext.map { Byte(bitPattern: $0) }
        let sealed = try cipher.seal(plaintext, key: key, nonce: vector, associated: associated)
        let tag = Array(sealed.tag.prefix(example.tagLength))
        let opened = try cipher.open(sealed.text, tag: tag, key: key, nonce: vector, associated: associated) ?? []
        let other = example.tampered((sealed.text + tag).map(\.bitPattern))
        let changed = other.sealed.map { Byte(bitPattern: $0) }
        let accepted = try cipher.open(
            Array(changed.dropLast(example.tagLength)),
            tag: Array(changed.suffix(example.tagLength)),
            key: key,
            nonce: vector,
            associated: other.associated.map { Byte(bitPattern: $0) }
        )
        return sealed.text + tag + opened + [Byte(bitPattern: accepted == nil ? 0 : 1)]
    }

    static func compare(_ name: Test::Test.Differential.Libcrypto.Cipher.Name, key length: Int) throws {
        let cipher = try Test::Test.Differential.Libcrypto.Cipher(name)
        print("\(name): \(count) inputs, seed \(seed)")
        try Test::Test.Differential.check(Test::Test.Property(count: Cardinal(count), seed: seed), block: 16, { mine($0, key: length) }) {
            (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            try reference(input, key: length, with: cipher)
        }
    }

    @Test
    func `AES-128-GCM is libcrypto's and refuses a changed byte`() throws {
        try Self.compare(.aes128GCM, key: 16)
    }

    @Test
    func `AES-192-GCM is libcrypto's and refuses a changed byte`() throws {
        try Self.compare(.aes192GCM, key: 24)
    }

    @Test
    func `AES-256-GCM is libcrypto's and refuses a changed byte`() throws {
        try Self.compare(.aes256GCM, key: 32)
    }
}
