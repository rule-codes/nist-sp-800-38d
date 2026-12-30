import Cardinal
import NIST_SP_800_38D
import Testing

@Suite
struct `NIST.SP.800-38D ACVP Tests` {

    static func check(_ sample: ACVP.Sample) throws {
        let gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(hex(sample.key)))
        let initializationVector = hex(sample.initializationVector)
        let associated = hex(sample.associated)
        if sample.isEncryption {
            let sealed = try gcm.encrypt(hex(sample.plaintext), initializationVector: initializationVector, authenticating: associated)
            #expect(sealed.ciphertext == hex(sample.ciphertext))
            #expect(Array(sealed.tag.prefix(sample.tagLength)) == hex(sample.tag))
            return
        }
        let sealed = NIST.SP.`800`.`38D`.Sealed(ciphertext: hex(sample.ciphertext), tag: hex(sample.tag))
        func opened() throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
            try gcm.decrypt(sealed, initializationVector: initializationVector, authenticating: associated, tagLength: Cardinal(UInt(sample.tagLength)))
        }
        if sample.isAuthentic {
            #expect(try opened() == hex(sample.plaintext))
        } else {
            #expect(throws: NIST.SP.`800`.`38D`.Error.authentication) { try opened() }
        }
    }

    @Test
    func `the sample files hold every case`() {
        #expect(ACVP.GCM.samples.count == 60)
        #expect(ACVP.GMAC.samples.count == 60)
    }

    @Test(arguments: ACVP.GCM.samples)
    func `AES-GCM gives the result NIST states`(sample: ACVP.Sample) throws {
        try Self.check(sample)
    }

    @Test(arguments: ACVP.GMAC.samples)
    func `AES-GMAC gives the result NIST states`(sample: ACVP.Sample) throws {
        try Self.check(sample)
    }
}
