public import NIST_SP_800

extension NIST.SP.`800`.`38D` {
    public struct Sealed: Sendable, Equatable {
        public let ciphertext: [UInt8]
        public let tag: [UInt8]

        public init(ciphertext: [UInt8], tag: [UInt8]) {
            self.ciphertext = ciphertext
            self.tag = tag
        }
    }
}

extension NIST.SP.`800`.`38D`.Sealed: Swift.Hashable {}
