import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    struct Sample: Sendable, CustomTestStringConvertible {
        let id: Int
        let isEncryption: Bool
        let isAuthentic: Bool
        let tagLength: Int
        let key: String
        let initializationVector: String
        let associated: String
        let plaintext: String
        let ciphertext: String
        let tag: String

        var testDescription: String { "\(id): \(isEncryption ? "encrypt" : "decrypt")" }
    }
}
