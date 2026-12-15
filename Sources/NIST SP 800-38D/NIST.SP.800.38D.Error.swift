public import NIST

extension NIST.SP.`800`.`38D` {
    public enum Error: Swift.Error, Equatable, Sendable {
        case initializationVector
        case textLength(Int)
        case tagLength(Int)
        case authentication
    }
}
