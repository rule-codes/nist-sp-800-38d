public import NIST_SP_800

extension NIST.SP.`800`.`38D` {
    public enum Error: Swift.Error, Equatable {
        case initializationVector
        case textLength(Int)
        case tagLength(Int)
        case capacity(Int)
        case authentication
    }
}

extension NIST.SP.`800`.`38D`.Error: Swift.Hashable {}
