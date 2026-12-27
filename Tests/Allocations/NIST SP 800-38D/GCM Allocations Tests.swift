#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import NIST_SP_800_38D
    import Testing

    extension Allocations {
        static let gcm: NIST.SP.`800`.`38D`.GCM = {
            do throws(NIST.FIPS.`197`.Error) {
                return NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(Array(0..<16)))
            } catch {
                preconditionFailure("a key of 16 bytes is valid")
            }
        }()

        static let initializationVector: [UInt8] = Array(0..<12)

        static let plaintext: [UInt8] = Array(0..<100)

        @Test
        func `GCM.encrypt(_:initializationVector:authenticating:) returns two arrays`() {
            Self.record("NIST.SP.`800`.`38D`.GCM.encrypt(_:initializationVector:authenticating:)", expected: 2) {
                do throws(NIST.SP.`800`.`38D`.Error) {
                    Benchmark.consume(try Self.gcm.encrypt(Self.plaintext, initializationVector: Self.initializationVector))
                } catch {
                    preconditionFailure("the initialization vector is not empty")
                }
            }
        }

        @Test
        func `GCM.seal(_:initializationVector:authenticating:into:) makes no allocation`() {
            let sealed = [UInt8](capacity: 116) { (output: inout OutputSpan<UInt8>) in
                Self.record("NIST.SP.`800`.`38D`.GCM.seal(_:initializationVector:authenticating:into:)", expected: 0) {
                    output.removeAll()
                    do throws(NIST.SP.`800`.`38D`.Error) {
                        try Self.gcm.seal(
                            Self.plaintext.span,
                            initializationVector: Self.initializationVector.span,
                            authenticating: Self.initializationVector.span,
                            into: &output
                        )
                    } catch {
                        preconditionFailure("the output has room for the text and the tag")
                    }
                }
            }
            Benchmark.consume(sealed)
        }

        @Test
        func `GCM.open(_:initializationVector:authenticating:into:) makes no allocation`() throws {
            let box = try Self.gcm.encrypt(Self.plaintext, initializationVector: Self.initializationVector)
            let sealed = box.ciphertext + box.tag
            let opened = [UInt8](capacity: 100) { (output: inout OutputSpan<UInt8>) in
                Self.record("NIST.SP.`800`.`38D`.GCM.open(_:initializationVector:authenticating:into:)", expected: 0) {
                    output.removeAll()
                    do throws(NIST.SP.`800`.`38D`.Error) {
                        try Self.gcm.open(
                            sealed.span,
                            initializationVector: Self.initializationVector.span,
                            authenticating: Span(),
                            into: &output
                        )
                    } catch {
                        preconditionFailure("the text was sealed with the same key and initialization vector")
                    }
                }
            }
            Benchmark.consume(opened)
        }
    }
#endif
