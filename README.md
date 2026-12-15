# nist-sp-800-38d

Use this package when you need GCM, the authenticated encryption mode of NIST SP 800-38D, over AES: to encrypt a message and authenticate it with associated data, or to check and decrypt it. Make a `` NIST.SP.`800`.`38D`.GCM `` from a `` NIST.FIPS.`197`.Key `` (from nist-fips-197), then call `encrypt(_:initializationVector:authenticating:)`, which gives a `` NIST.SP.`800`.`38D`.Sealed `` of ciphertext and tag, and `decrypt(_:initializationVector:authenticating:)`, which gives the plaintext back or throws. Without an array for each record, `seal(_:initializationVector:authenticating:into:)` appends the ciphertext and its tag of 16 bytes to an `OutputSpan<UInt8>` the caller gives, and `open(_:initializationVector:authenticating:into:)` checks the tag of 16 bytes at the end of the sealed bytes and only then appends the plaintext. The mode is written here in Swift, with no cryptography library under it.

## Laws

- `encrypt` is GCM-AE and `decrypt` is GCM-AD of section 7. The tests check the GCM test vectors of AES-128 (cases 1 to 6) and AES-256 (cases 13 to 16), among them initialization vectors of 64 and 480 bits.
- The tag is always 16 bytes. A shorter tag is its first bytes: `decrypt` accepts a tag of 4, 8, 12, 13, 14, 15 or 16 bytes (section 5.2.1.2) and checks only those bytes. Any other length throws `tagLength`.
- `decrypt` and `open` give no plaintext unless the tag matches: `open` leaves its output as it was, and a changed ciphertext, tag, initialization vector or associated data throws `authentication`. The tag is compared in constant time.
- An initialization vector of 12 bytes is used directly; any other non-empty length is hashed with GHASH (section 7.1). An empty one throws `initializationVector`. A text longer than `maximumTextLength` (2³² − 2 blocks) throws `textLength`.
- GHASH multiplies in GF(2¹²⁸) by integer multiplications of masked bits, five apart so that no carry reaches a bit that is kept, and the cipher is nist-fips-197's bitsliced one, so the mode runs in time that does not depend on the key or on the data on a processor whose integer multiplication takes constant time. The tests check the multiplication against the bit-by-bit one of section 6.3, and the span and array forms against each other for texts of 0 to 70 bytes and of 16 KiB.
- It never chooses an initialization vector. The caller must never use one twice under the same key.
- This package declares the namespace `NIST.SP` for NIST Special Publications.
