# nist-sp-800-38d

An independent implementation of NIST SP 800-38D. Not affiliated with, endorsed by or certified by NIST.

GCM, NIST SP 800-38D

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of ACVP and Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/nist-sp-800-38d", branch: "main")`
- `.product(name: "NIST SP 800-38D", package: "nist-sp-800-38d")`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `NIST SP 800-38D` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### NIST_SP_800_38D

- `NIST.SP.800.38D` (enum)
- `NIST.SP.800.38D.Error` (enum)
- `NIST.SP.800.38D.GCM` (struct)
- `NIST.SP.800.38D.Sealed` (struct)

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).
