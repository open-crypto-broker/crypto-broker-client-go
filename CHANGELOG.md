# Changelog

The list of commits in this changelog is automatically generated in the release process.
The commits follow the Conventional Commit specification.

## [0.6.2] - 2026-12-17

### 🚀 Features

- Pin internal workflows (#117)
- Pin Taskfile version (#116)
- Support SHAKE output size (#114)
- Updated minimal go version and updated dependencies
- Quantum safe certificate signing

## [0.6.1] - 2026-11-30

### 🚀 Features

- Upgrade packages to go 1.27.4 (#111)

## [0.6.0] - 2026-11-30

### 🚀 Features

- Added support for PEM pk
- Updated code
- Further update
- Changed to pkcs8 priv keys
- [**breaking**] Raw key bytes v2
- Enable KMS in sign certificate (#96)
- Send raw key bytes
- Updated golangci.yml lint config
- [**breaking**] Updated proto reference and adjusted code to it
- Updated minimal go version
- Updated limits
- Add buf CLI tool for code generation (#94)
- Implemented lib code for sign & verify APIs
- Regenerated proto
- Updated go mod version and all dependencies

### 🐛 Bug Fixes

- Adjust Taskfile (#102)
- Updated hash -> hash_data & sign -> sign_certificate

### 🚜 Refactor

- Remove unused encoding type (#402) (#106)

### ⚙️ Miscellaneous Tasks

- *(submodule)* Bump protobuf from `20f6677` to `fa5e431` (#101)
- *(submodule)* Bump protobuf from `8687c38` to `20f6677` (#99)
- *(submodule)* Bump protobuf from `91ce5fc` to `8687c38` (#95)

## [0.5.0] - 2026-08-26

### 🚀 Features

- Used message size limits from proto (#87)
- Upgrade go to version 1.27 (#88)
- Updated proto definition
- Updated deps and minimum go version
- Implemented encrypt and decrypt data funcs, extracted common code to metadata.go
- Added boilerplate code + updated mock
- Updated proto reference and regenerated proto stubs

### 🐛 Bug Fixes

- Update README (#86)

## [0.4.2] - 2026-08-14

### 🚀 Features

- Upgrade go version to 1.26.6 (#83)
- Add dependabot submodule check (#81)

### 🐛 Bug Fixes

- Adjust gitsubmodule path (#82)

## [0.4.1] - 2026-08-03

### 🚀 Features

- Upgrade packages (#80)

## [0.4.0] - 2026-07-24

### 🚀 Features

- Upgrade go version to 1.26.5 (#76)
- Adjusted code to new proto
- [**breaking**] Updated proto reference and regenerated stubs
- Return custom errors in circuit breaker (#72)
- Adjusted code to new proto
- Updated proto reference and regenerated stubs
- [**breaking**] Changed Hash procedure by adding mandatory outputFormat field
- Enable initial connection configuration + add documentation (#67)

### 🐛 Bug Fixes

- Linted code
- Fixed field name
- Fixed naming convention for raw digest bytes
- Limit create-github-app-token permissions (#68)

## [0.3.1] - 2026-06-08

### 🚀 Features

- Update package versions (#65)

## [0.3.0] - 2026-06-08

### 🚀 Features

- Update golang version from 1.26.3 to 1.26.4 (#64)
- Enable users to customize interceptors (#62)
- [**breaking**] Updated proto & adjusted code to it
- Add license check (#60)
- Add circuit breaker interceptor (#57)
- Add dependabot config (#54)

### 🐛 Bug Fixes

- Extract FakeEndpoint and Benchmark endpoints to separate service (#56)
- Removed e2e benchmarks

### 🚜 Refactor

- Adjust workflow files (#58)

## [0.2.1] - 2026-04-20

### 🚀 Features

- Use hash tagged actions, fix lint issues (#46)
- Updated golang dependencies & updated required minimal go version
- Add workflow lint (#47)
- Added golangci-lint support to Taskfile
- Implemented golangci-lint and fixed errors
- Increated unit test coverage

### 🐛 Bug Fixes

- Remove persist credentials from release workflow (#53)
- Adjust permissions for nightly workflow (#51)
- Refactor workflow lint action (#50)

### ⚙️ Miscellaneous Tasks

- Update protobuf submodule to latest commit (#52)

## [0.2.0] - 2026-03-31

### 🚀 Features

- Add nightly security scan (#41)
- Updated all direct & transitive dependencies
- Updated code to include correlationId
- Updated proto reference & regenerated messages
- Update go version to latest
- Removed auto telemetry
- Updated docs adding reference to crlDistributionPoint
- Implement gRPC retry policy and add tests for retry behavior (#34)
- Updated proto reference, implemented fake endpoint
- Fixed minor issues
- Updated protobuf submodule reference
- Switch to explicit tracing
- Updated versions of packages
- Implemented passing OTEL tracing context
- Implement BenchmarkData functionality and add corresponding tests (#31)
- [**breaking**] Removed error from health method and updated code accordingly
- Updated proto and adjusted library + removed OS referencing benchmark
- Add Benchmark functionality and refactor health check methods
- Implement health check functionality for gRPC server (#86)

### 🐛 Bug Fixes

- Correct naming of CrlDistributionPoint to CrlDistributionPoints in SignCertificatePayload (#43)
- Adjust gRPC retry policy backoff settings for improved performance (#38)
- Update default socket path for consistency across platforms (#37)

### 🚜 Refactor

- Adjust Task setup (#30)

### ⚙️ Miscellaneous Tasks

- Update actions to latest versions for Node 24 support (#44)

## [0.1.0] - 2025-12-02

### 🚀 Features

- Adjust workflow files and remove local config files (#24)
- Removed CLI from library (#25)
- Add git-cliff for changelog generation (#20)
- Added benchmarks for exposed library methods (#17)
- Updated CLI code so it can loop commands (#16)
- Added badge pointing at technical doc (#14)
- Architecture dependent support for tools task (#12)
- Provided ability to define subject through flag in test-app
- Added -h flag that displays usage string
- Add formatting and linting in Taskfile as tasks
- Code migration (#1)

### 🐛 Bug Fixes

- Remove additional sign request from test-sign task (#21)
- Updated verifyConnection logic so it do not use client methods (#15)
- Fixed typos in flags description
- Implemented missing PEM support
- Updated test app usage strings
- Adjust naming of deletion task
- Extend Taskfile with additional CI commands and update GitHub workflow file

### 💼 Other

- Updated documentation regarding benchmarks

### 🚜 Refactor

- Adjust sign certificate task for new CSR and CA cert
- Adjust signing command in taskfile to store certificate response (#19)
- Introduced CLI framework and changed sign command from args… (#18)
