# Changelog

## [0.1.0] - Unreleased

Preparation for the first public release of RepoGuard.

### Documentation

- Rewrote the README with beginner installation instructions for macOS, tested on macOS with
  Python 3.12.16, 3.13.18, and 3.14.11, and clearly marked unverified Windows and Linux
  instructions.
- Documented command-line and browser usage, supported GitHub and Hugging Face links, result
  meanings, and incomplete scans.
- Explained reference datasets, manual updates, data freshness, and how missing or damaged data
  affects scan coverage.
- Added privacy, network communication, security, and limitations sections.
- Added attribution for OSV and the advisory sources used by RepoGuard.
- Licensed RepoGuard under the MIT License.

### Current capabilities

- Static inspection of public GitHub repositories and public, ungated Hugging Face models,
  datasets, and Spaces.
- Checks for malware indicators, known vulnerabilities, exposed secrets, and suspicious code and
  permissions.
- Four assessment outcomes: NO KNOWN ISSUES DETECTED, USE CAUTION, HIGH RISK INDICATORS DETECTED,
  and SCAN INCOMPLETE.
- Command-line and local browser interfaces sharing one inspection engine.
- Manually updated local vulnerability reference data for PyPI, npm, and crates.io.
- Separate local reference data for known malicious packages from the OpenSSF dataset for PyPI,
  npm, and crates.io, updated by the same `repoguard update-reference` command.
