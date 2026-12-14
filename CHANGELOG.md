# Change Log
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]
### Added
- sample-32mx-wroom02: a failed request (no connection, no prompt, no reply
  with the right nonce and MAC) is resent up to SEND_TRIES times with the
  same nonce and payload; the server answers it with its stored reply.

### Fixed
- sample-32mx-wroom02: the nonce counter in flash was read as 0 on every boot
  (the compiler folded the read of the "const ... = {0}" page), so after a
  reboot every request was rejected as a replay. All flash-page reads now
  go through flashread().
- sample-32mx-wroom02: wroomc20p1305.c, -barcodeuart.c: a response without
  "key0c20=" no longer makes the receive loop wait forever.

### Changed
- c20p1305.php: Disable debug log from cmp_array().
- c20p1305.php: Disable th self test when included.


## [0.1.0] - 2025-03-26
### Added
- Add comments for license.
- Add samples for PIC32MX and WROOM02 with external EEPROM for nonce.

### Fixed
- README.md: fix sample.


## [0.0.0] - 2025-03-10
### Added
- c20p1305.h c20p1305test.c c20p1305.php: first release.
