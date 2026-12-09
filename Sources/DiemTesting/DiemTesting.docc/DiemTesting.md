# ``DiemTesting``

Test doubles for Diem and its applications: a clock you control and an in-memory profile host.

## Overview

``TestBackend`` is `SwiftCryptoBackend` with a clock that starts at
``TestBackend/start`` (1,800,000,000) and moves only when a test calls
``TestBackend/advance(by:)``, so validity periods and expiry are deterministic.

``FakeProfileHost`` is a `HostingHTTPClient` that answers as a profile host at
`id.example` would, with child names and the apex. Its wire handling is written
independently of `DiemProfileHostingClient`, so tests exercise the documented wire format.
It verifies every published or transferred profile's certificates and signature (at the
profile's own validity start, so a test's identities need not share the host's clock). It also
accepts name transfers on identity succession at child names (the apex answers none, as on
the standalone server), with finality for recorded predecessors and the legacy cutoff, by the clock a test passes to
``FakeProfileHost/init(clock:)`` (by default ``FakeProfileHost/start``, a day before the
cutoff). `configure(succession: false)` makes it an older host without transfers.

Backends seal to no legacy recipient, but records sealed to one must still open:
``LegacySealing`` builds such records for tests, as Diem sealed them before.

The module uses Foundation and Swift Crypto. It is for tests only and is not Embedded.

## Topics

- ``TestBackend``
- ``FakeProfileHost``
- ``LegacySealing``
