# ``DiemTesting``

Test doubles for Diem and its applications: a clock you control and an in-memory profile host.

## Overview

``TestBackend`` is `SwiftCryptoBackend` with a clock that starts at
``TestBackend/start`` (1,800,000,000) and moves only when a test calls
``TestBackend/advance(by:)``, so validity periods and expiry are deterministic.

``FakeProfileHost`` is a `HostingHTTPClient` that answers as a profile host at
`id.example` would, with child names and the apex. Its wire handling is written
independently of `DiemProfileHostingClient`, so tests exercise the documented wire format.
It also accepts name transfers on identity succession, with finality for recorded
predecessors and the legacy cutoff, by the clock a test passes to
``FakeProfileHost/init(clock:)`` (by default ``FakeProfileHost/start``, a day before the
cutoff). `configure(succession: false)` makes it an older host without transfers.

The module uses Foundation and Swift Crypto. It is for tests only and is not Embedded.

## Topics

- ``TestBackend``
- ``FakeProfileHost``
