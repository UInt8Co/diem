# ``DiemProfileHosting``

Host signed Diem profiles and first-come name claims under one domain.

## Overview

A host assigns `<label>.<domain>` to the first identity that publishes a valid signed
profile listing it. It implements the server side of the contract that
`DiemProfileHostingClient` documents and shares that module's problem codes, proof
header grammar and proof-of-work puzzle, so both sides agree on every byte.

The module is built only with the package trait `ProfileHostingServer`; without it the
module is empty and `diem-profile-hosting` only reports how to build it. The trait keeps
Hummingbird, Fluent and SwiftNIO out of the dependency graph of applications that use
`Diem` or `DiemProfileHostingClient`:

```swift
.package(url: "https://github.com/UInt8Co/diem.git", revision: "<commit>",
  traits: ["ProfileHostingServer"])
```

### Serving

``DiemProfileHosting`` owns one SQLite database. Mount its
``DiemProfileHosting/middleware()`` outermost in a Hummingbird router: it answers every
request for the hosting domain or a name below it and passes all other hosts on. The
apex serves only the policy and name status; deeper names are not found. Alternatively,
``DiemProfileHosting/run(host:port:logger:)`` serves the module alone and drains requests
on SIGTERM or SIGINT before closing the database. Either way, the owner calls
``DiemProfileHosting/shutdown()`` once requests have drained.

The standalone executable takes the same JSON configuration:

```sh
swift build --traits ProfileHostingServer --product diem-profile-hosting
diem-profile-hosting --config hosting.json --host 127.0.0.1 --port 8080 --data-dir /var/lib/diem
```

Run it behind a TLS-terminating proxy that forwards the apex and wildcard hosts with
their `Host` header. `{"domain":"id.example"}` is a complete configuration.

### Configuration

``DiemProfileHostingConfiguration`` decodes the host's own JSON and refuses unknown keys.
Only `domain` is required; the type lists the limits, label pattern, expiry grace,
maximum profile lifetime (`maxProfileLifetime`, 180 days by default) and proof-of-work
curve with their defaults. A relative `database` path resolves against the data directory.

Every hosted name serves its profile at ``DiemProfileHosting/profilePath``. Applications
whose readers fetch another well-known path pass it in `profileAliases` (or
`--profile-alias`); the alias serves and accepts the same resource.

### Claims

A `PUT` of the profile to any hosted name it lists decodes the profile and runs cheap
pre-verification checks first: validity windows, `maxProfileLifetime`, host and label
rules, claim limits, stored revision and generation floors, name conflicts, proof of work
and hourly update limits. Exact retries of a currently valid stored profile return without
re-verifying signatures. Otherwise signature verification runs off-actor with bounded
concurrency, and the host then re-checks everything, claims every listed name under the
domain and stores the profile in one atomic transaction. A request that cannot claim every
name stores nothing. Each later revision replaces the identity's set of names, so a name
it drops is released at once; revisions must increase and device generations must not
decrease. A stored profile whose bytes this Diem cannot decode, such as one another Diem
version wrote, sets no such floor: any verified profile of the same identity replaces it.
A claim lapses only once the holder's profile has been expired for longer than
the grace period. New names need a proof of work whose difficulty rises as labels get
shorter; names already held need none. Updates per identity are limited over a rolling
hour.

### Transfers on identity succession

The policy lists `"succession": true`. A `PUT` of a `Diem/hosting-succession` body
(`HostingSuccession` in `DiemProfileHostingClient`, at most the CBOR byte limit) to
`https://<label>.<domain>/.well-known/diem/hosting/succession`, with the proof header of a
profile `PUT`, publishes the successor's profile and moves the predecessor's names to it.
The route exists only on child names; it answers `PUT` and `OPTIONS`.

The host accepts when the succession verifies and its successor is the profile's
identity key, the profile passes every check of an ordinary publication (except that it
need not list the request's name), the predecessor holds the request's name with a live
profile, and every listed name is held by the predecessor or the successor or is free;
only free names need a proof, and the successor's claim limit applies. The hourly update
limit counts the predecessor's and the successor's updates together, and the transfer
carries the predecessor's updates of the past hour to the successor, so a chain of
successions shares one identity's limit. It runs the cheap checks first, verifies both
signatures off-actor within the same bounded concurrency, then re-checks everything in one
transaction that deletes the predecessor's claims, profile and update rows, records the
succession and stores the successor's profile, claims and inherited updates. A name is never unclaimed in between, and names the profile does not list are
released. A failed transfer changes nothing.

Recorded successions are final and are never purged: every later publication or transfer
by a recorded predecessor is refused, while repeating the identical transfer returns the
same receipt. The new refusals are `invalid-succession` (422: an undecodable or
unverifiable body, a legacy successor, or no live predecessor profile at the request's
name), `succession-closed` (403), `identity-succeeded` (409) and `legacy-algorithm` (422).

### The legacy cutoff

From `LegacyCutoff.time` the host refuses a transfer whose predecessor's key is legacy
(`succession-closed`), and any publication or transfer whose identity key or signing
device key is legacy (`legacy-algorithm`). Stored legacy profiles are still served. The
host's clock decides, as it does for validity windows.

### Apex hosts

A host that publishes its own domain's identity elsewhere can reuse
``HostingResponses``, `HostingProblem/response()` and
``HostingProofHeader/validateForApex(_:)`` to answer in the same wire format.
``HostingResponses`` also carries the succession refusals and
``HostingResponses/requireCurrentAlgorithms(_:at:)`` for hosts that serve their own apex.

## Topics

### Hosting

- ``DiemProfileHosting``
- ``ProfileHostingMiddleware``
- ``DiemProfileHostingConfiguration``
- ``ConfigurationError``

### Apex hosts

- ``HostingResponses``
- ``HostingProofHeader``
