#if ProfileHostingServer
import Diem
import DiemTesting

typealias TestIdentity = BasicIdentity<ProfileRecord>

/// One day before the legacy cutoff, so Ed25519 fixtures still publish.
let legacyFixtureTime = LegacyCutoff.time - 86_400
#endif
