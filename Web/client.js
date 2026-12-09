// Diem's JavaScript API over a runtime's BridgeJS exports. An application's runtime spreads
// this object into its own client and adds its operations.
import {deviceKeys, verify} from './crypto-support.js';
import {bytes} from './bytes.js';
import {seeds} from './seeds.js';
import {hosting} from './hosting.js';
import {deviceLink} from './device-links.js';

/**
 * Diem's LegacyCutoff.time (2027-01-01T00:00:00Z) in Unix seconds: from then on applications
 * refuse fresh proofs, authorities and successions from Ed25519 and P-256 keys. Protocol,
 * not configuration; Diem's web runtime enforces no time rule itself.
 */
export const legacyCutoff = 1_798_761_600;

/**
 * `exports` must include DiemWeb's `@JS` functions; `wasmURL` is reloaded by link realms.
 * `deviceLinkProtocol` calls the runtime's own device-link exports (see
 * device-link-protocol.js) and `deviceLinkWorker` replaces the link worker's URL.
 */
export function diemClient(exports, wasmURL, {deviceLinkProtocol, deviceLinkWorker}) {
  return {
    legacyCutoff,
    seeds: seeds(exports),
    deviceKeys,
    verify,
    async verifyIdentitySuccession(encoding, crypto) {
      if(typeof crypto?.verify !== 'function') throw new TypeError('Invalid identity succession verification request');
      const info = await exports.verifyIdentitySuccession(bytes(encoding, 'identity succession', 16_384), crypto);
      return {...info, predecessorKey: new Uint8Array(info.predecessorKey), successorKey: new Uint8Array(info.successorKey)};
    },
    hosting: hosting(exports),
    deviceLink: deviceLink(exports, wasmURL, deviceLinkProtocol, deviceLinkWorker)
  };
}
