// The X-Wing (preferred) and P-256 (fallback) HPKE recipient and seed-restoring
// callbacks of a device-link instance.
import {Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256} from '@hpke/core';
import {ml_kem768_x25519} from '@noble/post-quantum/hybrid.js';
import {ML_DSA_65, identityPublicKey, importIdentity, importMLDSAIdentity, sign, verify} from './crypto-support.js';

const bytes = value => new Uint8Array(value);
const toBuffer = view => view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);

// RFC 9180 / draft-connolly-cfrg-xwing-kem HPKE KEM adapter (IANA KEM ID 0x647a)
// backed by @noble/post-quantum's audited ML-KEM-768 + X25519 hybrid implementation.
class XWingKem {
  id = 0x647a;
  secretSize = 32;
  encSize = 1120;
  publicKeySize = 1216;
  privateKeySize = 32;

  async generateKeyPair() {
    const {secretKey, publicKey} = ml_kem768_x25519.keygen();
    return {
      privateKey: {type: 'private', bytes: secretKey},
      publicKey: {type: 'public', bytes: publicKey}
    };
  }

  async deriveKeyPair(ikm) {
    const seed = bytes(ikm);
    if(seed.length !== this.privateKeySize) throw new Error('Invalid X-Wing seed');
    try {
      const {secretKey, publicKey} = ml_kem768_x25519.keygen(seed);
      return {
        privateKey: {type: 'private', bytes: secretKey},
        publicKey: {type: 'public', bytes: publicKey}
      };
    } finally { seed.fill(0); }
  }

  async serializePublicKey(key) {
    if(!key?.bytes || key.bytes.length !== this.publicKeySize) throw new Error('Invalid X-Wing public key');
    return toBuffer(key.bytes);
  }

  async deserializePublicKey(raw) {
    const copy = bytes(raw);
    if(copy.length !== this.publicKeySize) throw new Error('Invalid X-Wing public key');
    return {type: 'public', bytes: copy};
  }

  async serializePrivateKey(key) {
    if(!key?.bytes || key.bytes.length !== this.privateKeySize) throw new Error('Invalid X-Wing private key');
    return toBuffer(key.bytes);
  }

  async deserializePrivateKey(raw) {
    const copy = bytes(raw);
    if(copy.length !== this.privateKeySize) throw new Error('Invalid X-Wing private key');
    return {type: 'private', bytes: copy};
  }

  async importKey(format, key, isPublic = true) {
    if(format !== 'raw') throw new Error('Unsupported X-Wing key format');
    return isPublic ? this.deserializePublicKey(key) : this.deserializePrivateKey(key);
  }

  async encap(params) {
    const pk = params?.recipientPublicKey?.bytes;
    if(!pk || pk.length !== this.publicKeySize) throw new Error('Invalid X-Wing public key');
    const {cipherText, sharedSecret} = ml_kem768_x25519.encapsulate(pk);
    try {
      return {sharedSecret: toBuffer(sharedSecret), enc: toBuffer(cipherText)};
    } finally { sharedSecret.fill(0); }
  }

  async decap(params) {
    const sk = params?.recipientKey?.bytes;
    const enc = bytes(params?.enc);
    if(!sk || sk.length !== this.privateKeySize || enc.length !== this.encSize) {
      throw new Error('Invalid X-Wing decapsulation input');
    }
    const sharedSecret = ml_kem768_x25519.decapsulate(enc, sk);
    try {
      return toBuffer(sharedSecret);
    } finally { sharedSecret.fill(0); }
  }
}

const xwingSuite = new CipherSuite({kem: new XWingKem(), kdf: new HkdfSha256(), aead: new Aes256Gcm()});
const p256Suite = new CipherSuite({kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm()});

// Restores a transferred seed's identity (Diem's algorithm code: Ed25519 or ML-DSA-65).
const seedBackend = {
  async restorePublicKey(raw, algorithm) {
    const secret = bytes(raw);
    try { return await identityPublicKey(secret, algorithm); }
    finally { secret.fill(0); raw.fill(0); }
  },
  async signRestored(raw, message, algorithm) {
    let signer;
    try {
      signer = algorithm === ML_DSA_65 ? await importMLDSAIdentity(raw) : await importIdentity(raw);
      return await sign(signer, message);
    } finally { signer?.destroy?.(); raw.fill(0); }
  }
};

// HPKE callbacks run only in disposable link workers; Swift supplies canonical info and AAD.
// X-Wing (wire code 6, 1216-byte pk / 1120-byte enc) is preferred; P-256 (wire code 4,
// 65-byte pk / 65-byte enc) remains supported for interop with P-256-only peers.
export async function linkBackend(device) {
  const xwingPair = await xwingSuite.kem.generateKeyPair();
  const xwingPublicKey = bytes(await xwingSuite.kem.serializePublicKey(xwingPair.publicKey));
  const p256Pair = await p256Suite.kem.generateKeyPair();
  const p256PublicKey = bytes(await p256Suite.kem.serializePublicKey(p256Pair.publicKey));
  return {
    ...seedBackend,
    random: count => crypto.getRandomValues(new Uint8Array(count)),
    publicKey: () => device?.publicKey ?? new Uint8Array(),
    encryptionPublicKey: algorithm => algorithm === 4 ? p256PublicKey : xwingPublicKey,
    verify,
    async seal(recipient, plaintext, context) {
      const recipientBytes = bytes(recipient);
      const message = bytes(plaintext);
      const suite = recipientBytes.length === 1216 ? xwingSuite
        : recipientBytes.length === 65 ? p256Suite : null;
      if(!suite) throw new Error('Unsupported HPKE recipient key length');
      try {
        const sender = await suite.createSenderContext({
          recipientPublicKey: await suite.kem.deserializePublicKey(recipientBytes), info: bytes(context)});
        return {encapsulatedKey: bytes(sender.enc), ciphertext: bytes(await sender.seal(message, bytes(context)))};
      } finally { message.fill(0); plaintext.fill(0); }
    },
    async open(enc, ciphertext, context) {
      const encBytes = bytes(enc);
      const isXWing = encBytes.length === 1120;
      const suite = isXWing ? xwingSuite : encBytes.length === 65 ? p256Suite : null;
      if(!suite) throw new Error('Unsupported HPKE encapsulated key length');
      const recipientKey = isXWing ? xwingPair.privateKey : p256Pair.privateKey;
      const receiver = await suite.createRecipientContext({recipientKey, enc: encBytes, info: bytes(context)});
      return bytes(await receiver.open(bytes(ciphertext), bytes(context)));
    },
    destroy() {
      xwingPair.privateKey.bytes.fill(0);
    }
  };
}
