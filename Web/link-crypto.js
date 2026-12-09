// The X-Wing HPKE recipient and seed-restoring callbacks of a device-link instance.
import {Aes256Gcm, CipherSuite, HkdfSha256} from '@hpke/core';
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
// Device links use X-Wing only (wire code 6, 1216-byte pk / 1120-byte enc): Diem refuses
// legacy P-256 and X25519 recipients, and the recipient is ephemeral, so there is no stored
// legacy material for a link realm to open.
export async function linkBackend(device) {
  const pair = await xwingSuite.kem.generateKeyPair();
  const publicKey = bytes(await xwingSuite.kem.serializePublicKey(pair.publicKey));
  return {
    ...seedBackend,
    random: count => crypto.getRandomValues(new Uint8Array(count)),
    publicKey: () => device?.publicKey ?? new Uint8Array(),
    encryptionPublicKey: () => publicKey,
    verify,
    async seal(recipient, plaintext, context) {
      const recipientBytes = bytes(recipient);
      const message = bytes(plaintext);
      try {
        if(recipientBytes.length !== 1216) throw new Error('Unsupported HPKE recipient key length');
        const sender = await xwingSuite.createSenderContext({
          recipientPublicKey: await xwingSuite.kem.deserializePublicKey(recipientBytes), info: bytes(context)});
        return {encapsulatedKey: bytes(sender.enc), ciphertext: bytes(await sender.seal(message, bytes(context)))};
      } finally { message.fill(0); plaintext.fill(0); }
    },
    async open(enc, ciphertext, context) {
      const encBytes = bytes(enc);
      if(encBytes.length !== 1120) throw new Error('Unsupported HPKE encapsulated key length');
      const receiver = await xwingSuite.createRecipientContext({recipientKey: pair.privateKey, enc: encBytes, info: bytes(context)});
      return bytes(await receiver.open(bytes(ciphertext), bytes(context)));
    },
    destroy() {
      pair.privateKey.bytes.fill(0);
    }
  };
}
