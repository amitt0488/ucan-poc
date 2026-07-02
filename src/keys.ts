// Ed25519 keypairs + did:key encoding + Varsig helpers
// In R1, this module would wrap the GCP Cloud KMS ISigner adapter (ADR-051)

import { getPublicKeyAsync, signAsync, verifyAsync, utils } from '@noble/ed25519'
import { base58btc } from 'multiformats/bases/base58'

// Ed25519 multicodec prefix in the IPLD/DID-key spec:
// 0xed (237 decimal) as a varint = [0xed, 0x01]
const ED25519_MULTICODE_PREFIX = new Uint8Array([0xed, 0x01])

// Varsig prefix for Ed25519 (same multicode, rides at start of the sig bytes)
const ED25519_VARSIG_PREFIX = new Uint8Array([0xed, 0x01])

export interface KeyPair {
  privateKey: Uint8Array
  publicKey: Uint8Array
  did: string
}

export async function generateKeyPair(): Promise<KeyPair> {
  const privateKey = utils.randomPrivateKey()
  const publicKey = await getPublicKeyAsync(privateKey)
  return { privateKey, publicKey, did: publicKeyToDid(publicKey) }
}

// Encode an Ed25519 public key as a did:key DID
export function publicKeyToDid(publicKey: Uint8Array): string {
  const combined = new Uint8Array(ED25519_MULTICODE_PREFIX.length + publicKey.length)
  combined.set(ED25519_MULTICODE_PREFIX)
  combined.set(publicKey, ED25519_MULTICODE_PREFIX.length)
  return 'did:key:' + base58btc.encode(combined)
}

// Decode a did:key DID back to raw Ed25519 public key bytes
export function didToPublicKey(did: string): Uint8Array {
  if (!did.startsWith('did:key:z')) {
    throw new Error(`Unsupported DID: ${did} — only did:key supported in POC (R1 adds did:guid, did:web)`)
  }
  const encoded = did.slice('did:key:'.length) // keep the 'z' prefix for base58btc
  const decoded = base58btc.decode(encoded)
  // Strip the 2-byte [0xed, 0x01] multicode prefix
  if (decoded[0] !== 0xed || decoded[1] !== 0x01) {
    throw new Error(`Not an Ed25519 did:key — expected [0xed, 0x01] prefix`)
  }
  return decoded.slice(2)
}

// Sign payload bytes with Ed25519 → returns raw 64-byte signature
export async function signBytes(message: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  return signAsync(message, privateKey)
}

// Wrap raw 64-byte Ed25519 signature in a Varsig envelope:
// Varsig = varint(0xed01) + sig_bytes  →  [0xed, 0x01, ...64_bytes]
// (ADR-045: Varsig is the canonical signature format for UCAN DAG-CBOR envelopes)
export function makeVarsig(sig64: Uint8Array): Uint8Array {
  const varsig = new Uint8Array(ED25519_VARSIG_PREFIX.length + sig64.length)
  varsig.set(ED25519_VARSIG_PREFIX)
  varsig.set(sig64, ED25519_VARSIG_PREFIX.length)
  return varsig
}

// Extract the raw 64-byte signature from a Varsig (strips the 2-byte prefix)
export function extractSigFromVarsig(varsig: Uint8Array): Uint8Array {
  if (varsig[0] !== 0xed || varsig[1] !== 0x01) {
    throw new Error('Not an Ed25519 Varsig — expected [0xed, 0x01] prefix')
  }
  return varsig.slice(2)
}

// Verify a raw 64-byte Ed25519 signature over message bytes against an issuer DID
export async function verifySig(
  sig64: Uint8Array,
  message: Uint8Array,
  issuerDid: string
): Promise<boolean> {
  const publicKey = didToPublicKey(issuerDid)
  return verifyAsync(sig64, message, publicKey)
}

// Verify a Varsig over message bytes against an issuer DID
export async function verifyVarsig(
  varsig: Uint8Array,
  message: Uint8Array,
  issuerDid: string
): Promise<boolean> {
  const publicKey = didToPublicKey(issuerDid)
  const sig64 = extractSigFromVarsig(varsig)
  return verifyAsync(sig64, message, publicKey)
}
