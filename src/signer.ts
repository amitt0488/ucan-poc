// Signer factory — wraps iso-signatures EdDSASigner
// In R1: generateSigner() is replaced by a GCP Cloud KMS ISigner adapter (ADR-051 §Integration B)
// The ISigner interface is async sign() → Uint8Array, so KMS signing slots in without API change.

import { EdDSASigner } from 'iso-signatures/signers/eddsa.js'

export type { EdDSASigner }

export async function generateSigner(): Promise<EdDSASigner> {
  return EdDSASigner.generate()
  // signer.did           — did:key string
  // signer.signatureType — 'Ed25519'
  // signer.sign(bytes)   — async, raw 64-byte Ed25519 signature
}
