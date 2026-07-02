// UCAN verification — wraps iso-ucan's Invocation.from() with the OIP intent check (FR-050)
// iso-ucan handles steps 1–6 (decode, time bounds, sig, prf chain, cmd/pol match) internally.
// Step 7 (meta.intent) is IBAC-specific and stays here.
//
// In R1: the resolveProof callback is wired to Postgres; verifierResolver/didResolver are
// singleton services injected via NestJS DI (ADR-051 §Integration A/B).

import { Invocation } from 'iso-ucan/invocation'
import { defaultResolver } from 'iso-did'
import { Resolver } from 'iso-signatures/verifiers/resolver.js'
import { verifier as edDSAVerifier } from 'iso-signatures/verifiers/eddsa.js'
import type { ProofStore } from './store.js'
import type { VerificationResult, VerificationStepResult, UcanIntent } from './types.js'

// Singleton resolvers — shared across both create-time proof validation and verify-time from()
// Exported so poc.ts can pass them to Invocation.create() when iss != sub triggers proof validation
export const didResolver = defaultResolver         // did:key + did:web (iso-did built-in)
export const verifierResolver = new Resolver({     // Ed25519 signature verifier
  ...edDSAVerifier,
})

export async function verifyInvocation(
  invBytes: Uint8Array,
  store: ProofStore
): Promise<VerificationResult> {
  const steps: VerificationStepResult[] = []

  try {
    // Steps 1–6: iso-ucan validates decode → time → sig → prf chain → cmd/pol
    const inv = await Invocation.from({
      bytes: invBytes,
      didResolver,
      verifierResolver,
      resolveProof: store.resolveProof,
    })

    const p = inv.envelope.payload as Record<string, unknown>

    // Synthesise the audit steps from the verified invocation (iso-ucan doesn't expose per-step)
    const prfCount = inv.delegations.length
    const leafDlgPayload = inv.delegations[inv.delegations.length - 1]?.envelope?.payload as Record<string, unknown> | undefined
    const leafPolSummary = leafDlgPayload?.pol ? JSON.stringify(leafDlgPayload.pol) : 'none (self-attested)'
    steps.push({ step: 1, name: 'decode',            pass: true, detail: 'invocation decoded from DAG-CBOR' })
    steps.push({ step: 2, name: 'time bounds',       pass: true, detail: `exp: ${new Date((p.exp as number) * 1000).toISOString()}` })
    steps.push({ step: 3, name: 'invocation Varsig', pass: true, detail: `signature valid (iss: ${truncateDid(p.iss as string)})` })
    steps.push({ step: 4, name: 'prf chain',         pass: true, detail: `${prfCount} proof(s) verified; principal + subject alignment OK` })
    steps.push({ step: 5, name: 'revocation',        pass: true, detail: 'all proof CIDs ACTIVE (resolveProof returned delegations)' })
    steps.push({ step: 6, name: 'cmd+pol',           pass: true, detail: `cmd OK; pol: ${leafPolSummary}` })

    // ── Step 7: Intent check (IBAC FR-050 — not modelled by iso-ucan) ──────────
    const meta = p.meta as { intent?: UcanIntent } | undefined
    const intent = meta?.intent
    if (!intent || typeof intent.purpose !== 'string' || !intent.purpose) {
      const detail = 'meta.intent.purpose missing — IBAC requires explicit WHY on every invocation (FR-050)'
      steps.push({ step: 7, name: 'intent', pass: false, detail })
      return { decision: 'DENY', steps, reason: detail }
    }
    steps.push({ step: 7, name: 'intent', pass: true, detail: `purpose: ${intent.purpose}` })

    // Signing mode: SELF when invocation.iss signed with their own key (no delegation needed).
    // With prf chain active (iss != sub), the delegation was issued by the platform to the agent
    // so mode is PLATFORM_DELEGATED regardless of who signed the invocation.
    const signingMode: 'SELF' | 'PLATFORM_DELEGATED' = prfCount > 0 ? 'PLATFORM_DELEGATED' : 'SELF'
    const leafPol = leafDlgPayload?.pol as unknown[] | undefined

    return {
      decision: 'ALLOW',
      steps,
      effectiveCapability: { cmd: p.cmd as string, pol: leafPol ?? [] },
      declaredIntent: intent,
      signingMode,
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    const step = classifyError(msg)
    steps.push({ step: step.num, name: step.name, pass: false, detail: msg })
    return { decision: 'DENY', steps, reason: msg }
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function truncateDid(did: string): string {
  return did.length > 40 ? did.slice(0, 37) + '…' : did
}

function classifyError(msg: string): { num: number; name: string } {
  if (msg.includes('signature') || msg.includes('Varsig'))                return { num: 3, name: 'invocation Varsig' }
  if (msg.includes('expiration') || msg.includes('expired') ||
      msg.includes('time'))                                                return { num: 2, name: 'time bounds' }
  // 'Cannot read properties of undefined (reading \'validate\')' = resolveProof returned undefined
  if (msg.includes('validate') || msg.includes('proof') ||
      msg.includes('prf') || msg.includes('principal') ||
      msg.includes('alignment') || msg.includes('audience') ||
      msg.includes('Delegation not found'))                                return { num: 4, name: 'prf chain' }
  if (msg.includes('revok'))                                               return { num: 5, name: 'revocation' }
  if (msg.includes('invalid arguments') || msg.includes('cmd') ||
      msg.includes('pol') || msg.includes('policy') ||
      msg.includes('command'))                                             return { num: 6, name: 'cmd+pol' }
  return { num: 1, name: 'decode' }
}
