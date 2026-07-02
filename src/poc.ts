// UCAN E2E POC — Trusted Agent Access (TAA) validation using iso-ucan
// Phases: 0 (keys) -> 3 (delegation) -> 5 (invocation) -> 6 (verify)
// Negative tests + inspector output for https://inspector.ucan.xyz/
//
// iso-ucan prf chain model:
//   - Chain only validates when invocation.iss.did !== invocation.sub
//   - Root delegation must be self-signed (delegation.iss === delegation.sub)
//   - We use sub = platformKey.did (the resource owner) so the chain triggers
//
// R1 substitutions:
//   - did:key  -> did:guid (platform) + did:key (agent)
//   - In-memory ProofStore -> Postgres poa_delegation table (ADR-051 §Integration A)
//   - EdDSASigner -> GCP Cloud KMS ISigner adapter (ADR-051 §Integration B)

import { Delegation } from 'iso-ucan/delegation'
import { Invocation } from 'iso-ucan/invocation'
import type { CborObject } from 'iso-ucan/types'
import type { DID } from 'iso-did/types'
import { base64url } from 'multiformats/bases/base64'
import { generateSigner } from './signer.js'
import type { EdDSASigner } from './signer.js'
import { ProofStore } from './store.js'
import { compilePol } from './compiler.js'
import { verifyInvocation, didResolver, verifierResolver } from './verifier.js'
import type { VerificationResult } from './types.js'

// ── Helpers ──────────────────────────────────────────────────────────────────

async function issueDelegation(
  iss: EdDSASigner,
  aud: DID,
  opts: {
    sub: DID
    cmd: string
    pol: unknown[]
    exp: number
    meta?: CborObject
  }
): Promise<Delegation> {
  return Delegation.create({
    iss,
    aud,
    sub: opts.sub,
    cmd: opts.cmd,
    pol: opts.pol as [string, string, unknown][],
    exp: opts.exp,
    meta: opts.meta,
  })
}

async function mintInvocation(
  iss: EdDSASigner,
  aud: DID,
  opts: {
    sub: DID
    cmd: string
    args: CborObject
    prf: Delegation[]
    exp: number
    meta?: CborObject
  }
): Promise<Invocation> {
  return Invocation.create({
    iss,
    aud,
    sub: opts.sub,
    cmd: opts.cmd,
    args: opts.args,
    prf: opts.prf,
    exp: opts.exp,
    meta: opts.meta,
    // Required when iss != sub: Invocation.create() calls proof.validate(options)
    // which needs resolvers to verify the delegation's own signature
    didResolver,
    verifierResolver,
  })
}

function printVerification(label: string, result: VerificationResult): void {
  console.log(`\n[${label}]`)
  for (const s of result.steps) {
    console.log(`  Step ${s.step} -- ${s.name.padEnd(24)} ${s.pass ? '  PASS' : '  FAIL'}  ${s.detail ?? ''}`)
  }
  if (result.decision === 'DENY') {
    console.log(`  RESULT: DENY  ->  ${result.reason}`)
  } else {
    console.log(`  RESULT: ALLOW`)
    console.log(`  signingMode:        ${result.signingMode}`)
    console.log(`  effectiveCmd:       ${result.effectiveCapability?.cmd}`)
    console.log(`  effectivePol:       ${JSON.stringify(result.effectiveCapability?.pol)}`)
    console.log(`  declaredIntent:     ${result.declaredIntent?.purpose}`)
  }
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const now = Math.floor(Date.now() / 1000)
  console.log('=== UCAN E2E POC -- Trusted Agent Access (iso-ucan) ===\n')

  // ── Phase 0: Keys ─────────────────────────────────────────────────────────
  console.log('[PHASE 0 -- KEYS]')
  const platformKey  = await generateSigner()  // In R1: platform DID from did:guid + GCP KMS
  const agentKey     = await generateSigner()  // In R1: agent self-generated ed25519 keypair
  const mcpServerDid = (await generateSigner()).did
  console.log(`  platformDID:  ${platformKey.did}`)
  console.log(`  agentDID:     ${agentKey.did}`)
  console.log(`  mcpServerDID: ${mcpServerDid}`)

  // ── Phase 3: Issue Delegation ─────────────────────────────────────────────
  // Platform signs delegation to agent.
  // LINK_CLICK_R1 approval recorded in meta (R1 user experience, ADR-046).
  //
  // sub = platformKey.did (self-signed root delegation):
  //   iso-ucan requires the root proof to be self-signed (delegation.iss === delegation.sub).
  //   We use platformKey.did as both iss and sub so the root check passes.
  //   The invocation uses the same sub, making iss(agentKey) != sub(platformKey) which triggers
  //   the full prf chain validation (pol + principal alignment + revocation).
  //   In R1: sub will be the resource-owner (user) DID where available.
  console.log('\n[PHASE 3 -- DELEGATION]')
  const polStructured = { amount: 50000, currency: 'EUR' }
  const pol = compilePol(polStructured)
  console.log(`  pol_structured: ${JSON.stringify(polStructured)}`)
  console.log(`  compiled pol:   ${JSON.stringify(pol)}`)

  const sub = platformKey.did  // resource owner / trust root; same iss + sub = self-signed root

  const store = new ProofStore()
  const delegation = await issueDelegation(platformKey, agentKey.did, {
    sub,
    cmd: '/procurement/order/create',
    pol,
    exp: now + 60 * 60 * 24 * 180, // 6 months
    meta: {
      intent: {
        purpose: 'procurement.purchase_order',
        statement: 'Authorise agent to submit purchase orders within policy limits',
      },
      approval: {
        method: 'LINK_CLICK_R1',
        approvedBy: 'user@example.com',
        approvedAt: new Date().toISOString(),
        note: 'User approved via link click (R1 assurance level)',
      },
    },
  })
  await store.put(delegation)
  console.log(`  cmd:    ${delegation.cmd}`)
  console.log(`  iss:    ${delegation.iss}  (platform, self-signed root)`)
  console.log(`  aud:    ${delegation.aud}  (agent)`)
  console.log(`  sub:    ${(delegation.envelope.payload as Record<string, unknown>).sub}`)
  console.log(`  CID:    ${delegation.cid.toString()}`)
  console.log(`  status: ACTIVE`)

  // ── Phase 5: Mint Invocation ──────────────────────────────────────────────
  // Agent self-signs invocation (ADR-046 Option A SELF). Short 5-min TTL (NFR-015).
  // sub = platformKey.did ensures iss(agentKey) != sub(platformKey) -> prf chain triggered
  console.log('\n[PHASE 5 -- INVOCATION]')
  const invArgs = { amount: 45000, currency: 'EUR', vendor: 'Acme Corp' }
  const invocation = await mintInvocation(agentKey, mcpServerDid, {
    sub,   // platformKey.did — iss(agentKey) != sub(platform) triggers prf chain
    cmd: '/procurement/order/create',
    args: invArgs,
    prf: [delegation],
    exp: now + 5 * 60, // 5 minutes
    meta: {
      intent: {
        purpose: 'procurement.purchase_order',
        statement: 'Submit purchase order for Acme Corp, 45000 EUR',
      },
    },
  })
  const invPayload = invocation.envelope.payload as Record<string, unknown>
  console.log(`  iss:   ${invPayload.iss}  (agent)`)
  console.log(`  sub:   ${invPayload.sub}  (platform, resource owner)`)
  console.log(`  aud:   ${invPayload.aud}  (MCP server)`)
  console.log(`  args:  ${JSON.stringify(invArgs)}`)
  console.log(`  prf:   [${invocation.delegations.map(d => d.cid.toString()).join(', ')}]`)
  console.log(`  exp:   ${new Date((invPayload.exp as number) * 1000).toISOString()} (~5 min)`)
  console.log(`  CID:   ${invocation.cid.toString()}`)

  // ── Phase 6: Verify -- Happy Path ─────────────────────────────────────────
  console.log('\n[PHASE 6 -- VERIFY]')
  const happy = await verifyInvocation(invocation.bytes, store)
  printVerification('HAPPY PATH', happy)

  // ── Negative Tests ────────────────────────────────────────────────────────
  console.log('\n\n--- NEGATIVE TESTS ---')

  // Tests 1 & 2: Pol enforcement at MINT time
  // iso-ucan's Invocation.create() calls assertProofs() which validates args against delegation.pol.
  // A pol-violating invocation cannot be created at all — this is stronger than verify-only enforcement.
  // The agent SDK prevents minting invalid tokens; the verifier is a second line of defence.
  console.log('\n[TEST: pol enforcement at MINT time (amount 55000 > pol cap 50000)]')
  try {
    await mintInvocation(agentKey, mcpServerDid, {
      sub, cmd: '/procurement/order/create',
      args: { amount: 55000, currency: 'EUR', vendor: 'Acme Corp' },
      prf: [delegation], exp: now + 5 * 60,
      meta: { intent: { purpose: 'procurement.purchase_order' } },
    })
    console.log('  RESULT: FAIL (expected DENY, got ALLOW)')
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    console.log(`  RESULT: DENY (caught at mint time)  ->  ${msg.split('\n')[0]}`)
  }

  console.log('\n[TEST: pol enforcement at MINT time (wrong currency USD != EUR)]')
  try {
    await mintInvocation(agentKey, mcpServerDid, {
      sub, cmd: '/procurement/order/create',
      args: { amount: 45000, currency: 'USD', vendor: 'Acme Corp' },
      prf: [delegation], exp: now + 5 * 60,
      meta: { intent: { purpose: 'procurement.purchase_order' } },
    })
    console.log('  RESULT: FAIL (expected DENY, got ALLOW)')
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    console.log(`  RESULT: DENY (caught at mint time)  ->  ${msg.split('\n')[0]}`)
  }

  // Test 3: Revoked delegation
  // resolveProof returns undefined -> Invocation.from() throws (delegation.validate fails on undefined)
  const storeRevoked = store.clone()
  storeRevoked.revoke(delegation.cid.toString())
  printVerification('TEST: revoked delegation', await verifyInvocation(invocation.bytes, storeRevoked))

  // Test 4: Expired invocation
  // Create with exp = now+1, wait 1.5s, then verify -> assertStructure throws in from()
  const shortLivedInv = await mintInvocation(agentKey, mcpServerDid, {
    sub, cmd: '/procurement/order/create',
    args: invArgs, prf: [delegation],
    exp: now + 1,  // 1 second from now
    meta: { intent: { purpose: 'procurement.purchase_order' } },
  })
  // assertExpiration uses strict exp < now; exp=now+1 requires >1s wall clock advance.
  // Wait 2.5s to ensure nowInSeconds() returns now+2, making exp(now+1) < now+2.
  console.log('\n  [Waiting 2.5s for exp=now+1 to lapse...]')
  await new Promise(r => setTimeout(r, 2500))
  printVerification('TEST: expired invocation', await verifyInvocation(shortLivedInv.bytes, store))

  // Test 5: Principal misalignment -- delegation.aud = wrongKey.did, invocation.iss = agentKey.did
  // assertProofs: nextIssuer(agentKey.did) != currentAudience(wrongKey.did) -> throws at MINT time
  // (same as pol violations -- iso-ucan validates the chain at create() too)
  const wrongKey = await generateSigner()
  const mismatchDelegation = await issueDelegation(platformKey, wrongKey.did, {
    sub, cmd: '/procurement/order/create', pol,
    exp: now + 60 * 60 * 24,
    meta: { intent: { purpose: 'procurement.purchase_order' } },
  })
  console.log('\n[TEST: principal misalignment (delegation.aud != invocation.iss)]')
  try {
    await mintInvocation(agentKey, mcpServerDid, {
      sub, cmd: '/procurement/order/create',
      args: invArgs, prf: [mismatchDelegation],
      exp: now + 5 * 60,
      meta: { intent: { purpose: 'procurement.purchase_order' } },
    })
    console.log('  RESULT: FAIL (expected DENY, got ALLOW)')
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    console.log(`  RESULT: DENY (caught at mint time)  ->  ${msg.split('\n')[0]}`)
  }

  // Test 6: Missing intent (IBAC FR-050 violation)
  // Step 7 in verifier -- not checked by iso-ucan
  const noIntentInv = await mintInvocation(agentKey, mcpServerDid, {
    sub, cmd: '/procurement/order/create',
    args: invArgs, prf: [delegation],
    exp: now + 5 * 60,
    meta: {},  // no intent
  })
  printVerification('TEST: missing intent (IBAC FR-050 violation)', await verifyInvocation(noIntentInv.bytes, store))

  // Test 7: Untrusted chain root -- impostor creates delegation with wrong sub (impostor.did)
  // but invocation uses sub = platformKey.did (resource owner).
  // assertProofs: nextSubject(platformKey.did) != currentSubject(impostor.did) -> throws at MINT time
  const impostor = await generateSigner()
  const impostorDlg = await issueDelegation(impostor, agentKey.did, {
    sub: impostor.did,  // impostor's own subject -- mismatches invocation.sub (platformKey.did)
    cmd: '/procurement/order/create', pol,
    exp: now + 60 * 60 * 24,
    meta: { intent: { purpose: 'procurement.purchase_order' } },
  })
  console.log('\n[TEST: untrusted chain root (subject misalignment, impostor != platform)]')
  try {
    await mintInvocation(agentKey, mcpServerDid, {
      sub,  // platformKey.did -- subject mismatch with impostorDlg.sub (impostor.did)
      cmd: '/procurement/order/create',
      args: invArgs, prf: [impostorDlg],
      exp: now + 5 * 60,
      meta: { intent: { purpose: 'procurement.purchase_order' } },
    })
    console.log('  RESULT: FAIL (expected DENY, got ALLOW)')
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    console.log(`  RESULT: DENY (caught at mint time)  ->  ${msg.split('\n')[0]}`)
  }

  // ── Inspector Output ──────────────────────────────────────────────────────
  // base64url.encode() returns multibase format: "u<base64url>"
  // Strip the leading "u" multibase prefix -> raw RFC 4648 base64url for the inspector
  console.log('\n\n--- INSPECTOR (https://inspector.ucan.xyz/) ---')
  console.log('\nInvocation token (base64url, no padding) -- paste into inspector:')
  console.log(base64url.encode(invocation.bytes).slice(1))
  console.log('\nDelegation token (base64url, no padding) -- paste into inspector:')
  console.log(base64url.encode(delegation.bytes).slice(1))
}

main().catch(console.error)
