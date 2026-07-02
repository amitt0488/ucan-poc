// OIP-specific types for the TAA POC
// iso-ucan owns Delegation / Invocation types; this file covers only what iso-ucan doesn't model.

export interface UcanIntent {
  purpose: string
  statement?: string
}

export interface UcanApproval {
  method: 'LINK_CLICK_R1' | 'WEBAUTHN_PASSKEY' | 'OOB' | 'CIBA'
  approvedBy?: string
  approvedAt?: string
  note?: string
}

export interface UcanMeta {
  intent?: UcanIntent
  approval?: UcanApproval
  [key: string]: unknown
}

// Per-step result from the 7-step verification algorithm (ADR-047)
export interface VerificationStepResult {
  step: number
  name: string
  pass: boolean
  detail?: string
}

// Final output of the verifier — feeds the PEP → PDP/FGA seam
export interface VerificationResult {
  decision: 'ALLOW' | 'DENY'
  steps: VerificationStepResult[]
  reason?: string
  effectiveCapability?: {
    cmd: string
    pol: unknown[]
  }
  declaredIntent?: UcanIntent
  signingMode?: 'SELF' | 'PLATFORM_DELEGATED'
}
