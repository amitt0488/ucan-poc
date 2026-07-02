// Proof store — in-memory map simulating the Postgres poa_delegation table
// Provides a resolveProof callback that slots directly into Invocation.from().
// In R1: replace with a callback wired to Postgres (ADR-051 §Integration A):
//   resolveProof: async (cid) => fetchDelegationFromPostgres(cid.toString(), tenantId)

import type { Delegation } from 'iso-ucan/delegation'
import type { CID } from 'multiformats/cid'

export type DelegationStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'PENDING_SIGNATURE'

export class ProofStore {
  private readonly delegations = new Map<string, Delegation>()
  private readonly status = new Map<string, DelegationStatus>()

  async put(delegation: Delegation, s: DelegationStatus = 'ACTIVE'): Promise<void> {
    const cid = delegation.cid.toString()
    this.delegations.set(cid, delegation)
    this.status.set(cid, s)
  }

  // resolveProof callback for Invocation.from() — returns undefined for revoked/unknown CIDs
  resolveProof = async (cid: CID): Promise<Delegation | undefined> => {
    const key = cid.toString()
    if (this.status.get(key) !== 'ACTIVE') return undefined
    return this.delegations.get(key)
  }

  revoke(cid: string): void {
    this.status.set(cid, 'REVOKED')
  }

  getStatus(cid: string): DelegationStatus | 'NOT_FOUND' {
    return this.status.get(cid) ?? 'NOT_FOUND'
  }

  clone(): ProofStore {
    const copy = new ProofStore()
    for (const [k, v] of this.delegations) copy.delegations.set(k, v)
    for (const [k, v] of this.status) copy.status.set(k, v)
    return copy
  }
}
