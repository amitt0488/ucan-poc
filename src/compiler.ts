// pol_structured → UCAN pol predicate compiler
// pol_structured: plain JSON object from human/agent (e.g. {"amount": 50000, "currency": "EUR"})
// pol: UCAN predicate array (e.g. [["<=", ".amount", 50000], ["==", ".currency", "EUR"]])
// The compiler runs at signing time (Phase 4, ADR-046); the raw pol is never sent as input.

export type PolPredicate = [string, string, unknown]

// Compile pol_structured → UCAN pol predicates
// Convention:
//   number   → ["<=", ".field", value]   (upper-bound cap)
//   string   → ["==", ".field", value]   (exact match)
//   boolean  → ["==", ".field", value]
//   string[] → ["any", ".field", value[].map(v => ["==", ".", v])]  (allow-list)
export function compilePol(polStructured: Record<string, unknown>): PolPredicate[] {
  const predicates: PolPredicate[] = []
  for (const [key, value] of Object.entries(polStructured)) {
    if (typeof value === 'number') {
      predicates.push(['<=', `.${key}`, value])
    } else if (typeof value === 'string') {
      predicates.push(['==', `.${key}`, value])
    } else if (typeof value === 'boolean') {
      predicates.push(['==', `.${key}`, value])
    } else if (Array.isArray(value) && value.every((v) => typeof v === 'string')) {
      predicates.push(['any', `.${key}`, value.map((v: string) => ['==', '.', v])])
    }
  }
  return predicates
}

// Evaluate pol predicates against concrete invocation args
// Returns {pass: true} or {pass: false, failedPredicate: string}
export function evalPol(
  pol: unknown[],
  args: Record<string, unknown>
): { pass: boolean; failedPredicate?: string } {
  for (const predicate of pol) {
    const result = evalPredicate(predicate, args)
    if (!result.pass) {
      return { pass: false, failedPredicate: result.description }
    }
  }
  return { pass: true }
}

function evalPredicate(
  pred: unknown,
  args: Record<string, unknown>
): { pass: boolean; description: string } {
  if (!Array.isArray(pred) || pred.length < 2) {
    return { pass: false, description: `invalid predicate format: ${JSON.stringify(pred)}` }
  }

  const [op, selector, ...rest] = pred as [string, string, ...unknown[]]

  // Resolve the field value from args using the selector (e.g. ".amount" → args["amount"])
  const fieldName = typeof selector === 'string' && selector.startsWith('.') ? selector.slice(1) : ''
  const value = fieldName ? args[fieldName] : undefined

  switch (op) {
    case '==': {
      const pass = value === rest[0]
      return { pass, description: `${selector} (${value}) ${pass ? '==' : '!='} ${rest[0]}` }
    }
    case '!=': {
      const pass = value !== rest[0]
      return { pass, description: `${selector} (${value}) ${pass ? '!=' : '=='} ${rest[0]}` }
    }
    case '<=': {
      const pass = typeof value === 'number' && value <= (rest[0] as number)
      return { pass, description: `${selector} (${value}) ${pass ? '<=' : '>'} ${rest[0]}` }
    }
    case '>=': {
      const pass = typeof value === 'number' && value >= (rest[0] as number)
      return { pass, description: `${selector} (${value}) ${pass ? '>=' : '<'} ${rest[0]}` }
    }
    case '<': {
      const pass = typeof value === 'number' && value < (rest[0] as number)
      return { pass, description: `${selector} (${value}) ${pass ? '<' : '>='} ${rest[0]}` }
    }
    case '>': {
      const pass = typeof value === 'number' && value > (rest[0] as number)
      return { pass, description: `${selector} (${value}) ${pass ? '>' : '<='} ${rest[0]}` }
    }
    case 'like': {
      const pattern = '^' + String(rest[0]).replace(/\./g, '\\.').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'
      const pass = new RegExp(pattern).test(String(value))
      return { pass, description: `${selector} (${value}) like ${rest[0]}` }
    }
    case 'and': {
      const subPreds = rest[0] as unknown[]
      for (const p of subPreds) {
        const r = evalPredicate(p, args)
        if (!r.pass) return { pass: false, description: `and: ${r.description}` }
      }
      return { pass: true, description: 'and: all pass' }
    }
    case 'or': {
      const subPreds = rest[0] as unknown[]
      for (const p of subPreds) {
        const r = evalPredicate(p, args)
        if (r.pass) return { pass: true, description: 'or: matched' }
      }
      return { pass: false, description: `or: none matched for ${selector}` }
    }
    case 'any': {
      // Allow-list: value must be in the allowed set
      // pred = ["any", ".field", [["==", ".", "EUR"], ["==", ".", "USD"]]]
      const allowList = rest[0] as unknown[]
      const fieldArgs = { '': value } as Record<string, unknown>
      for (const p of allowList) {
        const r = evalPredicate(p, fieldArgs)
        if (r.pass) return { pass: true, description: `any: ${selector} (${value}) in allow-list` }
      }
      return { pass: false, description: `any: ${selector} (${value}) not in allow-list` }
    }
    default:
      return { pass: false, description: `unknown operator: ${op}` }
  }
}
