// Decodes a base64url UCAN token and prints the CBOR structure with types
import { decode as cborDecode } from '@ipld/dag-cbor'
import { base64url } from 'multiformats/bases/base64'

function typeOf(v: unknown): string {
  if (v === null) return 'null'
  if (v instanceof Uint8Array) return `Uint8Array(${v.length}) 0x${Buffer.from(v).toString('hex').slice(0, 12)}…`
  if (Array.isArray(v)) return `Array(${v.length})`
  if (typeof v === 'object') return `Object{${Object.keys(v as object).join(',')}}`
  return `${typeof v}(${v})`
}

function printStructure(obj: unknown, indent = 0): void {
  const pad = '  '.repeat(indent)
  if (obj === null) { console.log(`${pad}null`); return }
  if (obj instanceof Uint8Array) {
    console.log(`${pad}Bytes(${obj.length}): 0x${Buffer.from(obj).toString('hex')}`)
    return
  }
  if (Array.isArray(obj)) {
    console.log(`${pad}Array(${obj.length}):`)
    for (const item of obj) printStructure(item, indent + 1)
    return
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      console.log(`${pad}${k}: ${typeOf(v)}`)
      if (v instanceof Uint8Array) {
        console.log(`${pad}  hex: 0x${Buffer.from(v).toString('hex')}`)
      } else if (Array.isArray(v) || (typeof v === 'object' && v !== null)) {
        printStructure(v, indent + 1)
      }
    }
    return
  }
  console.log(`${pad}${typeOf(obj)}`)
}

// Delegation token from the most recent run — paste a fresh one here
const TOKEN = process.argv[2]

if (!TOKEN) {
  console.error('Usage: tsx src/diagnostic.ts <base64url-token>')
  process.exit(1)
}

const bytes = base64url.decode('u' + TOKEN)
const decoded = cborDecode(bytes)
console.log('\n=== CBOR Structure ===')
printStructure(decoded)
