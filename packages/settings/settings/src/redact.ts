/**
 * Structural secret redaction for settings values. `role('secret')` fields are
 * removed from a value before it crosses a wire boundary; a sidecar records
 * each schema-declared secret position and whether it currently holds a value,
 * so a configuration surface can render a write-only input without ever
 * receiving the secret itself.
 *
 * Redaction is fail-closed: a schema that declares `role('secret')` on a field
 * reachable only through a union/intersection member cannot be redacted
 * positionally, and this walker throws rather than passing the value through
 * unredacted. `transform` and `lazy` nodes are unwrapped so secrets declared on
 * fields inside them are still stripped. Leaf nodes carry no child structure,
 * so they can only be secret through `meta.role`, which the entry check handles.
 * @module @deepseek-ai/dsh-settings/redact
 */

import type z from '@deepseek-ai/schemastery'

/**
 * Minimal structural view of a live schemastery node. Only the relations the
 * redactor walks are named; everything else on the instance is ignored.
 */
interface SchemaNode {
  type?: string
  meta?: { role?: unknown }
  /** `object` properties, keyed by property name. */
  dict?: Record<string, SchemaNode>
  /** `dict`/`array` element schema. */
  inner?: SchemaNode
  /** `tuple`/`union`/`intersect` member schemas. */
  list?: SchemaNode[]
  /** `lazy` builder, used until `inner` carries a resolved schema. */
  builder?: unknown
}

/** One schema-declared secret position inside a redacted value. */
export interface RedactedSecret {
  /** Path from the section root to the removed field (concrete dict keys and array indexes included). */
  path: string[]
  /** Whether the field held a value before redaction. */
  set: boolean
}

/** A value with every `role('secret')` field removed, plus the removal record. */
export interface RedactedValue {
  /** Detached copy of the input with secret fields absent. */
  value: unknown
  /**
   * Every reachable secret position: object properties always (even unset, so
   * a form knows the slot exists), dict entries and array items only where the
   * value has them.
   */
  secrets: RedactedSecret[]
}

/**
 * Thrown when a value cannot be redacted under the fail-closed contract: a
 * secret is declared inside a union/intersection member, or the walker meets a
 * schema node type it cannot traverse.
 */
export class RedactionError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'RedactionError'
  }
}

/** Whether a value is a plain data object the walker may recurse into. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Resolve a lazy schema node to its underlying schema. Until resolved,
 * schemastery lazy nodes carry a `toJSON` placeholder as `inner` (no `type`),
 * so fall back to invoking the builder.
 */
function resolveLazy(node: SchemaNode): SchemaNode | undefined {
  if (node.inner && typeof node.inner.type === 'string') return node.inner
  // The builder is `unknown` in the structural view (schemastery types it as
  // Function); narrowing and casting keeps the call site type-safe.
  return typeof node.builder === 'function' ? (node.builder as () => SchemaNode)() : undefined
}

/**
 * Whether any schema node in `node`'s tree declares `role('secret')`, directly
 * or through a container (`object`/`array`/`dict`/`tuple`/`union`/`intersect`/
 * `transform`/`lazy`). Used to fail closed on containers whose secret
 * positions cannot be located positionally.
 */
function containsSecret(node: SchemaNode | undefined): boolean {
  if (node === undefined || node === null) return false
  if (node.meta?.role === 'secret') return true
  switch (node.type) {
    case 'object': {
      const properties = node.dict ?? {}
      return Object.values(properties).some(containsSecret)
    }
    case 'array':
    case 'dict':
      return containsSecret(node.inner)
    case 'tuple':
    case 'union':
    case 'intersect': {
      const members = node.list ?? []
      return members.some(containsSecret)
    }
    case 'transform':
      return containsSecret(node.inner)
    case 'lazy':
      return containsSecret(resolveLazy(node))
    default:
      return false
  }
}

function walk(node: SchemaNode | undefined, value: unknown, path: string[], secrets: RedactedSecret[]): unknown {
  if (node === undefined) return value
  if (node.meta?.role === 'secret') {
    secrets.push({ path, set: value !== undefined })
    return undefined
  }
  switch (node.type) {
    case 'object': {
      const properties = node.dict ?? {}
      const source = isRecord(value) ? value : undefined
      const rebuilt: Record<string, unknown> = {}
      if (source !== undefined) {
        for (const [key, entry] of Object.entries(source)) {
          if (key in properties) continue
          rebuilt[key] = entry
        }
      }
      for (const [key, child] of Object.entries(properties)) {
        const stripped = walk(child, source?.[key], [...path, key], secrets)
        if (stripped !== undefined) rebuilt[key] = stripped
      }
      return source === undefined && Object.keys(rebuilt).length === 0 ? value : rebuilt
    }
    case 'dict': {
      if (!isRecord(value)) return value
      const rebuilt: Record<string, unknown> = {}
      for (const [key, entry] of Object.entries(value)) {
        const stripped = walk(node.inner, entry, [...path, key], secrets)
        if (stripped !== undefined) rebuilt[key] = stripped
      }
      return rebuilt
    }
    case 'array': {
      if (!Array.isArray(value)) return value
      return value.map((entry, index) => walk(node.inner, entry, [...path, String(index)], secrets))
    }
    case 'tuple': {
      if (!Array.isArray(value)) return value
      const members = node.list ?? []
      return value.map((entry, index) => {
        const member = members[index] ?? members[members.length - 1]
        return member === undefined ? entry : walk(member, entry, [...path, String(index)], secrets)
      })
    }
    case 'transform':
      // Unwrap the wrapped schema so a secret declared on a field inside a
      // transform (e.g. transform(object({ key: secret() }))) is still stripped
      // instead of passing through verbatim.
      return walk(node.inner, value, path, secrets)
    case 'lazy':
      return walk(resolveLazy(node), value, path, secrets)
    case 'union':
    case 'intersect': {
      const members = node.list ?? []
      if (members.some(containsSecret)) {
        throw new RedactionError(
          `settings redaction: a secret is declared inside a ${node.type} member at "${path.join('.')}"; ` +
          'redaction cannot locate it positionally, move the field into an object/array/dict container',
        )
      }
      // No member tree declares a secret, so the value cannot carry a
      // schema-declared secret; this also covers schemastery types
      // implemented as unions (e.g. `date`).
      return value
    }
    case 'string':
    case 'number':
    case 'boolean':
    case 'const':
    case 'any':
    case 'never':
    case 'bitset':
    case 'function':
    case 'date':
    case 'regExp':
    case 'arrayBuffer':
    case 'natural':
    case 'percent':
      // Leaf nodes carry no child structure; only `meta.role` can make them
      // secret, and that was handled at the entry check.
      return value
    default:
      throw new RedactionError(
        `settings redaction: cannot traverse schema node type "${String(node.type)}" at "${path.join('.')}"; ` +
        'fail-closed — add explicit handling for this node type',
      )
  }
}

/**
 * Remove every `role('secret')` field a schema declares from a value. The
 * walker follows `object`, `dict`, `array`, `tuple`, and unwraps `transform` and
 * `lazy`; a secret declared on a field reachable through those containers is
 * stripped. A secret buried inside a union/intersection member, or a schema
 * node type this walker cannot traverse, throws {@link RedactionError}
 * (fail-closed) instead of leaking the value. The input is never mutated.
 * @param schema - live schemastery schema describing the value.
 * @param value - the value to strip; `undefined` yields an empty record with
 *   object-property secret slots still enumerated.
 * @returns the stripped detached value and the ordered secret positions.
 */
export function redactSecrets(schema: z<never>, value: unknown): RedactedValue {
  const secrets: RedactedSecret[] = []
  const stripped = walk(schema, value, [], secrets)
  return { value: stripped, secrets }
}
