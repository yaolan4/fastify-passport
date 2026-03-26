/**
 * Request-scoped authentication context for observability.
 * Safe for logging — contains no tokens, passwords, or full user objects.
 */
export interface AuthContext {
  /** Strategy name on success, array of all attempted strategy names on rejection */
  strategy: string | string[]
  /** How long authentication took in milliseconds */
  elapsedMs: number
  /** Whether the request was authenticated or rejected */
  status: 'authenticated' | 'rejected'
  /** Safe user identifier extracted from user.id or user._id (not the full user object) */
  userId?: string
  /** OAuth/Bearer scopes extracted from strategy info, if available */
  scopes?: string[]
  /** Number of strategies attempted */
  attempts: number
}

/**
 * Extract a safe user ID string from a user object.
 * Checks user.id and user._id, returns undefined if neither exists.
 */
export function extractUserId (user: any): string | undefined {
  if (user == null) return undefined
  const id = user.id ?? user._id
  if (id == null) return undefined
  return String(id)
}

/**
 * Extract scopes from strategy info object.
 * Handles info.scope as a space-separated string (OAuth convention) or as an array.
 */
export function extractScopes (info: any): string[] | undefined {
  if (info == null) return undefined
  const scope = info.scope
  if (scope == null) return undefined
  if (Array.isArray(scope)) return scope.map(String)
  if (typeof scope === 'string') return scope.split(/\s+/).filter(Boolean)
  return undefined
}
