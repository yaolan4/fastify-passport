import type { PassportUser } from 'fastify'

export interface AuthResult {
  /** Whether authentication succeeded */
  ok: boolean
  /** The name of the strategy that produced this result (on success/error) or all attempted strategies (on failure) */
  strategy: string | string[]
  /** The authenticated user (on success) */
  user?: PassportUser
  /** Additional info provided by the strategy (sensitive fields redacted) */
  info?: unknown
  /** HTTP status code to use for the response (on failure) */
  statusCode?: number
  /** Error if a strategy encountered an internal error */
  error?: Error
  /** WWW-Authenticate challenge strings from failed strategies */
  challenges?: string[]
}

const SENSITIVE_KEYS = ['token', 'accessToken', 'refreshToken', 'password', 'secret', 'credentials']

export function sanitizeInfo (info: unknown): unknown {
  if (!info || typeof info !== 'object') return info
  const cleaned = { ...(info as Record<string, unknown>) }
  for (const key of SENSITIVE_KEYS) {
    if (key in cleaned) {
      cleaned[key] = '[REDACTED]'
    }
  }
  return cleaned
}
