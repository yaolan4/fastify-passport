/**
 * Demo server showcasing @fastify/passport programmatic authentication.
 *
 * Demonstrates:
 *   1. Conditional authentication — trying multiple strategies in sequence
 *   2. Custom error handling — using AuthResult for richer error responses
 *   3. Observability — exposing request.authContext for metrics/logging
 *
 * Run: npx tsx demo/demo-auth-server.ts
 * Test:
 *   curl http://localhost:3000/public
 *   curl http://localhost:3000/profile -H "x-api-key: valid-key-123"
 *   curl http://localhost:3000/profile -H "x-api-key: wrong"
 *   curl http://localhost:3000/profile
 *   curl http://localhost:3000/admin -H "x-api-key: valid-key-123"
 *   curl http://localhost:3000/hook-auth -H "x-api-key: valid-key-123"
 *   curl http://localhost:3000/debug -H "x-api-key: valid-key-123"
 */

import Fastify from 'fastify'
import secureSession from '@fastify/secure-session'
import Authenticator from '../src/Authenticator'
import { Strategy } from '../src/strategies/base'

// ---------------------------------------------------------------------------
// Toy strategies
// ---------------------------------------------------------------------------

/** Checks the x-api-key header */
class ApiKeyStrategy extends Strategy {
  constructor () {
    super('api-key')
  }

  authenticate (request: any) {
    const key = request.headers['x-api-key']
    if (!key) {
      return this.fail('Missing API key', 401)
    }
    if (key === 'valid-key-123') {
      this.success({ id: 'user-42', name: 'Alice', role: 'admin' }, { scope: 'read write' })
    } else {
      this.fail('Invalid API key', 401)
    }
  }
}

/** Checks for a session user (set after login) */
class SessionCheckStrategy extends Strategy {
  constructor () {
    super('session-check')
  }

  authenticate (request: any) {
    if (request.user) {
      this.success(request.user)
    } else {
      this.fail('No active session', 401)
    }
  }
}

// ---------------------------------------------------------------------------
// Server setup
// ---------------------------------------------------------------------------

const fastify = Fastify({ logger: true })
const passport = new Authenticator()

passport.use(new ApiKeyStrategy())
passport.use(new SessionCheckStrategy())
passport.registerUserSerializer(async (user: any) => user)
passport.registerUserDeserializer(async (user: any) => user)

async function main () {
  // Register session and passport plugins
  await fastify.register(secureSession, {
    key: Buffer.alloc(32, 'a-secret-key-for-demo-only------'),
    cookie: { path: '/' }
  })
  await fastify.register(passport.initialize())
  await fastify.register(passport.secureSession())

  // -------------------------------------------
  // 1. Public route (no auth)
  // -------------------------------------------
  fastify.get('/public', async () => {
    return { message: 'This is a public endpoint. No authentication required.' }
  })

  // -------------------------------------------
  // 2. Conditional authentication (programmatic)
  //    Tries session first, then API key fallback
  // -------------------------------------------
  fastify.get('/profile', async (request, reply) => {
    const result = await passport.authenticateRequest(
      ['session-check', 'api-key'],
      request,
      reply
    )

    if (!result.ok) {
      return reply.code(result.statusCode || 401).send({
        error: 'Authentication failed',
        strategies_attempted: result.strategy,
        challenges: result.challenges
      })
    }

    return {
      message: `Hello, ${(result.user as any)?.name}!`,
      authenticated_via: result.strategy
    }
  })

  // -------------------------------------------
  // 3. Custom error handling
  //    Different responses based on WHY auth failed
  // -------------------------------------------
  fastify.get('/admin', async (request, reply) => {
    const result = await passport.authenticateRequest('api-key', request, reply)

    if (!result.ok) {
      if (result.challenges?.includes('Missing API key')) {
        return reply.code(401).send({
          error: 'API key required',
          hint: 'Pass your API key in the x-api-key header'
        })
      }
      if (result.challenges?.includes('Invalid API key')) {
        return reply.code(403).send({
          error: 'Invalid API key',
          hint: 'Check that your API key is correct'
        })
      }
      return reply.code(result.statusCode || 401).send({ error: 'Unauthorized' })
    }

    const user = result.user as any
    if (user?.role !== 'admin') {
      return reply.code(403).send({ error: 'Admin access required' })
    }

    return { message: 'Welcome to the admin panel', user: user.name }
  })

  // -------------------------------------------
  // 4. Hook-based authentication (existing approach)
  //    Demonstrates backward compatibility
  // -------------------------------------------
  fastify.get('/hook-auth', {
    preValidation: passport.authenticate('api-key')
  }, async (request) => {
    return {
      message: `Authenticated via hook: ${(request.user as any)?.name}`,
      authContext: request.authContext
    }
  })

  // -------------------------------------------
  // 5. Observability endpoint
  //    Shows authContext timing and strategy info
  // -------------------------------------------
  fastify.get('/debug', async (request, reply) => {
    const result = await passport.authenticateRequest(
      ['session-check', 'api-key'],
      request,
      reply
    )

    return {
      authResult: {
        ok: result.ok,
        strategy: result.strategy
      },
      authContext: request.authContext
    }
  })

  // Start server
  await fastify.listen({ port: 3000 })
  console.log(`
Demo server running at http://localhost:3000

Try these:
  curl http://localhost:3000/public
  curl http://localhost:3000/profile -H "x-api-key: valid-key-123"
  curl http://localhost:3000/profile -H "x-api-key: wrong"
  curl http://localhost:3000/profile
  curl http://localhost:3000/admin -H "x-api-key: valid-key-123"
  curl http://localhost:3000/admin
  curl http://localhost:3000/hook-auth -H "x-api-key: valid-key-123"
  curl http://localhost:3000/debug -H "x-api-key: valid-key-123"
`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
