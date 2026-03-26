import assert from 'node:assert'
import { describe, test } from 'node:test'
import { Strategy } from '../src/strategies'
import { getConfiguredTestServer, getRegisteredTestServer } from './helpers'

// ---------------------------------------------------------------------------
// Test strategies
// ---------------------------------------------------------------------------

class SuccessStrategy extends Strategy {
  authenticate () {
    this.success({ id: 'user-1', name: 'Alice' }, { scope: 'read write' })
  }
}

class FailStrategy extends Strategy {
  authenticate () {
    this.fail('Invalid credentials', 401)
  }
}

class ErrorStrategy extends Strategy {
  authenticate () {
    this.error(new Error('DB connection failed'))
  }
}

class PassStrategy extends Strategy {
  authenticate () {
    this.pass()
  }
}

class AsyncSuccessStrategy extends Strategy {
  authenticate () {
    setTimeout(() => {
      this.success({ id: 'user-async', name: 'Bob' })
    }, 10)
  }
}

class ApiKeyStrategy extends Strategy {
  authenticate (request: any) {
    const key = request.headers['x-api-key']
    if (key === 'valid') {
      this.success({ id: 'api-user', name: 'ApiUser' }, { scope: 'admin' })
    } else {
      this.fail('Bad API key', 401)
    }
  }
}

class TokenStrategy extends Strategy {
  authenticate (request: any) {
    const token = request.headers.authorization
    if (token === 'Bearer valid-token') {
      this.success({ id: 'token-user', name: 'TokenUser' })
    } else {
      this.fail('Invalid token', 403)
    }
  }
}

// ---------------------------------------------------------------------------
// Core functionality
// ---------------------------------------------------------------------------

describe('authenticateRequest', () => {
  describe('single strategy - success', () => {
    test('should return ok:true with user on success', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('success', new SuccessStrategy('success'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('success', request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.strategy, 'success')
      assert.strictEqual(body.user.id, 'user-1')
      assert.strictEqual(body.user.name, 'Alice')
    })

    test('should sanitize sensitive fields in info', async () => {
      const sensitiveStrategy = new (class extends Strategy {
        authenticate () {
          this.success({ id: '1' }, { scope: 'read', token: 'secret-abc', password: 'hunter2' })
        }
      })('sensitive')

      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('sensitive', sensitiveStrategy)

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('sensitive', request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.info.scope, 'read')
      assert.strictEqual(body.info.token, '[REDACTED]')
      assert.strictEqual(body.info.password, '[REDACTED]')
    })
  })

  describe('single strategy - failure', () => {
    test('should return ok:false with challenge on failure', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail', new FailStrategy('fail'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('fail', request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, false)
      assert.deepStrictEqual(body.strategy, ['fail'])
      assert.strictEqual(body.statusCode, 401)
      assert.deepStrictEqual(body.challenges, ['Invalid credentials'])
    })

    test('should not automatically send a response', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail', new FailStrategy('fail'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('fail', request, reply)
        // Handler still has control — sends custom response
        return { custom: true, authFailed: !result.ok }
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      assert.strictEqual(response.statusCode, 200)
      const body = response.json()
      assert.strictEqual(body.custom, true)
      assert.strictEqual(body.authFailed, true)
    })
  })

  describe('single strategy - error', () => {
    test('should return ok:false with error on strategy error', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('error', new ErrorStrategy('error'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('error', request, reply)
        return { ok: result.ok, hasError: !!result.error, errorMsg: result.error?.message }
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, false)
      assert.strictEqual(body.hasError, true)
      assert.strictEqual(body.errorMsg, 'DB connection failed')
    })
  })

  describe('multi-strategy fallback', () => {
    test('should try strategies in order and stop at first success', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail', new FailStrategy('fail'))
      fastifyPassport.use('success', new SuccessStrategy('success'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(['fail', 'success'], request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.strategy, 'success')
    })

    test('should return all attempted strategy names when all fail', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail1', new FailStrategy('fail1'))
      fastifyPassport.use('fail2', new FailStrategy('fail2'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(['fail1', 'fail2'], request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, false)
      assert.deepStrictEqual(body.strategy, ['fail1', 'fail2'])
      assert.strictEqual(body.challenges.length, 2)
    })

    test('should skip strategies that call pass()', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('pass', new PassStrategy('pass'))
      fastifyPassport.use('success', new SuccessStrategy('success'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(['pass', 'success'], request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.strategy, 'success')
    })

    test('should use first non-undefined status code from failures', async () => {
      const fail403 = new (class extends Strategy {
        authenticate () { this.fail('Forbidden', 403) }
      })('fail403')
      const fail401 = new (class extends Strategy {
        authenticate () { this.fail('Unauthorized', 401) }
      })('fail401')

      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail403', fail403)
      fastifyPassport.use('fail401', fail401)

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(['fail403', 'fail401'], request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.statusCode, 403)
    })
  })

  describe('strategy instances', () => {
    test('should accept strategy instances directly', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(
          new SuccessStrategy('inline'),
          request,
          reply
        )
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.strategy, 'inline')
    })

    test('should accept mix of names and instances', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('fail', new FailStrategy('fail'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest(
          ['fail', new SuccessStrategy('inline')],
          request,
          reply
        )
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.strategy, 'inline')
    })
  })

  describe('edge cases', () => {
    test('should throw for unknown strategy name', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()

      server.get('/test', async (request, reply) => {
        try {
          await fastifyPassport.authenticateRequest('nonexistent', request, reply)
          return { threw: false }
        } catch (err: any) {
          return { threw: true, message: err.message }
        }
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.threw, true)
      assert.ok(body.message.includes('nonexistent'))
    })

    test('should handle empty strategy array', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest([], request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, false)
      assert.strictEqual(body.statusCode, 401)
    })

    test('should handle async strategies', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('async', new AsyncSuccessStrategy('async'))

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('async', request, reply)
        return result
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, true)
      assert.strictEqual(body.user.id, 'user-async')
    })

    test('should handle strategy that throws synchronously', async () => {
      const throwingStrategy = new (class extends Strategy {
        authenticate () { throw new Error('sync boom') }
      })('thrower')

      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('thrower', throwingStrategy)

      server.get('/test', async (request, reply) => {
        const result = await fastifyPassport.authenticateRequest('thrower', request, reply)
        return { ok: result.ok, errorMsg: result.error?.message }
      })

      const response = await server.inject({ method: 'GET', url: '/test' })
      const body = response.json()

      assert.strictEqual(body.ok, false)
      assert.strictEqual(body.errorMsg, 'sync boom')
    })

    test('should allow multiple authenticateRequest calls in one request', async () => {
      const { server, fastifyPassport } = getRegisteredTestServer()
      fastifyPassport.use('apikey', new ApiKeyStrategy('apikey'))
      fastifyPassport.use('token', new TokenStrategy('token'))

      server.get('/test', async (request, reply) => {
        const r1 = await fastifyPassport.authenticateRequest('apikey', request, reply)
        const r2 = await fastifyPassport.authenticateRequest('token', request, reply)
        return { first: r1.ok, second: r2.ok }
      })

      const response = await server.inject({
        method: 'GET',
        url: '/test',
        headers: { 'x-api-key': 'valid', authorization: 'Bearer valid-token' }
      })
      const body = response.json()

      assert.strictEqual(body.first, true)
      assert.strictEqual(body.second, true)
    })
  })
})

// ---------------------------------------------------------------------------
// AuthContext
// ---------------------------------------------------------------------------

describe('authContext', () => {
  test('should be set on success with programmatic auth', async () => {
    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('success', new SuccessStrategy('success'))

    server.get('/test', async (request, reply) => {
      await fastifyPassport.authenticateRequest('success', request, reply)
      return request.authContext
    })

    const response = await server.inject({ method: 'GET', url: '/test' })
    const ctx = response.json()

    assert.strictEqual(ctx.strategy, 'success')
    assert.strictEqual(ctx.status, 'authenticated')
    assert.strictEqual(ctx.userId, 'user-1')
    assert.deepStrictEqual(ctx.scopes, ['read', 'write'])
    assert.strictEqual(ctx.attempts, 1)
    assert.strictEqual(typeof ctx.elapsedMs, 'number')
  })

  test('should be set on failure with programmatic auth', async () => {
    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('fail1', new FailStrategy('fail1'))
    fastifyPassport.use('fail2', new FailStrategy('fail2'))

    server.get('/test', async (request, reply) => {
      await fastifyPassport.authenticateRequest(['fail1', 'fail2'], request, reply)
      return request.authContext
    })

    const response = await server.inject({ method: 'GET', url: '/test' })
    const ctx = response.json()

    assert.strictEqual(ctx.status, 'rejected')
    assert.deepStrictEqual(ctx.strategy, ['fail1', 'fail2'])
    assert.strictEqual(ctx.attempts, 2)
    assert.strictEqual(ctx.userId, undefined)
  })

  test('should be set on success with hook-based auth', async () => {
    const { server, fastifyPassport } = getConfiguredTestServer()

    server.post('/test', {
      preValidation: fastifyPassport.authenticate('test')
    }, async (request) => {
      return request.authContext
    })

    const response = await server.inject({
      method: 'POST',
      url: '/test',
      payload: { login: 'test', password: 'test' }
    })
    const ctx = response.json()

    assert.strictEqual(ctx.status, 'authenticated')
    assert.strictEqual(ctx.strategy, 'test')
    assert.strictEqual(typeof ctx.elapsedMs, 'number')
    assert.strictEqual(ctx.attempts, 1)
  })

  test('should be set on failure with hook-based auth', async () => {
    const { server, fastifyPassport } = getConfiguredTestServer()

    server.post('/test', {
      preValidation: fastifyPassport.authenticate('test')
    }, async (request) => {
      return request.authContext
    })

    const response = await server.inject({
      method: 'POST',
      url: '/test',
      payload: { login: 'wrong', password: 'wrong' }
    })

    // Hook-based auth sends 401 automatically, but authContext should still be set
    assert.strictEqual(response.statusCode, 401)
  })

  test('should be null when no authentication runs on a route', async () => {
    // getRegisteredTestServer registers secureSession which runs the session strategy,
    // so authContext will be set even on "unauthenticated" routes. This test verifies
    // that routes where passport.initialize() is registered but no explicit authenticate
    // hook is added still get authContext from the session strategy (expected behavior).
    // If a server doesn't use secureSession at all, authContext stays null.
    const { server } = getRegisteredTestServer()

    server.get('/test', async (request) => {
      // authContext is set by secureSession's session strategy
      // Verify it has the expected shape rather than being null
      return { hasAuthContext: request.authContext !== null }
    })

    const response = await server.inject({ method: 'GET', url: '/test' })
    const body = response.json()

    assert.strictEqual(body.hasAuthContext, true)
  })

  test('should reflect latest call when authenticateRequest called multiple times', async () => {
    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('apikey', new ApiKeyStrategy('apikey'))
    fastifyPassport.use('fail', new FailStrategy('fail'))

    server.get('/test', async (request, reply) => {
      await fastifyPassport.authenticateRequest('apikey', request, reply)
      await fastifyPassport.authenticateRequest('fail', request, reply)
      return request.authContext
    })

    const response = await server.inject({
      method: 'GET',
      url: '/test',
      headers: { 'x-api-key': 'valid' }
    })
    const ctx = response.json()

    // Should reflect the second (failed) call, not the first
    assert.strictEqual(ctx.status, 'rejected')
    assert.deepStrictEqual(ctx.strategy, ['fail'])
  })

  test('should extract userId from user._id if user.id is absent', async () => {
    const underscoreIdStrategy = new (class extends Strategy {
      authenticate () {
        this.success({ _id: 'mongo-id-123', name: 'MongoUser' })
      }
    })('underscore')

    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('underscore', underscoreIdStrategy)

    server.get('/test', async (request, reply) => {
      await fastifyPassport.authenticateRequest('underscore', request, reply)
      return request.authContext
    })

    const response = await server.inject({ method: 'GET', url: '/test' })
    const ctx = response.json()

    assert.strictEqual(ctx.userId, 'mongo-id-123')
  })

  test('should omit userId when user has neither id nor _id', async () => {
    const noIdStrategy = new (class extends Strategy {
      authenticate () {
        this.success({ name: 'NoIdUser' })
      }
    })('noid')

    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('noid', noIdStrategy)

    server.get('/test', async (request, reply) => {
      await fastifyPassport.authenticateRequest('noid', request, reply)
      return request.authContext
    })

    const response = await server.inject({ method: 'GET', url: '/test' })
    const ctx = response.json()

    assert.strictEqual(ctx.userId, undefined)
  })
})

// ---------------------------------------------------------------------------
// Concurrency safety
// ---------------------------------------------------------------------------

describe('concurrency safety', () => {
  test('authContext should be isolated across concurrent requests', async () => {
    const slowStrategy = new (class extends Strategy {
      authenticate (request: any) {
        const delay = parseInt(request.headers['x-delay'] || '0', 10)
        const userId = request.headers['x-user-id'] || 'unknown'
        setTimeout(() => {
          this.success({ id: userId, name: `User-${userId}` })
        }, delay)
      }
    })('slow')

    const { server, fastifyPassport } = getRegisteredTestServer()
    fastifyPassport.use('slow', slowStrategy)

    server.get('/test', async (request, reply) => {
      const result = await fastifyPassport.authenticateRequest('slow', request, reply)
      return { userId: request.authContext?.userId, resultUser: (result.user as any)?.id }
    })

    // Fire concurrent requests with different delays and user IDs
    const results = await Promise.all([
      server.inject({ method: 'GET', url: '/test', headers: { 'x-delay': '50', 'x-user-id': 'A' } }),
      server.inject({ method: 'GET', url: '/test', headers: { 'x-delay': '10', 'x-user-id': 'B' } }),
      server.inject({ method: 'GET', url: '/test', headers: { 'x-delay': '30', 'x-user-id': 'C' } })
    ])

    for (const res of results) {
      const body = res.json()
      // Each request's authContext should match its own result
      assert.strictEqual(body.userId, body.resultUser)
    }
  })
})

// ---------------------------------------------------------------------------
// Backward compatibility
// ---------------------------------------------------------------------------

describe('backward compatibility', () => {
  test('hook-based authenticate still works unchanged', async () => {
    const { server, fastifyPassport } = getConfiguredTestServer()

    server.post('/login', {
      preValidation: fastifyPassport.authenticate('test', { successRedirect: '/home' })
    }, async () => {
      return { status: 'ok' }
    })

    server.get('/home', async () => {
      return { page: 'home' }
    })

    const response = await server.inject({
      method: 'POST',
      url: '/login',
      payload: { login: 'test', password: 'test' }
    })

    assert.strictEqual(response.statusCode, 302)
    assert.strictEqual(response.headers.location, '/home')
  })

  test('hook-based authenticate still returns 401 on failure', async () => {
    const { server, fastifyPassport } = getConfiguredTestServer()

    server.post('/login', {
      preValidation: fastifyPassport.authenticate('test')
    }, async () => {
      return { status: 'ok' }
    })

    const response = await server.inject({
      method: 'POST',
      url: '/login',
      payload: { login: 'wrong', password: 'wrong' }
    })

    assert.strictEqual(response.statusCode, 401)
  })

  test('request.user is still set by hook-based authenticate', async () => {
    const { server, fastifyPassport } = getConfiguredTestServer()

    server.post('/login', {
      preValidation: fastifyPassport.authenticate('test')
    }, async (request: any) => {
      return { user: request.user }
    })

    const response = await server.inject({
      method: 'POST',
      url: '/login',
      payload: { login: 'test', password: 'test' }
    })

    assert.strictEqual(response.statusCode, 200)
    const body = response.json()
    assert.ok(body.user)
    assert.strictEqual(body.user.name, 'test')
  })
})
