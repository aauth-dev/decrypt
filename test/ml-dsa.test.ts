// AAuth requires every party to verify RS256 and ML-DSA-65 (RFC 9964, kty
// AKP). Here the person server signs with ML-DSA-65 and the agent's cnf key
// is RS256 with a 2048-bit key: getKey, readMessage end to end (the presented
// person token, the chain, the chained person token) and again with an
// ML-DSA-65 (AKP) cnf key (@aauth/resource 3.2.0), the 2048-bit floor on
// RSA request signatures (@hellocoop/httpsig, RFC 7518 §3.3), and a
// revocation the PS signs with its ML-DSA-65 key (jwks_uri scheme). ML-DSA
// needs the webcrypto_modern_algorithms compatibility flag (wrangler.jsonc).
import { beforeAll, describe, expect, it } from 'vitest'
import { clearMetadataCache } from '@aauth/resource'
import { CompactEncrypt, decodeJwt, decodeProtectedHeader, importJWK } from 'jose'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

const BOB = { handle: 'bob', email: 'bob@example.com' }

let ps: FakePS
let secret: FakeSecret
let bob: Agent

interface Key { kid: string; jwk: JsonWebKey }

/** Past auth, a body with no id is refused with 400. */
const emptyRead = (agent: Agent, jwt: string) => agent.signed(jwt, 'POST', `${RESOURCE}/read`, { body: {} })

beforeAll(async () => {
  // PS is in REVOCATION_ISSUERS (vitest.config.ts).
  ps = await new FakePS(PS, 'ML-DSA-65').init()
  secret = new FakeSecret(ps)
  bob = await new Agent(ps, BOB, RESOURCE, undefined, 'RS256').init()
  clearMetadataCache()
})

describe('an ML-DSA-65 person server and an RS256 agent key', () => {
  it('getKey and readMessage: the person token, the chain and the chained person token are ML-DSA-65; the requests are RS256', async () => {
    const pt = await ps.personToken(BOB, bob.key)
    expect(decodeProtectedHeader(pt).alg).toBe('ML-DSA-65')
    expect((decodeJwt(pt).cnf as { jwk: JsonWebKey }).jwk).toMatchObject({ kty: 'RSA', alg: 'RS256' })

    const { status: keyStatus, body: key } = await bob.json<Key>('GET', '/key')
    expect(keyStatus).toBe(200)
    const jwe = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ text: 'post-quantum' })))
      .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: key.kid })
      .encrypt(await importJWK(key.jwk as never, 'ECDH-ES'))
    const id = 'msg_mldsa0000000000000001_000'
    secret.inbox.set(id, { id, sub: await ps.sub(BOB, SECRET), from: 'mailto:Alice@example.com', to: 'mailto:bob@example.com', jwe, state: 'new' })

    const { status, body } = await bob.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
    expect(status).toBe(200)
    expect(body.text).toBe('post-quantum')
    expect(secret.seen.at(-1)).toBe(await ps.sub(BOB, SECRET))
    expect(secret.agentIds.at(-1)).toBe('aauth:read@decrypt.aauth.dev')
  })

  it('getKey and readMessage with an ML-DSA-65 (AKP) cnf.jwk: the requests are ML-DSA-65 too', async () => {
    const carol = { handle: 'carol', email: 'carol@example.com' }
    const pq = await new Agent(ps, carol, RESOURCE, undefined, 'ML-DSA-65').init()
    const cnf = (decodeJwt(await ps.personToken(carol, pq.key)).cnf as { jwk: JsonWebKey & { pub?: string } }).jwk
    expect(cnf).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65', pub: expect.any(String) })

    const { status: keyStatus, body: key } = await pq.json<Key>('GET', '/key')
    expect(keyStatus).toBe(200)
    const jwe = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ text: 'post-quantum cnf' })))
      .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: key.kid })
      .encrypt(await importJWK(key.jwk as never, 'ECDH-ES'))
    const id = 'msg_mldsa0000000000000002_000'
    secret.inbox.set(id, { id, sub: await ps.sub(carol, SECRET), from: 'mailto:Alice@example.com', to: 'mailto:carol@example.com', jwe, state: 'new' })

    const { status, body } = await pq.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
    expect(status).toBe(200)
    expect(body.text).toBe('post-quantum cnf')
  })

  it('refuses an RS256 request signature made with a 1024-bit key', async () => {
    const weak = await new Agent(ps, BOB, RESOURCE, undefined, 'RS256', 1024).init()
    const res = await emptyRead(weak, await ps.personToken(BOB, weak.key))
    expect(res.status).toBe(401)
    const body = (await res.json()) as { error: string; detail: string }
    expect(body.error).toBe('signature_verification_failed')
    expect(body.detail).toContain('RSA modulus is 1024 bits')
  })

  it('a revocation the PS signs with its ML-DSA-65 key takes effect', async () => {
    const pt = await ps.personToken(BOB, bob.key)
    expect((await emptyRead(bob, pt)).status).toBe(400)
    const { jti, exp } = decodeJwt(pt)
    expect((await ps.revoke(`${RESOURCE}/aauth/revoke`, { jti, exp })).status).toBe(200)
    const after = await emptyRead(bob, pt)
    expect(after.status).toBe(401)
    expect(after.headers.get('signature-error')).toBe('error=revoked_jwt')
  })
})
