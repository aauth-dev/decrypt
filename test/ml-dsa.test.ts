// Every AAuth verifier accepts RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87
// (RFC 9964, kty AKP). For each ML-DSA set, the person server signs with it
// and the agent's cnf key is RS256 with a 2048-bit key: getKey, readMessage
// end to end (the presented person token, the chain, the chained person
// token) and again with an AKP cnf key of the same set (@aauth/resource
// 3.2.0), the 2048-bit floor on RSA request signatures (@hellocoop/httpsig,
// RFC 7518 §3.3), and a revocation the PS signs with its ML-DSA key
// (jwks_uri scheme). ML-DSA needs the webcrypto_modern_algorithms
// compatibility flag (wrangler.jsonc).
import { beforeAll, describe, expect, it } from 'vitest'
import { clearMetadataCache } from '@aauth/resource'
import { CompactEncrypt, decodeJwt, decodeProtectedHeader, importJWK } from 'jose'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

const BOB = { handle: 'bob', email: 'bob@example.com' }

// One PS per set. The revocation endpoint caches a PS's JWKS (httpsig, 60 s
// refetch floor), so a new key at the same issuer would be an unknown kid
// there. All three are in REVOCATION_ISSUERS (vitest.config.ts).
const ISSUERS = { 'ML-DSA-44': 'https://ps-ml-dsa-44.fake.test', 'ML-DSA-65': PS, 'ML-DSA-87': 'https://ps-ml-dsa-87.fake.test' } as const

interface Key { kid: string; jwk: JsonWebKey }

/** Past auth, a body with no id is refused with 400. */
const emptyRead = (agent: Agent, jwt: string) => agent.signed(jwt, 'POST', `${RESOURCE}/read`, { body: {} })

for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
  describe(`an ${alg} person server and an RS256 agent key`, () => {
    let ps: FakePS
    let secret: FakeSecret
    let bob: Agent

    beforeAll(async () => {
      ps = await new FakePS(ISSUERS[alg], alg).init()
      secret = new FakeSecret(ps)
      bob = await new Agent(ps, BOB, RESOURCE, undefined, 'RS256').init()
      clearMetadataCache()
    })

    it(`getKey and readMessage: the person token, the chain and the chained person token are ${alg}; the requests are RS256`, async () => {
      const pt = await ps.personToken(BOB, bob.key)
      expect(decodeProtectedHeader(pt).alg).toBe(alg)
      expect((decodeJwt(pt).cnf as { jwk: JsonWebKey }).jwk).toMatchObject({ kty: 'RSA', alg: 'RS256' })

      const { status: keyStatus, body: key } = await bob.json<Key>('GET', '/key')
      expect(keyStatus).toBe(200)
      const jwe = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ text: 'post-quantum' })))
        .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: key.kid })
        .encrypt(await importJWK(key.jwk as never, 'ECDH-ES'))
      const id = `msg_${alg}_000000000001_000`
      secret.inbox.set(id, { id, sub: await ps.sub(BOB, SECRET), from: 'mailto:Alice@example.com', to: 'mailto:bob@example.com', jwe, state: 'new' })

      const { status, body } = await bob.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
      expect(status).toBe(200)
      expect(body.text).toBe('post-quantum')
      expect(secret.seen.at(-1)).toBe(await ps.sub(BOB, SECRET))
      expect(secret.agentIds.at(-1)).toBe('aauth:read@decrypt.aauth.dev')
    })

    it(`getKey and readMessage with an ${alg} (AKP) cnf.jwk: the requests are ${alg} too`, async () => {
      const carol = { handle: 'carol', email: 'carol@example.com' }
      const pq = await new Agent(ps, carol, RESOURCE, undefined, alg).init()
      const cnf = (decodeJwt(await ps.personToken(carol, pq.key)).cnf as { jwk: JsonWebKey & { pub?: string } }).jwk
      expect(cnf).toMatchObject({ kty: 'AKP', alg, pub: expect.any(String) })

      const { status: keyStatus, body: key } = await pq.json<Key>('GET', '/key')
      expect(keyStatus).toBe(200)
      const jwe = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ text: 'post-quantum cnf' })))
        .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: key.kid })
        .encrypt(await importJWK(key.jwk as never, 'ECDH-ES'))
      const id = `msg_${alg}_000000000002_000`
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

    it(`a revocation the PS signs with its ${alg} key takes effect`, async () => {
      const pt = await ps.personToken(BOB, bob.key)
      expect((await emptyRead(bob, pt)).status).toBe(400)
      const { jti, exp } = decodeJwt(pt)
      expect((await ps.revoke(`${RESOURCE}/aauth/revoke`, { jti, exp })).status).toBe(200)
      const after = await emptyRead(bob, pt)
      expect(after.status).toBe(401)
      expect(after.headers.get('signature-error')).toBe('error=revoked_jwt')
    })
  })
}
