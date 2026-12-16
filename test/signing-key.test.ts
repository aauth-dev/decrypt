// This service's own ML-DSA-65 key (SIGNING_KEY_ML_DSA_65; RFC 9964, kty
// AKP). When it is set (vitest.config.ts) it signs the agent token and is
// published at /.well-known/jwks.json next to the Ed25519 SIGNING_KEY. When
// it is not, the Worker behaves as before: one Ed25519 key, Ed25519 agent
// tokens. Either way the requests are signed with AGENT_KEY (RS256, 2048-bit
// modulus), the cnf key. An Ed25519 AGENT_KEY, the key it replaces, still
// works until the secret is swapped.
import { beforeAll, describe, expect, it } from 'vitest'
import { SELF, createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test'
import { clearMetadataCache } from '@aauth/resource'
import { calculateThumbprint } from '@hellocoop/httpsig'
import { CompactEncrypt, decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from 'jose'
import worker from '../src/index'
import { agentToken, resetAgentTokenCache } from '../src/agent-identity'
import { cnfPublicJwk } from '../src/crypto'
import type { Env } from '../src/types'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

type Jwk = JsonWebKey & { kid: string; alg: string; pub?: string; priv?: string }
interface Key { kid: string; jwk: JsonWebKey }

/** The env of a deploy without the secret. */
const withoutMlDsa = (): Env => ({ ...env, SIGNING_KEY_ML_DSA_65: undefined })

/** The Ed25519 AGENT_KEY that RS256 replaces (the old test key). */
const ED25519_AGENT_KEY = JSON.stringify({"crv":"Ed25519","d":"rJY5TCP27fRqKKP61WOyCcivxPN1SRWqsVQ6Z5N4mno","x":"KAi9p0ZVmW2qWSrLpw1FSLvGNW9OR7BmuME3_7UukqY","kty":"OKP","alg":"Ed25519"})

/** The env of a deploy whose AGENT_KEY is still Ed25519. */
const withEd25519AgentKey = (): Env => ({ ...env, AGENT_KEY: ED25519_AGENT_KEY })

/** AGENT_KEY's public half as cnf.jwk: kty, alg, n and e only. */
const rsaCnf = (): JsonWebKey => {
  const { n, e } = JSON.parse(env.AGENT_KEY) as JsonWebKey
  return { kty: 'RSA', alg: 'RS256', n, e }
}

/** An RSA private JWK as JSON, with the given modulus length and alg. */
async function rsaKey(modulusLength: number, alg?: string): Promise<string> {
  const { privateKey } = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const jwk = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey
  return JSON.stringify({ ...jwk, alg })
}

/** The Worker under test, called with `e` instead of the configured env. */
async function fetchWith(e: Env, url: string, init?: RequestInit): Promise<Response> {
  const ctx = createExecutionContext()
  const res = await worker.fetch(new Request(url, init), e, ctx)
  await waitOnExecutionContext(ctx)
  return res
}

const jwksOf = async (res: Response) => ((await res.json()) as { keys: Jwk[] }).keys

let ps: FakePS
let secret: FakeSecret
let counter = 0

/** Encrypt {text} to `agent`'s current key and put it in their inbox at the fake messaging service. */
async function deliver(agent: Agent, text: string): Promise<string> {
  const { body: key } = await agent.json<Key>('GET', '/key')
  const jwe = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ text })))
    .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: key.kid })
    .encrypt(await importJWK(key.jwk as never, 'ECDH-ES'))
  const id = `msg_sk${String(++counter).padStart(20, '0')}_000`
  secret.inbox.set(id, { id, sub: await ps.sub(agent.person, SECRET), from: 'mailto:Alice@example.com', to: `mailto:${agent.person.email}`, jwe, state: 'new' })
  return id
}

beforeAll(async () => {
  ps = await new FakePS(PS).init()
  secret = new FakeSecret(ps)
  clearMetadataCache()
})

describe('jwks.json', () => {
  it('with SIGNING_KEY_ML_DSA_65: the Ed25519 key, then the ML-DSA-65 key as kty, alg, kid, pub', async () => {
    const keys = await jwksOf(await SELF.fetch(`${RESOURCE}/.well-known/jwks.json`))
    expect(keys).toHaveLength(2)
    expect(keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519' })
    expect(keys[0].d).toBeUndefined()
    const secretJwk = JSON.parse(env.SIGNING_KEY_ML_DSA_65!) as Jwk
    expect(keys[1]).toEqual({ kty: 'AKP', alg: 'ML-DSA-65', kid: secretJwk.kid, pub: secretJwk.pub })
    // The kid is the RFC 9964 thumbprint over alg, kty, pub.
    expect(await calculateThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub: secretJwk.pub } as JsonWebKey)).toBe(keys[1].kid)
  })

  it('without it: the Ed25519 key only, as before', async () => {
    const keys = await jwksOf(await fetchWith(withoutMlDsa(), `${RESOURCE}/.well-known/jwks.json`))
    expect(keys).toHaveLength(1)
    expect(keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519', key_ops: ['verify'] })
  })
})

describe('the agent token', () => {
  it('with SIGNING_KEY_ML_DSA_65: ML-DSA-65, and it verifies with the published key', async () => {
    resetAgentTokenCache()
    const jwt = await agentToken(env)
    const header = decodeProtectedHeader(jwt)
    expect(header).toMatchObject({ alg: 'ML-DSA-65', typ: 'aa-agent+jwt' })
    const key = (await jwksOf(await SELF.fetch(`${RESOURCE}/.well-known/jwks.json`))).find((k) => k.kid === header.kid)!
    expect(key.kty).toBe('AKP')
    const { payload } = await jwtVerify(jwt, await importJWK({ kty: key.kty, alg: key.alg, pub: key.pub } as never, 'ML-DSA-65'), { issuer: RESOURCE })
    expect(payload.sub).toBe('aauth:read@decrypt.aauth.dev')
    // The cnf key, and so the request signatures, are AGENT_KEY (RS256).
    expect((decodeJwt(jwt).cnf as { jwk: JsonWebKey }).jwk).toEqual(rsaCnf())
  })

  it('without it: Ed25519, as before', async () => {
    resetAgentTokenCache()
    const e = withoutMlDsa()
    const jwt = await agentToken(e)
    const header = decodeProtectedHeader(jwt)
    expect(header.alg).toBe('Ed25519')
    const [key] = await jwksOf(await fetchWith(e, `${RESOURCE}/.well-known/jwks.json`))
    expect(header.kid).toBe(key.kid)
    const { kty, crv, x } = key
    await jwtVerify(jwt, await importJWK({ kty, crv, x } as never, 'Ed25519'), { issuer: RESOURCE })
  })

  it('the per-isolate cache does not hand out a token signed with the other key', async () => {
    resetAgentTokenCache()
    expect(decodeProtectedHeader(await agentToken(env)).alg).toBe('ML-DSA-65')
    expect(decodeProtectedHeader(await agentToken(withoutMlDsa())).alg).toBe('Ed25519')
    expect(decodeProtectedHeader(await agentToken(env)).alg).toBe('ML-DSA-65')
  })

  it('the per-isolate cache does not hand out a token whose cnf is another AGENT_KEY', async () => {
    resetAgentTokenCache()
    const cnfOf = async (e: Env) => (decodeJwt(await agentToken(e)).cnf as { jwk: JsonWebKey }).jwk
    expect(await cnfOf(env)).toEqual(rsaCnf())
    expect(await cnfOf(withEd25519AgentKey())).toMatchObject({ kty: 'OKP', crv: 'Ed25519' })
    expect(await cnfOf(env)).toEqual(rsaCnf())
  })
})

describe('AGENT_KEY, the cnf key', () => {
  it('RS256: cnf.jwk carries kty, alg, n and e, and none of the private members', () => {
    const cnf = cnfPublicJwk(env.AGENT_KEY)
    expect(Object.keys(cnf).sort()).toEqual(['alg', 'e', 'kty', 'n'])
    expect(cnf).toEqual(rsaCnf())
  })

  it('Ed25519, the key RS256 replaces: kty, crv, x and alg, as before', () => {
    const { x } = JSON.parse(ED25519_AGENT_KEY) as JsonWebKey
    expect(cnfPublicJwk(ED25519_AGENT_KEY)).toEqual({ kty: 'OKP', crv: 'Ed25519', x, alg: 'Ed25519' })
  })

  it('refuses an RSA key without alg RS256 or under 2048 bits', async () => {
    expect(() => cnfPublicJwk(JSON.stringify({ ...JSON.parse(env.AGENT_KEY), alg: undefined }))).toThrow(/alg RS256/)
    expect(() => cnfPublicJwk(JSON.stringify({ ...JSON.parse(env.AGENT_KEY), alg: 'PS256' }))).toThrow(/alg RS256/)
    const short = await rsaKey(1024, 'RS256')
    expect(() => cnfPublicJwk(short)).toThrow(/1024 bits is under 2048/)
    expect(cnfPublicJwk(await rsaKey(3072, 'RS256'))).toMatchObject({ kty: 'RSA', alg: 'RS256' })
  })

  it('refuses a key type that is not a cnf key', () => {
    expect(() => cnfPublicJwk(env.SIGNING_KEY_ML_DSA_65!)).toThrow(/kty AKP is not a cnf key/)
  })
})

describe('the chain (readMessage, rotateKey)', () => {
  it('with SIGNING_KEY_ML_DSA_65: the PS gets an ML-DSA-65 agent token and verifies it at jwks_uri; the requests are RS256 (AGENT_KEY)', async () => {
    resetAgentTokenCache()
    const dave = await new Agent(ps, { handle: 'dave', email: 'dave@example.com' }, RESOURCE).init()
    const id = await deliver(dave, 'ML-DSA-65 agent token')
    const { status, body } = await dave.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
    expect(status).toBe(200)
    expect(body.text).toBe('ML-DSA-65 agent token')
    expect(decodeProtectedHeader(ps.lastAgentToken!).alg).toBe('ML-DSA-65')
    expect(ps.lastAgentCnf).toEqual(rsaCnf())
    expect(secret.agentIds.at(-1)).toBe('aauth:read@decrypt.aauth.dev')

    // rotateKey called by an agent chains to setPublicKey with the same agent token.
    const before = ps.personTokenRequests
    const rotated = await dave.json<Key>('POST', '/key', { body: { resource: SECRET } })
    expect(rotated.status).toBe(200)
    expect(ps.personTokenRequests).toBe(before + 1)
    expect(decodeProtectedHeader(ps.lastAgentToken!).alg).toBe('ML-DSA-65')
  })

  it('without it: the PS gets an Ed25519 agent token, as before', async () => {
    resetAgentTokenCache()
    const e = withoutMlDsa()
    const erin = await new Agent(ps, { handle: 'erin', email: 'erin@example.com' }, RESOURCE).init()
    erin.fetcher = (url, init) => fetchWith(e, url, init)
    const id = await deliver(erin, 'Ed25519 agent token')
    const { status, body } = await erin.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
    expect(status).toBe(200)
    expect(body.text).toBe('Ed25519 agent token')
    expect(decodeProtectedHeader(ps.lastAgentToken!).alg).toBe('Ed25519')
    expect(ps.lastAgentCnf).toEqual(rsaCnf())
  })

  it('with an Ed25519 AGENT_KEY (before the secret is swapped): readMessage still works, cnf Ed25519', async () => {
    resetAgentTokenCache()
    const e = withEd25519AgentKey()
    const fay = await new Agent(ps, { handle: 'fay', email: 'fay@example.com' }, RESOURCE).init()
    fay.fetcher = (url, init) => fetchWith(e, url, init)
    const id = await deliver(fay, 'Ed25519 cnf')
    const { status, body } = await fay.json<{ text: string }>('POST', '/read', { body: { id, resource: SECRET } })
    expect(status).toBe(200)
    expect(body.text).toBe('Ed25519 cnf')
    expect(ps.lastAgentCnf).toMatchObject({ kty: 'OKP', crv: 'Ed25519', x: (JSON.parse(ED25519_AGENT_KEY) as JsonWebKey).x })
    resetAgentTokenCache()
  })
})
