import { createHash } from 'node:crypto'
import { defineConfig } from 'vitest/config'
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin'

const TEST_SIGNING_KEY = JSON.stringify({
  kty: 'OKP', crv: 'Ed25519',
  d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  alg: 'Ed25519',
})
// Deterministic test KEK (32 zero-ish bytes); the deployed KEK is a secret.
export const TEST_KEK = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8'

/** SIGNING_KEY_ML_DSA_65 (kty AKP, RFC 9964): a fresh key per run, in the secret's shape. */
async function testMlDsaKey(): Promise<string> {
  const { privateKey } = (await crypto.subtle.generateKey({ name: 'ML-DSA-65' } as unknown as Algorithm, true, ['sign', 'verify'])) as CryptoKeyPair
  const { kty, alg, pub, priv } = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey & { pub: string; priv: string }
  const kid = createHash('sha256').update(JSON.stringify({ alg, kty, pub })).digest('base64url')
  return JSON.stringify({ kty, alg, kid, pub, priv })
}

/** AGENT_KEY (RS256, 2048-bit modulus): a fresh key per run, in the shape scripts/generate-agent-key.mjs makes. */
async function testAgentKey(): Promise<string> {
  const { privateKey } = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const { kty, n, e, d, p, q, dp, dq, qi } = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey
  const kid = createHash('sha256').update(JSON.stringify({ e, kty, n })).digest('base64url')
  return JSON.stringify({ kty, alg: 'RS256', kid, n, e, d, p, q, dp, dq, qi })
}

export default defineConfig(async () => {
  const migrations = await readD1Migrations('migrations')
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: './wrangler.jsonc' },
        // DEFAULT_RESOURCE is the fake messaging service, not a production host: the default comes from config.
        miniflare: { bindings: { SIGNING_KEY: TEST_SIGNING_KEY, SIGNING_KEY_ML_DSA_65: await testMlDsaKey(), AGENT_KEY: await testAgentKey(), KEK: TEST_KEK, DEFAULT_RESOURCE: 'https://secret.fake.test', REVOCATION_ISSUERS: 'https://ps.fake.test,https://ps-ml-dsa-44.fake.test,https://ps-ml-dsa-87.fake.test', TEST_MIGRATIONS: migrations } },
      }),
    ],
    test: { include: ['test/**/*.test.ts'], setupFiles: ['./test/apply-migrations.ts'] },
  }
})
