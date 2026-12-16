export interface Env {
  SERVICE: string
  ORIGIN: string
  DEFAULT_RESOURCE: string // the messaging service readMessage and rotateKey talk to when the caller names none (Q7)
  KEK: string // 32 bytes base64url, secret
  SIGNING_KEY: string // Ed25519 private JWK (JSON), secret: signs the agent token
  SIGNING_KEY_ML_DSA_65?: string // ML-DSA-65 private JWK (JSON, kty AKP, RFC 9964), secret: when set, signs the agent token instead of SIGNING_KEY
  AGENT_KEY: string // RS256 (2048-bit) private JWK (JSON), secret: signs requests made as an intermediary (readMessage, rotateKey); its public half is cnf
  DB: D1Database
  REVOCATION: KVNamespace // the revocation list (revocation.ts)
  REVOCATION_ISSUERS?: string // comma-separated servers whose revocations are honoured; unset = revocation.ts DEFAULT_REVOCATION_ISSUERS
  ASSETS?: Fetcher
  EVENTS_QUEUE?: Queue
}

export interface Identity {
  iss: string
  sub: string
  kind: 'person' | 'auth'
  /** the presented token, verbatim: the upstream_token when readMessage or rotateKey chains */
  jwt: string
  thumbprint: string
  /** the agent the token was issued to (aauth:local@domain), when the Person Server says: rotateKey uses it to see the messaging service calling (5b) */
  agent_id?: string
}

export type HonoEnv = { Bindings: Env; Variables: { identity: Identity; rawBody: Uint8Array | undefined } }

export interface KeyRow {
  ps_iss: string
  ps_sub: string
  kid: string
  alg: string
  private_jwk: string
  public_jwk: string
  created_at: string
  retired_at: string | null
  purge_after: string | null
}
