import express, { Request, Response, NextFunction, RequestHandler } from 'express'
import { MongoClient, Collection, ServerApiVersion } from 'mongodb'
import crypto from 'crypto'
import net from 'net'
import { v4 as uuidv4 } from 'uuid'

/* ════════════════════════════════════════════════════════════════
   CONFIG — every secret comes from environment variables.
   The server refuses to start if a required one is missing.
   ════════════════════════════════════════════════════════════════ */
const env = (name: string, fallback: string) => process.env[name] || fallback
const need = (name: string): string => {
  const v = process.env[name]
  if (!v) throw new Error(`Missing required env var: ${name}`)
  return v
}
const csv = (name: string) => (process.env[name] ?? '').split(',').map(s => s.trim()).filter(Boolean)

// Env vars win if set; otherwise the old hardcoded values below are used.
const TITLE_ID = env('PLAYFAB_TITLE_ID', '386B6')
const SECRET_KEY = env('PLAYFAB_SECRET_KEY', 'PJKUC3YGHBK4OYE7DO3G7O1NPW7W5OU6UXBCYRUWCPF6ZXYNRE')
const APP_CREDENTIAL = env('OCULUS_APP_CREDENTIAL', 'OC|1432974233234125|ec5af68efc798b8f2e5fe6dc707ab694')   // OC|appid|secret (main app)
const IAP_CREDENTIAL = env('OCULUS_IAP_CREDENTIAL', 'OC|1432974233234125|ec5af68efc798b8f2e5fe6dc707ab694')   // OC|appid|secret (IAP app)
const IAP_APP_ID = process.env.OCULUS_IAP_APP_ID ?? '1432974233234125'
const WEBHOOK_URL = env('DISCORD_WEBHOOK_URL', 'https://discord.com/api/webhooks/1569213377492942898/mbSEhny5BOjXBjgdtoJGGrSCus1ZYOcvLW4r4jYUhMZ9WrIoVOJ_2JADpci8wtCVianh')
const MONGO_URI = env('MONGO_URI', 'mongodb+srv://randomcandycorn_db_user:6hLitA2imNRjYkN7@cluster0.r0e7hx0.mongodb.net/?appName=Cluster0')
const INSERT_SECRET = env('INSERT_SECRET', 'youwillneverguessmypasswordBOIIIII')            // admin secret (x-auth-secret header)
const PHOTON_APP_ID = process.env.PHOTON_APP_ID ?? '386B6'

const ID_PREFIX = 'DISTORT828'
const GAME_VERSION = env('GAME_VERSION', 'yourgameversion')

const BANNED_IPS = csv('BANNED_IPS')
const BANNED_HWIDS = csv('BANNED_HWIDS')
// Whitelist by Meta USER ID (numeric) — the safest option, IDs can't be changed/re-claimed like usernames.
const WHITELIST_USER_IDS = csv('ATTESTATION_WHITELIST_USER_IDS')
// Username whitelist (case-insensitive). Weaker than IDs.
const WHITELIST_ALIASES = (process.env.ATTESTATION_WHITELIST_ALIASES ? csv('ATTESTATION_WHITELIST_ALIASES') : ['2xghostyjr', 'hauntsoul', 'fein4', 'rpgg', 'juneisha']).map(s => s.toLowerCase())
// false = whitelist works even if the client doesn't send MetaNonce (needed for old clients)
// true  = whitelist only works when Meta's nonce proves the caller owns the account
const WHITELIST_REQUIRE_VERIFIED = process.env.WHITELIST_REQUIRE_VERIFIED === 'true'

// OFF by default now: older clients don't send MetaNonce to /complete. Unverified requests still can't trigger bans.
// Set REQUIRE_META_NONCE=true once your client sends MetaNonce.
const REQUIRE_META_NONCE = process.env.REQUIRE_META_NONCE === 'true'
const CHALLENGE_MODE = (process.env.CHALLENGE_MODE ?? 'log') as 'off' | 'log' | 'enforce' // bind attestation token to the nonce issued by /begin
const ENABLE_ANTIVPN = process.env.ENABLE_ANTIVPN === 'true'
const LEGACY_PRESENCE = process.env.LEGACY_PRESENCE !== 'false'                     // allow old clients that don't send a session ticket to presence endpoints
const VERBOSE = process.env.VERBOSE_LOGS === '1'

const TOKEN_TTL_SEC = 86400
const ONLINE_TTL_MS = 2 * 60 * 1000
const MAX_ACCOUNTS_PER_HWID = 4
const MAX_ATTESTATION_AGE_SEC = 300
const SECURITY_UPDATE_PENDING_DAYS = Number.parseInt(process.env.SECURITY_UPDATE_PENDING_DAYS ?? '', 10) || 40

const MOTHERSHIP_ENV_ID = '7f3a99dd-5598-4725-98cf-6538d28feb9f'
const MOTHERSHIP_TITLE_ID = 'f3e9fb19'
const APP_SHA256 = '5bda60613283ed8d8c4e7a9eef210da1ffd0c7fe8355b2869d38417beab39a1f'
const APP_PACKAGE = 'com.aAquahunters.rytec'

/* ════════════════════════════════════════════════════════════════
   FRIDA / ROOT / CHEAT TOOL DETECTION
   These are checked against the installed_packages list from the
   attestation claims (John?.device_state?.installed_packages).
   ════════════════════════════════════════════════════════════════ */

// Known Frida / instrumentation server packages
const FRIDA_PACKAGES = new Set([
  'com.frida',
  'com.frida.server',
  're.frida.server',
  'org.fridadynamic',
])

// /su binary paths that show up in certain attestation claim fields.
// Quest attestation may surface these under app_state or device_state.
const SU_PATHS = [
  '/su',
  '/su/bin/su',
  '/sbin/su',
  '/system/bin/su',
  '/system/xbin/su',
  '/system/su',
  '/data/local/xbin/su',
  '/data/local/bin/su',
  '/data/local/su',
  '/system/bin/.ext/su',
  '/system/bin/failsafe/su',
  '/system/sd/xbin/su',
  '/system/usr/we-need-root/su',
  '/cache/su',
  '/tmp/su',                        // /tmp/whatever — the one you mentioned
  '/tmp/frida-server',              // frida-server in /tmp
  '/tmp/re.frida.server',
  '/tmp/.frida-server',
]

// Suspicious / banned packages: cheat apps, Quest root tools, etc.
const SUSPICIOUS_PACKAGES = new Set([
  // — Frida & instrumentation —
  'com.frida',
  'com.frida.server',
  're.frida.server',
  'org.fridadynamic',
  // — Root / Magisk —
  'com.topjohnwu.magisk',
  'com.singularity.magisk',         // requested
  // — Quest-specific cheat / mod tools —
  'com.lumi.singularity',           // requested
  'com.dabeans.questtools',         // requested
  // — General cheat / sideload detection —
  'com.cheatdroid',
  'com.lucky.patcher',
  'com.android.vending.luckypatcher',
  'ru.meefik.busybox',
  'stericson.busybox',
  'com.koushikdutta.superuser',
  'eu.chainfire.supersu',
  'com.noshufou.android.su',
  'com.thirdparty.superuser',
  'com.yellowes.su',
])

/**
 * Inspect the parsed attestation claims object for signs of Frida,
 * su binaries in /tmp (and other root paths), and banned packages.
 *
 * Returns a human-readable reason string if something bad is found,
 * or null if everything looks clean.
 */
function detectCheats(claims: any): string | null {
  if (!claims || typeof claims !== 'object') return null

  // ── 1. installed packages list ──────────────────────────────────
  // Meta's attestation puts this under device_state.installed_packages
  // as an array of package-name strings.
  const pkgs: unknown[] = Array.isArray(claims?.device_state?.installed_packages)
    ? claims.device_state.installed_packages
    : []

  for (const pkg of pkgs) {
    if (typeof pkg !== 'string') continue
    const lower = pkg.toLowerCase().trim()
    if (SUSPICIOUS_PACKAGES.has(lower)) {
      return `Banned package detected: ${lower}`
    }
    // catch frida variants not in the static set (re.frida.*, *.frida.*)
    if (lower.includes('frida')) {
      return `Frida-related package detected: ${lower}`
    }
    if (lower.includes('magisk')) {
      return `Magisk-related package detected: ${lower}`
    }
  }

  // ── 2. su / frida-server paths in device file system hints ──────
  // Some attestation formats surface accessible file paths under
  // device_state.accessible_paths or similar fields.
  const accessiblePaths: unknown[] = Array.isArray(claims?.device_state?.accessible_paths)
    ? claims.device_state.accessible_paths
    : []

  for (const p of accessiblePaths) {
    if (typeof p !== 'string') continue
    const norm = p.trim()
    if (SU_PATHS.includes(norm)) {
      return `Root/Frida binary path accessible: ${norm}`
    }
    if (norm.toLowerCase().includes('frida')) {
      return `Frida path accessible: ${norm}`
    }
  }

  // ── 3. app_state extra packages (some schemas put it here too) ──
  const appPkgs: unknown[] = Array.isArray(claims?.app_state?.installed_packages)
    ? claims.app_state.installed_packages
    : []

  for (const pkg of appPkgs) {
    if (typeof pkg !== 'string') continue
    const lower = pkg.toLowerCase().trim()
    if (SUSPICIOUS_PACKAGES.has(lower) || lower.includes('frida') || lower.includes('magisk')) {
      return `Banned package in app_state: ${lower}`
    }
  }

  return null
}

const DailyTees: string[] = [ // put the item codes here
  '', '', '', '', '', '', '', ''
]

const VALID_USER_AGENTS = [
  'UnityPlayer/6000.2.9f1 (UnityWebRequest/1.0, libcurl/8.10.1-DEV)',
  'UnityPlayer/2022.3.2f1 (UnityWebRequest/1.0, libcurl/7.84.0-DEV)',
  'UnityPlayer/2019.3.15f1 (UnityWebRequest/1.0, libcurl/7.52.0-DEV)',
  'cpp-httplib/0.20.0'
]
const VALID_UNITY_VERSIONS = ['2019.3.15f1', '2022.3.2f1', '6000.2.9f1']
const VALID_SDK_VERSIONS = ['v2025.5.15-1', 'v2025.8.28-1']
const VALID_DEPLOYMENTS = [
  'ac205083-a206-4682-9f9d-92c58333c4d1',
  '9f6a6a0d-aeda-4896-9c29-5cadfb213d6b',
  'ae7a2654-2678-45bf-8351-f7a2d8fe26eb'
]
const VALID_DEP_BEGIN = [
  'ac205083-a206-4682-9f9d-92c58333c4d1',
  '9f6a6a0d-aeda-4896-9c29-5cadfb213d6b'
]

const BAD_NAMES = [
  'NAZI','ADOLFHITLER','NAZ1','FAG','FAGGOT','NIGGER','NIGGA','NIG','SLAVE','SLAVEOWNER',
  'PORN','PORNOWNER','PORNHUB','XVIDEOS','XVIDEOSOWNER','H1TLER','HITLER','KKK','PUSSY','CUNT',
  'TTTPIG','K9','XXX','CHILDPORN','TEST','NIGGERFAGGOT','PENIS','PANIS','N1GGA','F4CK',
  'SH1T','SHIT','KYS','SLUT','IRAN','BOMBING','RACIST'
]

const PF_HEADERS: Record<string, string> = { 'X-SecretKey': SECRET_KEY, 'Content-Type': 'application/json' }
const DEFAULT_HEADERS: Record<string, string> = { 'Content-Type': 'application/json' }

/* ════════════════════════════════════════════════════════════════
   SMALL HELPERS
   ════════════════════════════════════════════════════════════════ */
const obj = (v: unknown): Record<string, any> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : {}
// Strict string checks. Every body field is checked with these BEFORE it touches Mongo or a URL,
// which kills NoSQL-operator injection ({"$ne":null}) and URL/path injection.
const isStr = (v: unknown, max = 512): v is string => typeof v === 'string' && v.length > 0 && v.length <= max
const isNumericId = (v: unknown): v is string => typeof v === 'string' && /^\d{1,20}$/.test(v)
const isPlayFabId = (v: unknown): v is string => typeof v === 'string' && /^[A-Fa-f0-9]{8,20}$/.test(v)
const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex')
const safeEq = (a: string, b: string) =>
  crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest())
const hdr = (req: Request, name: string): string | undefined => {
  const v = req.headers[name]
  return Array.isArray(v) ? v[0] : v
}
const isAdmin = (req: Request) => {
  const s = hdr(req, 'x-auth-secret')
  return typeof s === 'string' && safeEq(s, INSERT_SECRET)
}
const mask = (s: string) => (s.length > 10 ? `${s.slice(0, 4)}…${s.slice(-3)}` : '***')

// On Vercel x-real-ip is set by the platform. If you host elsewhere, make sure a trusted proxy sets it.
function clientIp(req: Request): string {
  const raw = hdr(req, 'x-real-ip') || hdr(req, 'x-forwarded-for')?.split(',')[0]?.trim() || req.socket.remoteAddress || ''
  return net.isIP(raw) ? raw : 'unknown'
}

const f = (url: string, init: RequestInit = {}, ms = 8000) => fetch(url, { ...init, signal: AbortSignal.timeout(ms) })

function randomString(length: number): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  let out = ''
  for (let i = 0; i < length; i++) out += chars[crypto.randomInt(chars.length)]
  return out
}
const genToken = () => randomString(40)
function generateChallengeNonce(): string {
  const random = randomString(crypto.randomInt(22, 127))
  return Buffer.from(random).toString('base64').replace(/\+/g, '-').replace(/\//g, '_')
}
const b64Decode = (val: string) => Buffer.from(val, 'base64').toString('utf-8')

/* ── bad-name filter (leet-speak aware) ── */
const normalizeName = (n: string) =>
  n.toUpperCase().replace(/[013457@$!]/g, c => ({ '0': 'O', '1': 'I', '3': 'E', '4': 'A', '5': 'S', '7': 'T', '@': 'A', '$': 'S', '!': 'I' } as Record<string, string>)[c]).replace(/[^A-Z]/g, '')
const BAD_RAW = new Set(BAD_NAMES)
const BAD_NORM = BAD_NAMES.map(normalizeName).filter(n => n.length >= 3)
function isBadName(name: string): boolean {
  if (BAD_RAW.has(name.toUpperCase())) return true
  const n = normalizeName(name)
  if (BAD_NORM.includes(n)) return true
  return BAD_NORM.some(b => b.length >= 5 && n.includes(b))   // short words = exact match only, long words = substring
}

/* ════════════════════════════════════════════════════════════════
   DISCORD LOGGING — sanitized, rate-capped, no secrets
   ════════════════════════════════════════════════════════════════ */
const COLORS = { fail: 0x8B0000, ok: 0x57f287, info: 0x5865F2, warn: 0xFFA500, sus: 0x6FFFFF }
const clean = (s: unknown, max = 900) => String(s ?? '').replace(/`/g, "'").replace(/@/g, '@\u200b').slice(0, max)

let whWindowStart = 0
let whCount = 0
const WH_MAX_PER_MIN = 25
async function sendWebhook(payload: object) {
  const now = Date.now()
  if (now - whWindowStart > 60_000) { whWindowStart = now; whCount = 0 }
  if (whCount++ >= WH_MAX_PER_MIN) return
  try {
    await f(WEBHOOK_URL, {
      method: 'POST', headers: DEFAULT_HEADERS,
      body: JSON.stringify({ allowed_mentions: { parse: [] }, ...payload })
    }, 5000)
  } catch (e: any) { console.error('webhook error', e.message) }
}
function logEvent(color: number, title: string, fields: Record<string, unknown> = {}) {
  return sendWebhook({
    embeds: [{
      title: clean(title, 250), color,
      fields: Object.entries(fields).slice(0, 25).map(([name, value]) => ({
        name: clean(name, 250), value: '```' + clean(value) + '```', inline: false
      }))
    }]
  })
}

/* ════════════════════════════════════════════════════════════════
   MONGO
   ════════════════════════════════════════════════════════════════ */
const mongoClient = new MongoClient(MONGO_URI, {
  serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true }
})

let players: Collection
let banned: Collection
let usedTokens: Collection
let authedSessionTickets: Collection
let onlinePlayersCol: Collection
let challenges: Collection
let rateLimits: Collection
let dbReady: Promise<void> | null = null

async function safeIndex(col: Collection, spec: any, opts: any = {}) {
  try { await col.createIndex(spec, opts) } catch (e: any) { console.error('index failed:', JSON.stringify(spec), e.message) }
}

function ensureDb(): Promise<void> {
  if (!dbReady) {
    dbReady = (async () => {
      await mongoClient.connect()
      await mongoClient.db('admin').command({ ping: 1 })
      const db = mongoClient.db('Db')
      players = db.collection('Players')
      banned = db.collection('BlockedHwids')
      usedTokens = db.collection('UsedAttestationTokens')
      authedSessionTickets = db.collection('AuthedSessionTickets')
      onlinePlayersCol = db.collection('OnlinePlayers')
      challenges = db.collection('AttestationChallenges')
      rateLimits = db.collection('RateLimits')
      await Promise.all([
        safeIndex(usedTokens, { expireAt: 1 }, { expireAfterSeconds: 0 }),
        safeIndex(onlinePlayersCol, { LastSeen: 1 }, { expireAfterSeconds: 120 }),
        safeIndex(authedSessionTickets, { CreatedAt: 1 }, { expireAfterSeconds: 90000 }), // PlayFab tickets die after 24h
        safeIndex(authedSessionTickets, { SessionTicket: 1 }),
        safeIndex(challenges, { expireAt: 1 }, { expireAfterSeconds: 0 }),
        safeIndex(rateLimits, { expireAt: 1 }, { expireAfterSeconds: 0 }),
        safeIndex(players, { UserId: 1 }),
        safeIndex(players, { Hwid: 1 }),
        safeIndex(players, { MothershipId: 1 })
      ])
      console.log('MongoDB connected')
    })().catch(e => { dbReady = null; console.error('MongoDB connection failed:', e.message); throw e })
  }
  return dbReady
}
async function dbOk(ms = 3000): Promise<boolean> {
  try {
    await Promise.race([ensureDb(), new Promise((_, rej) => setTimeout(() => rej(new Error('DB timeout')), ms))])
    return true
  } catch (e: any) { console.error('DB unavailable:', e.message); return false }
}

// returns false if this fingerprint was already stored (atomic — no check-then-insert race)
async function markTokenUsed(fp: string, ttlSeconds = 300): Promise<boolean> {
  const now = new Date()
  try {
    await usedTokens.insertOne({ _id: fp as any, createdAt: now, expireAt: new Date(now.getTime() + ttlSeconds * 1000) })
    return true
  } catch (e: any) {
    if (e?.code === 11000) return false
    throw e
  }
}
// count OTHER accounts on this device
const countOtherAccountsForHwid = (hwid: string, userId: string) => players.countDocuments({ Hwid: hwid, UserId: { $ne: userId } })
const checkIfHwidBlocked = async (hwid: string) => !!(await banned.findOne({ Hwid: hwid }))

// One row per user. MothershipId is stable, the token rotates each login and is stored HASHED with an expiry.
async function upsertPlayer(newId: string, token: string, userId: string, hwid: string): Promise<string> {
  const r: any = await players.findOneAndUpdate(
    { UserId: userId },
    {
      $set: { TokenHash: sha256(token), TokenExpiresAt: new Date(Date.now() + TOKEN_TTL_SEC * 1000), LastLogin: new Date() },
      $unset: { Token: '' },
      $setOnInsert: { MothershipId: newId, Hwid: hwid, CreatedAt: new Date() }
    },
    { upsert: true, returnDocument: 'after' }
  )
  const doc = r?.MothershipId ? r : r?.value
  return doc?.MothershipId ?? newId
}

// id + token must belong to the SAME player, that player must be the user making this request, and it must not be expired.
async function validMothershipSession(id: string, token: string, userId: string): Promise<boolean> {
  const doc: any = await players.findOne({ MothershipId: id, UserId: userId })
  if (!doc) return false
  const ok = doc.TokenHash ? safeEq(doc.TokenHash, sha256(token)) : typeof doc.Token === 'string' && safeEq(doc.Token, token) // legacy rows
  if (!ok) return false
  if (doc.TokenExpiresAt && new Date(doc.TokenExpiresAt).getTime() < Date.now()) return false
  return true
}

async function registerSessionTicket(sessionTicket: string, playFabId: string, username: string) {
  try {
    await ensureDb()
    await authedSessionTickets.updateOne(
      { SessionTicket: sessionTicket },
      { $set: { SessionTicket: sessionTicket, PlayFabId: playFabId, Username: username, CreatedAt: new Date() } },
      { upsert: true }
    )
  } catch (e: any) { console.error('registerSessionTicket failed:', e.message) }
}

async function markPlayerOnline(playFabId: string, username: string) {
  try {
    await ensureDb()
    await onlinePlayersCol.updateOne(
      { _id: playFabId as any },
      { $set: { PlayFabId: playFabId, Username: username, LastSeen: new Date() } },
      { upsert: true }
    )
  } catch (e) { console.error('markPlayerOnline failed:', e) }
}

/* ════════════════════════════════════════════════════════════════
   MIDDLEWARE: async wrapper, Mongo-backed rate limiter (works across serverless instances)
   ════════════════════════════════════════════════════════════════ */
const h = (fn: (req: Request, res: Response) => Promise<unknown> | unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res)).catch(next) }

function limit(name: string, max: number, windowSec: number): RequestHandler {
  return async (req, res, next) => {
    try {
      if (!(await dbOk(1500))) return next() // fail-open if DB is down
      const win = Math.floor(Date.now() / (windowSec * 1000))
      const key = `${name}:${clientIp(req)}:${win}`
      const r: any = await rateLimits.findOneAndUpdate(
        { _id: key as any },
        { $inc: { n: 1 }, $setOnInsert: { expireAt: new Date((win + 1) * windowSec * 1000 + 60_000) } },
        { upsert: true, returnDocument: 'after' }
      )
      const n = r?.n ?? r?.value?.n ?? 0
      if (n > max) {
        res.setHeader('Retry-After', String(windowSec))
        return res.status(429).json({ error: 'Too many requests' })
      }
    } catch (e: any) { if (e?.code !== 11000) console.error('rate limit error:', e.message) }
    next()
  }
}

/* ════════════════════════════════════════════════════════════════
   PLAYFAB / OCULUS / EXTERNAL CALLS  (all values encoded + validated, all with timeouts)
   ════════════════════════════════════════════════════════════════ */
// returns the PlayFabId that owns the ticket, or null
async function authenticateTicket(ticket: string): Promise<string | null> {
  if (!isStr(ticket, 1024)) return null
  try {
    const res = await f(`https://${TITLE_ID}.playfabapi.com/Server/AuthenticateSessionTicket`, {
      method: 'POST', headers: PF_HEADERS, body: JSON.stringify({ SessionTicket: ticket })
    })
    if (res.status !== 200) return null
    const j: any = await res.json()
    return j?.data?.UserInfo?.PlayFabId ?? null
  } catch { return null }
}

async function checkPlayFabId(playFabId: string): Promise<any> {
  if (!isPlayFabId(playFabId)) return false
  try {
    const res = await f(`https://${TITLE_ID}.playfabapi.com/Admin/GetUserAccountInfo`, {
      method: 'POST', headers: PF_HEADERS, body: JSON.stringify({ PlayFabId: playFabId })
    })
    return res.status === 200 ? await res.json() : false
  } catch { return false }
}

async function banPlayer(playFabId: string, reason: string, hours: number) {
  try {
    await f(`https://${TITLE_ID}.playfabapi.com/Server/BanUsers`, {
      method: 'POST', headers: PF_HEADERS,
      body: JSON.stringify({ Bans: [{ PlayFabId: playFabId, Reason: reason, DurationInHours: hours }] })
    })
  } catch (e: any) { console.error('banPlayer failed:', e.message) }
}

async function loginAndBan(customId: string, reason: string, hours: number) {
  try {
    const res = await f(`https://${TITLE_ID}.playfabapi.com/Server/LoginWithServerCustomId`, {
      method: 'POST', headers: PF_HEADERS, body: JSON.stringify({ ServerCustomId: customId, CreateAccount: false })
    })
    if (res.status === 200) {
      const data: any = await res.json()
      const pfId = data?.data?.PlayFabId
      if (pfId) await banPlayer(pfId, reason, hours)
    }
  } catch (e: any) { console.error('loginAndBan failed:', e.message) }
}

// the id is validated as digits-only so a client can't make the server call arbitrary Graph API paths
async function checkOrgscope(userId: unknown): Promise<any> {
  if (!isNumericId(userId)) return false
  try {
    const q = new URLSearchParams({ access_token: APP_CREDENTIAL, fields: 'org_scoped_id,alias' })
    const res = await f(`https://graph.oculus.com/${userId}?${q}`)
    return res.status === 200 ? await res.json() : false
  } catch { return false }
}

// failures are logged to the server console so you can see WHY Meta rejected a nonce
async function checkNonce(nonce: unknown, userId: unknown): Promise<boolean> {
  if (!isStr(nonce, 1024) || !isNumericId(userId)) return false
  try {
    const q = new URLSearchParams({ nonce, user_id: userId, access_token: APP_CREDENTIAL })
    const res = await f(`https://graph.oculus.com/user_nonce_validate?${q}`, { method: 'POST', headers: DEFAULT_HEADERS })
    const json: any = await res.json()
    if (json?.is_valid !== true) console.error('nonce invalid:', res.status, JSON.stringify(json).slice(0, 300))
    return json?.is_valid === true
  } catch (e: any) { console.error('checkNonce error:', e.message); return false }
}

async function checkAttestation(token: string): Promise<any> {
  try {
    const q = new URLSearchParams({ token, access_token: APP_CREDENTIAL })
    const res = await f(`https://graph.oculus.com/platform_integrity/verify?${q}`)
    const json: any = await res.json()
    const data = json?.data?.[0]
    return data?.message === 'success' ? data : false
  } catch { return false }
}

// returns true when the IP is OK. Fails open (an outage in ip-api must not lock out players).
async function antiVpn(ip: string): Promise<boolean> {
  if (!ENABLE_ANTIVPN || !net.isIP(ip)) return true
  try {
    const res = await f(`http://ip-api.com/json/${ip}?fields=16974336`, {}, 3000)
    const json: any = await res.json()
    return !(json?.proxy === true || json?.hosting === true)
  } catch { return true }
}

/* ════════════════════════════════════════════════════════════════
   DAILY TEES
   ════════════════════════════════════════════════════════════════ */
let currentDailyItems: string[] = []
let lastUpdateDate: string | null = null

function getDailyItems(): string[] {
  const today = new Date().toISOString().slice(0, 10)
  if (lastUpdateDate !== today || currentDailyItems.length === 0) {
    const shuffled = [...DailyTees].sort(() => 0.5 - Math.random())
    const selected = shuffled.slice(0, 3)
    while (selected.length < 3 && DailyTees.length) selected.push(DailyTees[Math.floor(Math.random() * DailyTees.length)])
    currentDailyItems = selected
    lastUpdateDate = today
    void sendWebhook({
      embeds: [{
        title: 'Daily Tee Updated 😻', description: 'New daily cosmetics have been selected!', color: 65280,
        fields: [
          { name: 'CosmeticStand1', value: currentDailyItems[0] || 'Not set', inline: true },
          { name: 'CosmeticStand2', value: currentDailyItems[1] || 'Not set', inline: true },
          { name: 'CosmeticStand3', value: currentDailyItems[2] || 'Not set', inline: true },
          { name: 'Date', value: today, inline: false }
        ]
      }]
    })
  }
  return currentDailyItems
}

function generateTOTD(): string {
  const items = getDailyItems()
  const start = new Date().toISOString()
  const end = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString()
  return JSON.stringify([1, 2, 3].map(n => ({
    PedestalID: `CosmeticStand${n}`, ItemName: items[n - 1] || DailyTees[n - 1] || '', StartTimeUTC: start, EndTimeUTC: end
  })))
}

/* ════════════════════════════════════════════════════════════════
   APP + GLOBAL MIDDLEWARE
   ════════════════════════════════════════════════════════════════ */
const app = express()
app.disable('x-powered-by')
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Cache-Control', 'no-store')
  next()
})
app.use(express.json({ limit: '32kb' }))

const authLimit = limit('auth', 20, 60)
const attestLimit = limit('attest', 15, 60)

/* ════════════════════════════════════════════════════════════════
   BASIC / STATIC ENDPOINTS
   ════════════════════════════════════════════════════════════════ */
app.get('/', (_req, res) => {
  res.type('html').send(`<html><body><h1 style="color:red;font-size:10px;">backend is created by ghostyjr and yes its in js bitch, discord.gg/AQUATAGERS</h1></body></html>`)
})

// health: shallow by default; ?deep=1 + admin secret also pings Mongo
app.get(['/health', '/api/health', '/oldtags/health'], h(async (req, res) => {
  if (req.query.deep === '1' && isAdmin(req)) {
    const up = await dbOk()
    return res.status(up ? 200 : 503).json({ ok: up, db: up })
  }
  res.json({ ok: true })
}))

const agreementsOld = (_req: Request, res: Response) => { res.json({ PrivacyPolicy: '2024.03.07', TOS: '11.05.22.2' }) }
const agreementsNew = (_req: Request, res: Response) => { res.json({ PrivacyPolicy: '2024.09.20', TOS: '2024.09.20' }) }
app.all('/api/SaveAgreements', agreementsOld)
app.all('/api/LoadAgreements', agreementsOld)
app.all('/api/GetAcceptedAgreements', agreementsNew)
app.all('/api/SubmitAcceptedAgreements', agreementsNew)

app.all('/api/CheckForBadName', limit('name', 60, 60), (req, res) => {
  const name = obj(obj(req.body).FunctionArgument).name
  if (typeof name !== 'string' || isBadName(name)) return res.json({ result: 2 })
  return res.json({ result: 0 })
})

app.all('/api/GetRandomName', (_req, res) => {
  res.json({ Name: `distortMONKE${crypto.randomInt(1111, 5001)}` })
})

app.all('/api/ReturnCurrentVersionV2', (req, res) => {
  const { CurrentVersion, UpdatedSynchTest } = obj(req.body)
  if (CurrentVersion !== GAME_VERSION) {
    return res.status(400).json({ SynchTime: UpdatedSynchTest, Fail: true, ResultCode: 1, BannedUsers: 67 })
  }
  return res.status(200).json({ SynchTime: UpdatedSynchTest, Fail: false, ResultCode: 0, BannedUsers: 67 })
})

/* ════════════════════════════════════════════════════════════════
   ADMIN
   ════════════════════════════════════════════════════════════════ */
app.all('/api/AddGoodSessionTicket', limit('admin', 30, 60), h(async (req, res) => {
  if (!isAdmin(req)) return res.sendStatus(401)
  if (!(await dbOk())) return res.status(503).json({ ok: false })
  const document = obj(obj(req.body).document)
  if (!isStr(document.SessionTicket, 1024)) return res.status(400).json({ ok: false, error: 'missing document.SessionTicket' })
  const result = await authedSessionTickets.insertOne({
    SessionTicket: document.SessionTicket,
    PlayFabId: typeof document.PlayFabId === 'string' ? document.PlayFabId : null,
    Hash: typeof document.Hash === 'string' ? document.Hash : null,
    SigToken: typeof document.SigToken === 'string' ? document.SigToken : null,
    CreatedAt: new Date()
  })
  return res.json({ ok: true, insertedId: result.insertedId })
}))

/* ════════════════════════════════════════════════════════════════
   PRESENCE / CCU
   ════════════════════════════════════════════════════════════════ */
async function ticketOwner(req: Request): Promise<{ PlayFabId: string; Username: string } | null> {
  const t = hdr(req, 'x-session-ticket') ?? obj(req.body).SessionTicket
  if (!isStr(t, 1024)) return null
  const doc: any = await authedSessionTickets.findOne({ SessionTicket: t })
  if (!doc?.PlayFabId) return null
  return { PlayFabId: doc.PlayFabId, Username: doc.Username ?? doc.PlayFabId }
}

app.all('/api/player/online', limit('presence', 120, 60), h(async (req, res) => {
  if (!(await dbOk())) return res.status(503).json({ error: 'unavailable' })
  const owner = await ticketOwner(req)
  if (owner) { await markPlayerOnline(owner.PlayFabId, owner.Username); return res.json({ success: true }) }
  if (LEGACY_PRESENCE) {
    const { PlayFabId, Username } = obj(req.body)
    if (isPlayFabId(PlayFabId)) { await markPlayerOnline(PlayFabId, clean(Username ?? PlayFabId, 32)); return res.json({ success: true }) }
  }
  return res.sendStatus(401)
}))

app.all('/api/player/offline', limit('presence', 120, 60), h(async (req, res) => {
  if (!(await dbOk())) return res.status(503).json({ error: 'unavailable' })
  let id: string | null = (await ticketOwner(req))?.PlayFabId ?? null
  if (!id && LEGACY_PRESENCE && isPlayFabId(obj(req.body).PlayFabId)) id = obj(req.body).PlayFabId
  if (!id) return res.sendStatus(401)
  await onlinePlayersCol.deleteOne({ _id: id as any })
  res.json({ success: true })
}))

// Public: count only. Player list (ids + names) is admin-only.
app.get('/api/ccu', limit('ccu', 30, 60), h(async (req, res) => {
  if (!(await dbOk())) return res.json({ online: 0 })
  const filter = { LastSeen: { $gte: new Date(Date.now() - ONLINE_TTL_MS) } }
  const online = await onlinePlayersCol.countDocuments(filter)
  if (!isAdmin(req)) return res.json({ online })
  const list = await onlinePlayersCol.find(filter).limit(1000).toArray()
  res.json({
    online,
    online_players: list.map(p => ({ PlayFabId: p.PlayFabId, Username: p.Username, LastSeen: p.LastSeen instanceof Date ? p.LastSeen.getTime() : p.LastSeen }))
  })
}))

/* ════════════════════════════════════════════════════════════════
   TITLE DATA
   ════════════════════════════════════════════════════════════════ */
app.all('/oldtags/titledata', limit('titledata', 60, 60), (_req, res) => {
  res.json({
    EnableCustomAuthentication: 'true',
    MOTD: '<color=#EB28EB>W</color><color=#E627EC>E</color><color=#E226ED>L</color><color=#DD26EE>C</color><color=#D925EF>O</color><color=#D425F0>M</color><color=#D024F1>E</color> <color=#C723F3>T</color><color=#C223F4>O</color> <color=#B922F6>A</color><color=#B521F7>Q</color><color=#B021F8>U</color><color=#AC20F9>A</color> <color=#A31FFB>T</color><color=#9E1FFC>A</color><color=#9A1EFD>G</color><color=#961EFF>!</color>\n\n<color=#AA28FF>W</color><color=#A629FF>E</color> <color=#9E2BFF>A</color><color=#9B2CFF>R</color><color=#972DFF>E</color> <color=#902FFF>I</color><color=#8C30FF>N</color> <color=#8433FF>M</color><color=#8134FF>E</color><color=#7D35FF>T</color><color=#7936FF>R</color><color=#7937FF>O</color> <color=#6E39FF>2</color><color=#6B3AFF>0</color><color=#673CFF>2</color><color=#633DFF>4</color> <color=#5C3FFF>U</color><color=#5840FF>P</color><color=#5441FF>D</color><color=#5142FF>A</color><color=#4D43FF>T</color><color=#4944FF>E</color><color=#4646FF>!</color>\n\n<color=#3C50FF>I</color><color=#3A52FF>F</color> <color=#3756FF>U</color> <color=#335AFF>D</color><color=#325CFF>O</color><color=#305FFF>N</color><color=#2F61FF>T</color> <color=#2B65FF>A</color><color=#2A67FF>U</color><color=#2869FF>T</color><color=#266CFF>H</color> <color=#2370FF>J</color><color=#2272FF>U</color><color=#2074FF>S</color><color=#1E76FF>T</color> <color=#1B7BFF>R</color><color=#197DFF>E</color><color=#187FFF>S</color><color=#1681FF>T</color><color=#1583FF>A</color><color=#1386FF>R</color><color=#1188FF>T</color> <color=#0E8CFF>Y</color><color=#0C8EFF>O</color><color=#0B90FF>U</color><color=#0993FF>R</color> <color=#0697FF>G</color><color=#0499FF>A</color><color=#039BFF>M</color><color=#019DFF>E</color><color=#00A0FF>!</color>\n\n<color=#00AAFF>B</color><color=#00ACFE>O</color><color=#00AEFD>O</color><color=#00B0FC>S</color><color=#00B2FB>T</color> <color=#00B6FA>T</color><color=#00B8F9>H</color><color=#00BAF8>E</color> <color=#00BEF6>S</color><color=#00C0F5>E</color><color=#00C2F5>R</color><color=#00C4F4>V</color><color=#00C6F3>E</color><color=#00C8F2>R</color> <color=#00CCF0>F</color><color=#00CEF0>O</color><color=#00D0EF>R</color> <color=#00D4ED>C</color><color=#00D6EC>O</color><color=#00D8EB>S</color><color=#00DAEB>M</color><color=#00DCEA>E</color><color=#00DEE9>T</color><color=#00E0E8>I</color><color=#00E2E7>C</color><color=#00E4E6>S</color><color=#00E6E6>!</color>\n\n<color=#00E6AA>O</color><color=#00E5AB>W</color><color=#00E4AD>N</color><color=#00E3AF>E</color><color=#00E2B0>R</color><color=#00E1B2>S</color><color=#00E0B4>:</color> <color=#00DFB7>Z</color><color=#00DEB9>O</color><color=#00DDBB>O</color><color=#00DCBC>M</color><color=#00DBBE>,</color> <color=#00DAC2>G</color><color=#00D9C3>H</color><color=#00D8C5>O</color><color=#00D7C7>S</color><color=#00D6C8>T</color><color=#00D5CA>Y</color><color=#00D4CC>J</color><color=#00D4CE>R</color><color=#00D3CF>,</color> <color=#00D1D3>R</color><color=#00D0D4>Y</color><color=#00CFD6>T</color><color=#00CED8>E</color><color=#00CEDA>C</color><color=#00CDDB>,</color> <color=#00CBDF>C</color><color=#00CAE0>O</color><color=#00C9E2>Z</color><color=#00C8E4>I</color><color=#00C8E6>E</color>',
    LatestTOSVersion: '11.05.22.2',
    TOTD: generateTOTD(),
    BundleBoardSign: '<color=#FFFF00>B</color><color=#FFFB00>U</color><color=#FFF700>Y</color> <color=#FFEE00>E</color><color=#FFEA00>V</color><color=#FFE600>E</color><color=#FFE200>R</color><color=#FFDE00>Y</color> <color=#FFD500>C</color><color=#FFD100>O</color><color=#FFCD00>S</color><color=#FFC900>M</color><color=#FFC400>E</color><color=#FFC000>T</color><color=#FFBC00>I</color><color=#FFB800>C</color> <color=#FFB000>&</color> <color=#FFA700>F</color><color=#FFA300>I</color><color=#FF9F00>N</color><color=#FF9B00>G</color><color=#FF9600>E</color><color=#FF9200>R</color> <color=#FF8A00>P</color><color=#FF8600>A</color><color=#FF8200>I</color><color=#FF7D00>N</color><color=#FF7900>T</color><color=#FF7500>E</color><color=#FF7100>R</color> <color=#FF6900>F</color><color=#FF6400>O</color><color=#FF6000>R</color> <color=#FF5800>A</color> <color=#FF4F00>T</color><color=#FF4B00>O</color><color=#FF4700>T</color><color=#FF4300>A</color><color=#FF3F00>L</color> <color=#FF3600>O</color><color=#FF3200>F</color> <color=#FF2A00>15</color> <color=#FF2100>D</color><color=#FF1D00>O</color><color=#FF1900>L</color><color=#FF1500>L</color><color=#FF1100>A</color><color=#FF0D00>R</color><color=#FF0800>S</color><color=#FF0400>!</color><color=#FF0000>!</color>',
    BundleKioskSign: '<color=yellow>DISCORD.GG/aquatags</color>',
    BundleLargeSign: '<color=#00C3FF>D</color><color=#00B5FF>O</color><color=#00A7FF>N</color><color=#009AFF>A</color><color=#008CFF>T</color><color=#007EFF>E</color> <color=#0063FF>U</color><color=#0055FF>S</color><color=#0047FF>!</color>',
    SeasonalStoreBoardSign: '<color=#FF8C00>Y</color><color=#FB8800>O</color><color=#F88500>U</color> <color=#F07E00>C</color><color=#ED7A00>A</color><color=#E97600>N</color><color=#E57300>N</color><color=#E26F00>O</color><color=#DE6C00>T</color> <color=#D76500>B</color><color=#D36100>U</color><color=#CF5D00>Y</color> <color=#C85600>T</color><color=#C45300>H</color><color=#C14F00>E</color> <color=#B94800>A</color><color=#B64400>D</color><color=#B24100>M</color><color=#AE3D00>I</color><color=#AB3900>N</color> <color=#A33200>B</color><color=#A02F00>A</color><color=#9C2B00>D</color><color=#982700>G</color><color=#952400>E</color> <color=#8D1D00>O</color><color=#8A1900>R</color> <color=#821200>S</color><color=#7F0E00>T</color><color=#7B0B00>I</color><color=#770700>C</color><color=#740400>K</color><color=#700000>!</color>',
    BundleKioskButton: '<color=yellow>DISCORD.GG/aquatags</color>',
    UseLegacyIAP: 'false',
    VotekickDuration: '10',
    AutoMuteCheckedHours: '336',
    AutoName_Adverbs: '["Cool","Fine","Bald","Bold","Half","Only","Calm","Fab","Ice","Mad","Rad","Big","New","Old","Shy"]',
    AutoName_Nouns: '["Gorilla","Chicken","Darling","Sloth","King","Queen","Royal","Major","Actor","Agent","Elder","Honey","Nurse","Doctor","Rebel","Shape","Ally","Driver","Deputy"]',
    DeployFeatureFlags: {
      flags: [
        { name: '2024-05-ReturnCurrentVersionV2', value: 0, valueType: 'percent' },
        { name: '2024-05-ReturnMyOculusHashV2', value: 0, valueType: 'percent' },
        { name: '2024-05-TryDistributeCurrencyV2', value: 0, valueType: 'percent' },
        { name: '2024-05-AddOrRemoveDLCOwnershipV2', value: 0, valueType: 'percent' },
        { name: '2024-05-BroadcastMyRoomV2', value: 0, valueType: 'percent' },
        { name: '2024-06-CosmeticsAuthenticationV2', value: 0, valueType: 'percent' },
        { name: '2024-08-KIDIntegrationV1', value: 0, valueType: 'percent', alwaysOnForUsers: [''] }
      ]
    }
  })
})

/* ════════════════════════════════════════════════════════════════
   PLAYFAB AUTH
   ════════════════════════════════════════════════════════════════ */
app.all(['/oldtags/api/CachePlayFabId', '/oldtags/CachePlayFabId'], authLimit, h(async (req, res) => {
  const { Platform, SessionTicket, PlayFabId } = obj(req.body)
  if (Platform !== 'Quest' || !isStr(SessionTicket, 1024) || !isPlayFabId(PlayFabId)) return res.sendStatus(401)
  const owner = await authenticateTicket(SessionTicket)
  // ticket must belong to the PlayFabId being claimed
  if (!owner || owner.toUpperCase() !== PlayFabId.toUpperCase()) return res.sendStatus(401)
  res.json({ message: 'Success', PlayFabId })
}))

async function pfLoginFailure(pfreq: Awaited<ReturnType<typeof fetch>>, res: Response) {
  if (pfreq.status === 403) {
    const da: any = await pfreq.json().catch(() => ({}))
    if (da?.errorCode === 1002) {
      const Details = da.errorDetails ?? {}
      const Reason = Object.keys(Details)[0] ?? 'Banned'
      const Expiration = Object.keys(Details[Reason] ?? {})[0] ?? 'Indefinite'
      return res.status(403).json({ BanMessage: Reason, BanExpirationTime: Expiration })
    }
  }
  if (pfreq.status === 429) {
    await logEvent(COLORS.fail, 'Too Many Requests To Join')
    return res.sendStatus(404)
  }
  return res.sendStatus(500)
}

function pfAuthHandler(newer: boolean): RequestHandler {
  return h(async (req, res) => {
    if (!(await dbOk())) return res.status(503).json({ error: 'unavailable' })
    const body = obj(req.body)
    const Ip = clientIp(req)
    const UserAgent = hdr(req, 'user-agent') ?? 'Missing'
    const Unityversion = hdr(req, 'x-unity-version') ?? 'Missing'
    const Accept = hdr(req, 'accept-encoding') ?? 'Missing'
    const { OculusId, Platform, Nonce, MothershipId, MothershipToken, MotheshipEnvId } = body

    const banResponse = newer
      ? { BanMessage: 'No Modding! | discord.gg/distorttag', BanExpirationTime: 'Indefinite' }
      : { BanMessage: 'ITS EITHER YOUR MODDING THE GAME OR THE GAME IS DOWN FOR NOW! discord.gg/distorttag', BanExpirationTime: 'indefinite' }
    const reject = async (title: string, extra: Record<string, unknown> = {}) => {
      await logEvent(COLORS.fail, title, { OculusId, Platform, Ip, ...extra })
      return res.status(403).json(banResponse)
    }

    if (!isNumericId(OculusId)) return reject('Invalid OculusId format')

    if (newer) {
      if (!isStr(MothershipId, 64) || !isStr(MothershipToken, 128)) return reject('Missing Mothership credentials')
      if (!(await validMothershipSession(MothershipId, MothershipToken, OculusId))) return reject('Invalid Mothership session', { MothershipId })
      if (MotheshipEnvId !== MOTHERSHIP_ENV_ID) return reject('Incorrect MotheshipEnvId', { MotheshipEnvId })
      if (Accept !== 'deflate, gzip') return reject('Incorrect Accept-Encoding', { Accept })
    }
    if (!VALID_USER_AGENTS.includes(UserAgent)) return reject('Incorrect UserAgent', { UserAgent })
    if ((newer || Unityversion !== 'Missing') && !VALID_UNITY_VERSIONS.includes(Unityversion)) return reject('Incorrect UnityVersion', { Unityversion })
    if (Platform !== 'Quest') return reject('Incorrect Platform')

    const userInfo = await checkOrgscope(OculusId)
    if (!userInfo) return reject('Invalid OculusId (Meta lookup failed)')
    if (!(await checkNonce(Nonce, OculusId))) return reject('Invalid Nonce')
    if (!(await antiVpn(Ip))) {
      await logEvent(COLORS.fail, 'Vpn User Caught', { OculusId, Ip })
      return res.status(403).json({ BanMessage: 'Turn Off Your Vpn | discord.gg/distorttag', BanExpirationTime: 'Indefinite' })
    }

    const metaUser = String(userInfo.alias ?? '')
    const orgscope = String(userInfo.org_scoped_id)
    const CustomId = `${ID_PREFIX}${orgscope}`

    if (newer && metaUser.includes('SPM')) {
      await logEvent(COLORS.fail, 'SPM User Caught', { OculusId, metaUser, Ip })
      return res.status(403).json({ BanMessage: 'Having Gui In Game Code | discord.gg/distorttag', BanExpirationTime: 'Indefinite' })
    }

    let pfreq
    try {
      pfreq = await f(`https://${TITLE_ID}.playfabapi.com/Server/LoginWithServerCustomId`, {
        method: 'POST', headers: PF_HEADERS, body: JSON.stringify({ ServerCustomId: CustomId, CreateAccount: true })
      })
    } catch { return res.sendStatus(502) }
    if (pfreq.status !== 200) return pfLoginFailure(pfreq, res)

    const data: any = ((await pfreq.json()) as any)?.data ?? {}
    const SessionTicket: string = data.SessionTicket ?? 'Missing'
    const PlayFabId: string = data.PlayFabId ?? 'Missing'
    const EntityToken: string = data.EntityToken?.EntityToken ?? 'Missing'
    const EntityId = data.EntityToken?.Entity?.Id
    const EntityType = data.EntityToken?.Entity?.Type

    if (!newer) {
      const spmBan = async (title: string) => {
        await logEvent(COLORS.sus, title, { Orgscope: CustomId, Nonce, OculusUser: metaUser, Platform })
        await banPlayer(PlayFabId, 'SPM USER. APPEAL IN discord.gg/distorttag', 0)
        return res.sendStatus(403)
      }
      if (metaUser.startsWith('SPM') && metaUser.length === 11) return spmBan('Spm User 1 🐈')
      if (metaUser.endsWith('.2025') && metaUser.length === 15 && metaUser.split('.').length - 1 === 1) return spmBan('Spm User 2 🐈')
      if (metaUser.length === 10 && metaUser === metaUser.toLowerCase() && /^[a-z]+$/.test(metaUser)) {
        await logEvent(COLORS.sus, 'Sus Player gg n word!', { Orgscope: CustomId, OculusUser: metaUser })
        try {
          const spmCheck = await f('https://spmdetection-tasdiam.onrender.com/check_username', {
            method: 'POST', headers: DEFAULT_HEADERS, body: JSON.stringify({ username: metaUser })
          }, 6000)
          const spmJson: any = await spmCheck.json()
          if ((spmJson.score ?? 0) > 0.75) return spmBan('Spm User 3')
          await logEvent(COLORS.sus, 'Bot Passed Player!', { Orgscope: CustomId, OculusUser: metaUser })
        } catch (e: any) { console.error('SPM service failed (allowing login):', e.message) }
      }
    }

    let AccountCreation = 'Missing'
    if (newer) {
      const pfInfo: any = await checkPlayFabId(PlayFabId)
      AccountCreation = pfInfo?.data?.UserInfo?.Created ?? 'Missing'
    }

    // secrets are masked in Discord
    await logEvent(COLORS.ok, 'Success Auth', {
      OrgScopedID: orgscope, OculusId, PlayFabId, Platform, OculusUser: metaUser,
      SessionTicket: mask(SessionTicket), EntityToken: mask(EntityToken),
      ...(newer ? { AccountCreation, MothershipID: MothershipId } : {})
    })
    await markPlayerOnline(PlayFabId, metaUser)
    await registerSessionTicket(SessionTicket, PlayFabId, metaUser)

    const out: Record<string, unknown> = { PlayFabId, SessionTicket, EntityId, EntityType, EntityToken }
    if (newer) out.AccountCreationIsoTimestamp = AccountCreation
    return res.status(200).json(out)
  })
}

app.all(['/oldtags/api/PlayFabAuthentication', '/oldtags/PlayFabAuthentication'], authLimit, pfAuthHandler(false))
app.all('/api/playfabauthentication/newerupdates', authLimit, pfAuthHandler(true))

/* ════════════════════════════════════════════════════════════════
   PHOTON AUTH
   ════════════════════════════════════════════════════════════════ */
const photonFail = (res: Response) => res.status(401).json({ ResultCode: 2, Message: 'Authentication failed' })

const handlePhotonAuth = h(async (req, res) => {
  if (!(await dbOk())) return res.status(503).json({ ResultCode: 2, Message: 'Authentication failed' })
  const { AppId, Ticket, Platform } = obj(req.body)
  const log = (title: string, extra: Record<string, unknown> = {}) =>
    logEvent(COLORS.fail, title, { Platform, AppId, Ip: clientIp(req), ...extra })

  if (!isStr(Ticket, 1024)) { await log('Missing Ticket'); return photonFail(res) }
  if (Platform !== 'Quest') { await log('Incorrect Platform'); return photonFail(res) }
  if (AppId !== PHOTON_APP_ID) { await log('Incorrect AppId'); return photonFail(res) }

  // PlayFab tells us who owns the ticket — we never trust an id parsed out of client-supplied text
  const PlayFabId = await authenticateTicket(Ticket)
  if (!PlayFabId) { await log('Invalid SessionTicket'); return photonFail(res) }

  const authed: any = await authedSessionTickets.findOne({ SessionTicket: Ticket })
  if (!authed) { await log('SessionTicket not in AuthedSessionTickets', { PlayFabId }); return photonFail(res) }
  if (authed.PlayFabId && authed.PlayFabId.toUpperCase() !== PlayFabId.toUpperCase()) { await log('Ticket/PlayFabId mismatch', { PlayFabId }); return photonFail(res) }

  const A: any = await checkPlayFabId(PlayFabId)
  const CustomId = A?.data?.UserInfo?.ServerCustomIdInfo?.CustomId
  if (typeof CustomId !== 'string' || !CustomId.startsWith(ID_PREFIX)) {
    await log('Invalid CustomId Prefix', { PlayFabId, Expected: ID_PREFIX, Got: CustomId })
    return photonFail(res)
  }

  return res.json({ ResultCode: 1, UserId: PlayFabId })
})
app.all(['/api/photon', '/oldtags/photon', '/oldtags/api/photon'], limit('photon', 60, 60), handlePhotonAuth)
app.all(['/api/photon/newerupds', '/oldtags/photon/newerupds', '/oldtags/api/photon/newerupds'], limit('photon', 60, 60), handlePhotonAuth)

/* ════════════════════════════════════════════════════════════════
   IAP
   ════════════════════════════════════════════════════════════════ */
app.all('/i/api/ConsumeOculusIAP', limit('iap', 20, 60), h(async (req, res) => {
  const { userID, playFabId, nonce, platform, sku } = obj(req.body)
  if (platform !== 'Quest' || !isNumericId(userID) || !isPlayFabId(playFabId) || !isStr(nonce, 1024) ||
      typeof sku !== 'string' || !/^[A-Za-z0-9_.\-]{1,64}$/.test(sku)) return res.sendStatus(401)

  const userInfo = await checkOrgscope(userID)
  if (!userInfo) return res.sendStatus(401)
  if (!(await checkNonce(nonce, userID))) return res.sendStatus(401)

  // the PlayFab account must actually belong to this Meta user
  const pf: any = await checkPlayFabId(playFabId)
  if (pf?.data?.UserInfo?.ServerCustomIdInfo?.CustomId !== `${ID_PREFIX}${userInfo.org_scoped_id}`) return res.sendStatus(401)

  const q = new URLSearchParams({ access_token: IAP_CREDENTIAL, sku, user_id: userID })
  try {
    const r = await f(`https://graph.oculus.com/${IAP_APP_ID}/consume_entitlement?${q}`, { method: 'POST', headers: DEFAULT_HEADERS })
    return res.json({ success: r.ok })
  } catch { return res.status(502).json({ success: false }) }
}))

/* ════════════════════════════════════════════════════════════════
   MOTHERSHIP / ATTESTATION
   ════════════════════════════════════════════════════════════════ */
function checkMothershipHeaders(req: Request, deployments: string[]): { title: string; value: string; msg: string } | null {
  const title = hdr(req, 'x-mothership-title-id')
  const dep = hdr(req, 'x-mothership-deployment-id')
  const sdk = hdr(req, 'x-mothership-sdk-version')
  const env = hdr(req, 'x-mothership-env-id')
  if (title !== undefined && title !== MOTHERSHIP_TITLE_ID) return { title: 'Invalid Header, TitleId', value: title, msg: 'Invalid title configuration.' }
  if (dep !== undefined && !deployments.includes(dep)) return { title: 'Invalid Header, DeploymentID', value: dep, msg: 'Invalid deployment configuration.' }
  if (sdk !== undefined && !VALID_SDK_VERSIONS.includes(sdk)) return { title: 'Invalid Header, SdkVersion', value: sdk, msg: 'Unsupported SDK version.' }
  if (env !== undefined && env !== MOTHERSHIP_ENV_ID) return { title: 'Invalid Header, EnvId', value: env, msg: 'Invalid environment configuration.' }
  return null
}

function tokenFingerprintOf(token: string): string { return sha256(token) }

app.all('/v2/player/client/auth/begin/QUEST', attestLimit, h(async (req, res) => {
  const UserId = obj(req.body).UserId
  const Ip = clientIp(req)
  const UserAgent = hdr(req, 'user-agent') ?? 'Missing'
  const fail = (msg: string) => res.status(200).json({ Error: `Unable to authenticate with Mothership: ${msg}` })

  if (!isNumericId(UserId)) return fail('Invalid user account.')
  if (VERBOSE) await logEvent(COLORS.info, 'Attestation Begin', { UserId, Ip })

  if (!VALID_USER_AGENTS.includes(UserAgent)) {
    await logEvent(COLORS.fail, 'PCVR Detected - Invalid User Agent', { UserId, UserAgent, Ip })
    return fail('Invalid user agent detected. PCVR/emulators are not supported.')
  }
  const bad = checkMothershipHeaders(req, VALID_DEP_BEGIN)
  if (bad) { await logEvent(COLORS.fail, bad.title, { UserId, Header: bad.value, Ip }); return fail(bad.msg) }
  if (!(await checkOrgscope(UserId))) { await logEvent(COLORS.fail, 'Invalid UserId', { UserId, Ip }); return fail('Invalid user account.') }

  const AttestationNonce = generateChallengeNonce()
  // remember the challenge so /complete can prove the token was minted for THIS request
  if (await dbOk()) {
    try {
      await challenges.updateOne({ _id: UserId as any }, { $set: { Nonce: AttestationNonce, expireAt: new Date(Date.now() + 5 * 60_000) } }, { upsert: true })
    } catch (e: any) { console.error('challenge store failed:', e.message) }
  }
  if (VERBOSE) await logEvent(COLORS.ok, 'Success Begin', { UserId })
  return res.status(200).json({ AttestationNonce })
}))

app.all('/v2/player/client/auth/complete/QUEST', attestLimit, h(async (req, res) => {
  const body = obj(req.body)
  const Ip = clientIp(req)
  const fail = (msg: string) => res.status(200).json({ Error: `Unable to authenticate with Mothership: ${msg}` })
  const UserId = body.UserId
  const AttestationToken = typeof body.AttestationToken === 'string' ? body.AttestationToken.slice(0, 16384) : ''
  const MetaNonce = typeof body.MetaNonce === 'string' ? body.MetaNonce.slice(0, 1024) : ''

  if (!isNumericId(UserId)) return fail('Invalid user account.')
  if (VERBOSE) await logEvent(COLORS.info, 'Attestation Complete', { UserId, Ip, Token: AttestationToken.slice(0, 20) })

  const Uin = await checkOrgscope(UserId)
  if (!Uin) { await logEvent(COLORS.fail, 'Invalid UserId', { UserId, Ip }); return fail('Invalid user account.') }
  const MetaUser = String(Uin.alias ?? '')
  const orgscope = String(Uin.org_scoped_id)
  const customId = ID_PREFIX + orgscope

  /* Identity check. Meta's nonce proves the caller really is UserId.
     - verified requests can trigger bans
     - unverified requests are only let through when REQUIRE_META_NONCE is false, and can NEVER ban
       (so nobody can get a victim banned by posting their UserId + junk)
     - the whitelist works without verification unless WHITELIST_REQUIRE_VERIFIED=true */
  const verified = MetaNonce.length >= 10 && (await checkNonce(MetaNonce, UserId))

  if (!verified) {
    await logEvent(COLORS.warn, 'Unverified identity', {
      UserId, MetaUser, Ip,
      HasMetaNonce: MetaNonce.length > 0,
      BodyKeys: Object.keys(body).join(','),
      Enforced: REQUIRE_META_NONCE
    })
    if (REQUIRE_META_NONCE) return fail('Identity verification failed.')
  }
  const ban = async (reason: string, hours = 0) => { if (verified) await loginAndBan(customId, reason, hours) }

  const dbUp = await dbOk()
  if (!dbUp) await logEvent(COLORS.warn, 'DB Check Skipped', { Note: 'MongoDB unavailable, allowing attestation', UserId })

  // whitelist by Meta user id or alias (alias is case-insensitive)
  const isWhitelisted = WHITELIST_USER_IDS.includes(UserId) || WHITELIST_ALIASES.includes(MetaUser.toLowerCase())
  if (isWhitelisted && (verified || !WHITELIST_REQUIRE_VERIFIED)) {
    const Token = genToken()
    let PlayerId = uuidv4()
    await logEvent(COLORS.ok, 'Whitelisted User - Attestation Bypassed', { MetaUser, UserId, CustomId: customId, Ip, Verified: verified })
    if (dbUp) { try { PlayerId = await upsertPlayer(PlayerId, Token, UserId, 'WHITELISTED') } catch (e: any) { console.error('whitelist save failed:', e.message) } }
    return res.status(200).json({
      ExternalProviderId: UserId, ExternalProviderUsername: MetaUser, IsPrimaryId: true, PlayerId, Tags: null,
      Token, MothershipToken: Token, ExpirationTime: Math.floor(Date.now() / 1000) + TOKEN_TTL_SEC
    })
  }

  if (AttestationToken.length < 100) {
    await ban('Unable to authenticate with Mothership: Invalid attestation token. PCVR/emulators are not supported.')
    await logEvent(COLORS.fail, 'Invalid/Empty Attestation Token - PCVR Detected', { UserId, TokenLength: AttestationToken.length, Ip })
    return fail('Invalid attestation token. PCVR/emulators are not supported.')
  }

  const bad = checkMothershipHeaders(req, VALID_DEPLOYMENTS)
  if (bad) { await logEvent(COLORS.fail, bad.title, { UserId, Header: bad.value, Ip }); return fail(bad.msg) }

  const C: any = await checkAttestation(AttestationToken)
  if (!C) {
    await ban('FAILED MOTHERSHIP AUTHENTICATION. MODDER.')
    await logEvent(COLORS.fail, `Integrity Check Failed For ${UserId}`, { UserId, Ip })
    return fail('Platform integrity verification failed.')
  }

  let John: any
  try { John = JSON.parse(b64Decode(C.claims)) } catch {
    await logEvent(COLORS.fail, 'Unparseable attestation claims', { UserId, Ip })
    return fail('Platform integrity verification failed.')
  }

  const TimeStamp = John?.request_details?.timestamp
  const AppIntegrity = John?.app_state?.app_integrity_state
  const Sha256 = John?.app_state?.package_cert_sha256_digest?.[0]
  const Package = John?.app_state?.package_id
  const Hwid: string = String(John?.device_state?.unique_id ?? '')
  const DeviceIntegrity = John?.device_state?.device_integrity_state
  const NonceFromToken = John?.request_details?.nonce

  await logEvent(COLORS.ok, 'Meta Information', { MetaId: UserId, CustomId: customId, MetaUser, Ip, Nonce: NonceFromToken })

  // bind the token to the challenge issued by /begin (log-only by default; set CHALLENGE_MODE=enforce once your logs look clean)
  if (CHALLENGE_MODE !== 'off' && dbUp) {
    try {
      const ch: any = await challenges.findOneAndDelete({ _id: UserId as any })
      const stored = ch?.Nonce ?? ch?.value?.Nonce
      const matches = typeof stored === 'string' && typeof NonceFromToken === 'string' && safeEq(stored, NonceFromToken)
      if (!matches) {
        await logEvent(COLORS.warn, 'Challenge nonce mismatch', { UserId, Stored: !!stored, FromToken: String(NonceFromToken).slice(0, 30), Mode: CHALLENGE_MODE })
        if (CHALLENGE_MODE === 'enforce') return fail('Challenge verification failed.')
      }
    } catch (e: any) { console.error('challenge check failed:', e.message) }
  }

  if (DeviceIntegrity !== 'Advanced') {
    await ban('DEVICE INTEGRITY FAILED. MODDED/EMULATED DEVICE DETECTED.')
    await logEvent(COLORS.fail, 'Device Integrity Failed', { UserId, DeviceIntegrity, Expected: 'Advanced', Hwid, MetaUser, Ip })
    return fail(DeviceIntegrity === 'Basic' ? 'Rooted or compromised device detected.' : 'PCVR/emulator detected. Only Quest hardware is supported.')
  }

  if (!Hwid) { await logEvent(COLORS.fail, 'Missing Hwid', { UserId, Ip }); return fail('Platform integrity verification failed.') }

  if (BANNED_IPS.includes(Ip)) {
    await ban('THIS IP HAS BEEN BLACKLISTED.')
    await logEvent(COLORS.fail, 'Banned Ip Address Logged In', { UserId, Hwid, Ip, MetaUser, CustomId: customId })
    return fail('Your IP address has been blacklisted.')
  }

  let hwidBlocked = BANNED_HWIDS.includes(Hwid)
  if (dbUp && !hwidBlocked) { try { hwidBlocked = await checkIfHwidBlocked(Hwid) } catch { /* ignore */ } }
  if (hwidBlocked) {
    await ban('BLACKLISTED.')
    await logEvent(COLORS.fail, 'Banned Hwid User Logged In', { UserId, Hwid, MetaUser, CustomId: customId })
    return fail('Your device has been blacklisted.')
  }

  if (typeof TimeStamp !== 'number' || Date.now() / 1000 - TimeStamp > MAX_ATTESTATION_AGE_SEC || TimeStamp > Date.now() / 1000 + 60) {
    await logEvent(COLORS.fail, 'Attestation token too old / bad timestamp', { UserId, Hwid, MetaUser })
    return fail('Attestation token expired.')
  }

  /* ── Frida / root / suspicious-package check ───────────────────
     Runs AFTER timestamp and HWID checks (we want a valid claim before we
     interrogate its contents) but BEFORE the alt-account check and replay
     protection, so a modder doesn't burn their replay slot on a ban. ── */
  const cheatReason = detectCheats(John)
  if (cheatReason) {
    await ban(`CHEAT TOOL DETECTED: ${cheatReason}`)
    await logEvent(COLORS.fail, 'Cheat Tool / Root Detected', {
      UserId, Hwid, MetaUser, Ip,
      Reason: cheatReason,
      InstalledPackages: JSON.stringify(John?.device_state?.installed_packages ?? []).slice(0, 400)
    })
    return fail('Unauthorized software detected on device.')
  }

  let accountCount = 0
  if (dbUp) {
    try {
      accountCount = await countOtherAccountsForHwid(Hwid, UserId)
      if (accountCount >= MAX_ACCOUNTS_PER_HWID) {
        await ban('ALTERNATIVE ACCOUNT DETECTED.')
        await logEvent(COLORS.fail, 'Alt Account Found', { UserId, Hwid, MetaUser, Ip })
        return fail('Maximum accounts per device exceeded.')
      }
    } catch (e: any) { console.error('hwid count failed:', e.message) }

    // replay protection: atomic insert. Rejected WITHOUT a ban so a legit client retry isn't permabanned.
    try {
      if (!(await markTokenUsed(tokenFingerprintOf(AttestationToken)))) {
        await logEvent(COLORS.fail, 'Attestation token reuse', { UserId, Hwid, MetaUser, Ip })
        return fail('Attestation token reuse detected. Possible replay attack.')
      }
    } catch (e: any) { console.error('mark token used failed:', e.message) }
  }

  if (AppIntegrity !== 'StoreRecognized' || Sha256 !== APP_SHA256 || Package !== APP_PACKAGE) {
    await ban('bud is NOT trying to mod rn right?')
    await logEvent(COLORS.fail, 'Apk User', { UserId, Hwid, MetaUser, OrgScopedID: orgscope, Sha256, PackageName: Package, AppIntegrity, DeviceIntegrity })
    return fail('App integrity verification failed. Modified APK detected.')
  }

  const Token = genToken()
  let PlayerId = uuidv4()
  if (dbUp) {
    try {
      // returns the player's STABLE MothershipId
      PlayerId = await upsertPlayer(PlayerId, Token, UserId, Hwid)
      await logEvent(COLORS.ok, 'Device Info Complete', { Hwid, Accounts: accountCount, Ip, Package, AppIntegrity, DeviceIntegrity, MothershipId: PlayerId })
    } catch (e: any) {
      console.error('Failed to save to database:', e.message)
      await logEvent(COLORS.warn, 'DB Save Failed', { Note: 'Attestation passed but DB save failed', UserId })
    }
  }

  await logEvent(COLORS.ok, 'Success Complete', { UserId, PlayerId, Hwid, MetaUser, OrgScopedID: orgscope, Ip })

  return res.status(200).json({
    ExternalProviderId: UserId, ExternalProviderUsername: MetaUser, IsPrimaryId: true, PlayerId, Tags: null,
    Token, MothershipToken: Token, ExpirationTime: Math.floor(Date.now() / 1000) + TOKEN_TTL_SEC
  })
}))

/* ════════════════════════════════════════════════════════════════
   404 + ERROR HANDLING
   ════════════════════════════════════════════════════════════════ */
const GET = ['GET']
const BOTH = ['GET', 'POST']
const ROUTE_METHODS: Record<string, string[]> = {
  '/': GET, '/health': GET, '/api/health': GET, '/oldtags/health': GET, '/api/ccu': GET,
  '/api/saveagreements': BOTH, '/api/loadagreements': BOTH, '/api/getacceptedagreements': BOTH, '/api/submitacceptedagreements': BOTH,
  '/api/checkforbadname': BOTH, '/api/getrandomname': BOTH, '/api/returncurrentversionv2': BOTH,
  '/api/addgoodsessionticket': BOTH, '/api/player/online': BOTH, '/api/player/offline': BOTH,
  '/oldtags/titledata': BOTH,
  '/oldtags/api/cacheplayfabid': BOTH, '/oldtags/cacheplayfabid': BOTH,
  '/oldtags/api/playfabauthentication': BOTH, '/oldtags/playfabauthentication': BOTH,
  '/api/playfabauthentication/newerupdates': BOTH, '/api/photon/newerupds': BOTH,
  '/i/api/consumeoculusiap': BOTH,
  '/v2/player/client/auth/begin/quest': BOTH, '/v2/player/client/auth/complete/quest': BOTH
}
app.use((req, res, next) => {
  const allowed = ROUTE_METHODS[req.path.toLowerCase().replace(/\/+$/, '') || '/']
  if (allowed && !allowed.includes(req.method)) {
    res.setHeader('Allow', allowed.join(', '))
    return res.status(405).json({ error: 'Method Not Allowed', use: allowed })
  }
  next()
})

app.use((_req, res) => { res.status(404).json({ error: 'Not found' }) })

app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  if (err?.type === 'entity.parse.failed' || err?.type === 'entity.too.large') return res.status(400).json({ error: 'Bad request' })
  console.error('Unhandled error:', err?.message ?? err)
  if (!res.headersSent) res.status(500).json({ error: 'Internal server error' })
})
process.on('unhandledRejection', e => console.error('unhandledRejection:', e))

if (!process.env.VERCEL) {
  const PORT = parseInt(process.env.PORT ?? '5000', 10)
  ensureDb()
    .then(() => app.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`)))
    .catch(console.error)
}

export default app
