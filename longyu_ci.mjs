// Longyu MINE daily runner (GitHub Actions).
// Bundle: bundle.enc.b64 = openssl aes-256-cbc/pbkdf2 encrypted JSON
//   [{label, address, installId, privateKey}]
// Passphrase comes only from the LONGYU_PASSPHRASE Actions secret.
// Private keys are decrypted transiently in memory, sign locally, never sent
// to the server, never printed. Tokens are never printed or stored.
// Each run, per account: sign in -> start mining if canStart (PoW + chain
// check) -> else chain-check the active session (bonus, cap 10/session)
// -> claim rewards if claimable > 0. Turnstile is never bypassed: if the
// server demands it, the run reports TURNSTILE_REQUIRED for that account.
import fs from 'fs';
import crypto from 'crypto';
import { execFileSync } from 'child_process';
import { Wallet, Interface } from 'ethers';

const API = 'https://api.longyu.network';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36';
const L1_RPCS = ['https://bsc-rpc.publicnode.com', 'https://bsc-dataseed.bnbchain.org', 'https://bsc.drpc.org'];
const L2_RPC = 'https://rpc.longyu.network';
const OUTPUT_ORACLE = '0x77fF9CDD8B92869D428956695dE0e2d94a75aDC8';
const MESSAGE_PASSER = '0x4200000000000000000000000000000000000016';
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const fmt = (wei) => (Number(BigInt(wei ?? 0)) / 1e18).toFixed(4);
const wib = (ts) => ts ? new Date(Number(ts) * 1000).toLocaleString('id-ID', { timeZone: 'Asia/Jakarta', hour12: false }) + ' WIB' : '-';

function loadBundle() {
  if (!process.env.LONGYU_PASSPHRASE) throw new Error('LONGYU_PASSPHRASE secret missing');
  const enc = Buffer.from(fs.readFileSync(new URL('./bundle.enc.b64', import.meta.url), 'utf8').trim(), 'base64');
  const txt = execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-pass', 'env:LONGYU_PASSPHRASE'],
    { input: enc, encoding: 'utf8', maxBuffer: 1024 * 1024 });
  return JSON.parse(txt);
}

let accessToken = null;
async function api(method, path, body) {
  const headers = { 'content-type': 'application/json', 'user-agent': UA, origin: 'https://mine.longyu.network', referer: 'https://mine.longyu.network/' };
  if (accessToken) headers.authorization = `Bearer ${accessToken}`;
  const res = await fetch(`${API}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  if (!res.ok) { const e = new Error(`${method} ${path} -> HTTP ${res.status} ${json?.error ?? text.slice(0, 160)}`); e.code = json?.error; throw e; }
  return json;
}

async function rpcAny(urls, method, params) {
  let last;
  for (const url of urls) {
    try {
      const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      const j = await res.json();
      if (j.error || j.result === undefined) throw new Error(j.error?.message ?? 'no result');
      return j.result;
    } catch (e) { last = e; }
  }
  throw last;
}
const oracleIface = new Interface([
  'function latestOutputIndex() view returns (uint256)',
  'function getL2Output(uint256 index) view returns ((bytes32 outputRoot, uint128 timestamp, uint128 l2BlockNumber))',
]);
async function checkChain(index) {
  let idx = index;
  if (idx === undefined || idx === null) {
    const out = await rpcAny(L1_RPCS, 'eth_call', [{ to: OUTPUT_ORACLE, data: oracleIface.encodeFunctionData('latestOutputIndex', []) }, 'latest']);
    idx = oracleIface.decodeFunctionResult('latestOutputIndex', out)[0];
  }
  const out = await rpcAny(L1_RPCS, 'eth_call', [{ to: OUTPUT_ORACLE, data: oracleIface.encodeFunctionData('getL2Output', [idx]) }, 'latest']);
  const decoded = oracleIface.decodeFunctionResult('getL2Output', out)[0];
  const hexBlock = '0x' + BigInt(decoded.l2BlockNumber ?? decoded[2]).toString(16);
  const [block, proof] = await Promise.all([
    rpcAny([L2_RPC], 'eth_getBlockByNumber', [hexBlock, false]),
    rpcAny([L2_RPC], 'eth_getProof', [MESSAGE_PASSER, [], hexBlock]),
  ]);
  return { index: BigInt(idx), parts: { stateRoot: block.stateRoot, messagePasserRoot: proof.storageHash, blockHash: block.hash } };
}

function zeroBits(buf) { let o = 0; for (const n of buf) { if (n !== 0) return o + Math.clz32(n) - 24; o += 8; } return o; }
function solvePuzzle(nonce, bits) {
  for (let c = 0; ; c++) {
    if (zeroBits(crypto.createHash('sha256').update(`${nonce}:${c}`).digest()) >= bits) return String(c);
  }
}

async function attestDevice() {
  const ch = await api('POST', '/v1/device/challenge');
  if (ch.humanCheck !== false) { const e = new Error('TURNSTILE_REQUIRED device attestation'); e.code = 'turnstile_required'; throw e; }
  const r = await api('POST', '/v1/device/attest', { challengeId: ch.challengeId, token: 'skipped' });
  if (!r.attested) throw new Error('device attest returned attested=false');
  console.log('  device attested (humanCheck=false)');
}

async function startMining() {
  let ch;
  try { ch = await api('POST', '/v1/mining/challenge'); }
  catch (e) {
    if (e.code === 'device_not_attested') { await attestDevice(); ch = await api('POST', '/v1/mining/challenge'); }
    else throw e;
  }
  if (ch.pulseRequired) { const e = new Error('TURNSTILE_REQUIRED mining pulse check'); e.code = 'turnstile_required'; throw e; }
  let work;
  if (ch.work) {
    work = {};
    if (ch.work.bits > 0) work.counter = solvePuzzle(ch.nonce, ch.work.bits);
    if (ch.work.output) {
      try { work.parts = (await checkChain(BigInt(ch.work.output.index))).parts; }
      catch (e) { console.log('  chain check at start failed (tolerated):', e.message); }
    }
  }
  await api('POST', '/v1/mining/start', { challengeId: ch.challengeId, work });
  console.log('  mining session STARTED');
}

async function doTasks() {
  // Quest boost: +5% per task for 6 hours (boostBps/hours from server).
  // User instruction 21 Dec: just open then verify, no need to actually do
  // like/repost/reply/share/tg tasks; follow is the exception (must really
  // follow, cannot be worked by script) so it is skipped here.
  // Proven 21 Dec on akun1 share-28: open -> wait ~15s -> verify = done.
  // Verify too early returns HTTP 409 not_confirmed, so wait 20s after opens.
  // Proven 21 Dec: repost/like/reply/tg tasks are one-time; re-verify after
  // boost expiry returns the OLD boostEndsAt (no renewal) and spamming them
  // hits HTTP 429. Only the daily share-<day> task renews. So todo = tasks
  // not done yet (new share each day, any new quest), follow excluded.
  const t = await api('GET', '/v1/tasks?with=reply,telegram');
  if (!t.eligible) { console.log(`  tasks: not eligible (${t.reason ?? '?'})`); return; }
  const todo = t.tasks.filter(x => x.kind !== 'follow' && !x.done);
  const follow = t.tasks.find(x => x.kind === 'follow');
  console.log(`  tasks: ${t.tasks.filter(x => x.done).length}/${t.tasks.length} done, todo=${todo.length}, follow=${follow ? (follow.done ? 'done' : 'NOT done (manual)') : 'none'}`);
  if (!todo.length) return;
  for (const x of todo) {
    try { await api('POST', `/v1/tasks/${x.id}/open`); } catch (e) { console.log(`  task open ${x.id} ERROR ${e.message}`); }
    await sleep(1000);
  }
  await sleep(20000);
  let done = 0;
  for (const x of todo) {
    try {
      const r = await api('POST', `/v1/tasks/${x.id}/verify`);
      if (r.done) done++;
      console.log(`  task ${x.id} verify done=${r.done} boostEnds=${wib(r.boostEndsAt)}`);
    } catch (e) { console.log(`  task verify ${x.id} ERROR ${e.message}`); }
    await sleep(1000);
  }
  console.log(`  tasks verified this run: ${done}/${todo.length}`);
}

async function runAccount(acct) {
  const wallet = new Wallet(acct.privateKey);
  if (wallet.address.toLowerCase() !== acct.address.toLowerCase()) throw new Error('bundle address mismatch');
  accessToken = null;
  const ch = await api('POST', '/v1/auth/wallet/challenge', { address: wallet.address });
  const signature = await wallet.signMessage(ch.message);
  const fin = await api('POST', '/v1/auth/wallet/finish', { address: wallet.address, nonce: ch.nonce, signature, installId: acct.installId, platform: 'web' });
  accessToken = fin.accessToken;
  const me = await api('GET', '/v1/me');
  let status = await api('GET', '/v1/mining/status');
  console.log(`[${acct.label}] @${me.xUsername} ${me.handle} tier=${me.tier} banned=${me.banned} humanCheck=${me.humanCheck}`);
  console.log(`  before: canStart=${status.canStart} checks=${status.session?.chainChecks ?? 0} nextAllowed=${wib(status.nextAllowedAt)} perHour=${fmt(status.estimatedPerHour)} earned=${fmt(status.balances?.earned)} claimable=${fmt(status.balances?.claimable)}`);

  if (status.canStart) await startMining();
  else if (status.session && Number(status.session.endsAt) > Date.now() / 1000) {
    const cc = await checkChain();
    const last = BigInt(status.session.lastCheckedOutput ?? 0);
    if (cc.index > last) {
      // mining/check rate-limits per IP (429); retry once, never fail the
      // account over a check — mining restart/claim/tasks must still run.
      for (let attempt = 1; attempt <= 2; attempt++) {
        try {
          const r = await api('POST', '/v1/mining/check', { index: String(cc.index), parts: cc.parts });
          console.log(`  chain check index=${cc.index} (last=${last}) ->`, JSON.stringify(r).slice(0, 200));
          break;
        } catch (e) {
          console.log(`  chain check attempt ${attempt} ERROR ${e.message}`);
          if (attempt === 1) await sleep(15000);
        }
      }
    } else console.log(`  chain check skipped: index=${cc.index} already checked (counted=false for repeats, avoids 429)`);
  } else console.log('  resting, no active session');

  const rewards = await api('GET', '/v1/rewards');
  if (BigInt(rewards.claimable ?? 0) > 0n) {
    const r = await api('POST', '/v1/rewards/claim');
    console.log(`  CLAIMED ${fmt(rewards.claimable)} LONG ->`, JSON.stringify(r).slice(0, 200));
  }
  try { await doTasks(); } catch (e) { console.log(`  tasks ERROR ${e.message}`); }
  status = await api('GET', '/v1/mining/status');
  console.log(`  after: canStart=${status.canStart} checks=${status.session?.chainChecks ?? 0} checkBps=${status.bonuses?.checkBps ?? 0} taskBps=${status.taskBps} nextAllowed=${wib(status.nextAllowedAt)} earned=${fmt(status.balances?.earned)} claimable=${fmt(status.balances?.claimable)} pending=${fmt(status.balances?.pending)}`);
  accessToken = null;
}

const accounts = loadBundle();
console.log(`accounts in bundle: ${accounts.length}`);
let ok = 0;
for (const acct of accounts) {
  try { await runAccount(acct); ok++; }
  catch (e) { console.log(`[${acct.label}] ERROR: ${e.message}`); accessToken = null; }
  await sleep(10000); // spacing vs mining/check 429; 30s x 20 accounts blew the 10m job timeout 21 Dec
}
console.log(`done: ${ok}/${accounts.length} accounts OK`);
if (ok === 0) process.exit(1);
