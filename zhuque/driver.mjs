#!/usr/bin/env node
// Long-lived local driver for the Zhuque web detector.
// Speaks newline-delimited JSON over stdin/stdout with the Python server:
//   <- {"id":1,"op":"detect","text":"...","captcha_timeout_ms":60000}
//   -> {"id":1,"event":"progress",...} / {"id":1,"event":"captcha",...} / {"id":1,"event":"result","data":{...}} / {"id":1,"event":"error","error":"..."}
// Keeps ONE Chrome window; rotates fingerprint by clearing localStorage fp and reloading;
// brings the window to front only when a captcha appears so the user can solve it manually.
import readline from 'node:readline';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { createRequire } from 'node:module';

// Resolve patchright from: local node_modules, ZHUQUE_PATCHRIGHT, ~/.zhuque/node_modules, ~/.dsh/stealth-browser/node_modules
const require_ = createRequire(import.meta.url);
function loadPatchright() {
  const candidates = [];
  if (process.env.ZHUQUE_PATCHRIGHT) candidates.push(process.env.ZHUQUE_PATCHRIGHT);
  candidates.push('patchright');
  candidates.push(path.join(os.homedir(), '.zhuque', 'node_modules', 'patchright'));
  candidates.push(path.join(os.homedir(), '.dsh', 'stealth-browser', 'node_modules', 'patchright'));
  candidates.push('C:/Users/Administrator/Documents/deepseek-harness/default-workspace/zhuque-work/webtest/node_modules/patchright');
  for (const c of candidates) {
    try { return require_(c); } catch {}
  }
  throw new Error('patchright not found: npm i patchright or set ZHUQUE_PATCHRIGHT');
}
const { chromium } = loadPatchright();

const URL = 'https://matrix.tencent.com/ai-detect/ai_gen_txt';
const PROFILE = process.env.ZHUQUE_PROFILE || path.join(os.homedir(), '.zhuque', 'browser-profile');
const HEADLESS = process.env.ZHUQUE_HEADLESS === '1';
const MIN_TEXT = 350; // website minimum
const ROTATE_AFTER = 4;

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let ctx = null, page = null, busy = false;

function emit(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }

async function ensureBrowser() {
  if (ctx && page && !page.isClosed()) return;
  fs.mkdirSync(PROFILE, { recursive: true });
  ctx = await chromium.launchPersistentContext(PROFILE, {
    channel: 'chrome',
    headless: HEADLESS,
    viewport: null,
    args: ['--start-maximized', '--disable-features='],
  });
  page = ctx.pages()[0] || await ctx.newPage();
  page.on('websocket', ws => {
    ws.on('framesent', f => { if (active) active.frames.push({ dir: 'sent', p: String(f.payload) }); });
    ws.on('framereceived', f => { if (active) active.frames.push({ dir: 'recv', p: String(f.payload) }); });
  });
}

let active = null; // { id, frames, resolve... }

async function loadPage() {
  await page.goto(URL, { waitUntil: 'domcontentloaded', timeout: 60000 });
  await page.waitForSelector('button.submit-btn, textarea', { timeout: 30000 }).catch(() => {});
  await page.waitForTimeout(1200);
}

async function clearExamples() {
  const clearBtn = page.locator('button', { hasText: '清空' }).first();
  if (await clearBtn.count()) {
    await clearBtn.click({ timeout: 5000 }).catch(() => {});
    await page.waitForTimeout(500);
  }
  const ta = page.locator('textarea').first();
  await ta.waitFor({ state: 'visible', timeout: 15000 });
  return ta;
}

// Bring window to front and flash the taskbar so the user notices the captcha.
async function bringToFront() {
  try {
    await page.evaluate(() => { window.focus(); }).catch(() => {});
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('Browser.setWindowBounds', { windowId: (await cdp.send('Browser.getWindowForTarget')).windowId, bounds: { windowState: 'normal' } }).catch(() => {});
    await page.bringToFront();
  } catch {}
}

async function minimize() {
  try {
    const cdp = await ctx.newCDPSession(page);
    const { windowId } = await cdp.send('Browser.getWindowForTarget');
    await cdp.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'minimized' } });
  } catch {}
}

function captchaVisible() {
  return page.evaluate(() => {
    const f = [...document.querySelectorAll('iframe')].find(x => /captcha/.test(x.src));
    if (!f) return false;
    const r = f.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && f.offsetParent !== null;
  }).catch(() => false);
}

async function resetFingerprint() {
  await page.evaluate(() => {
    try { localStorage.removeItem('fp'); } catch {}
    try { localStorage.removeItem('aiGenTxtRemainingCount'); } catch {}
    try { localStorage.removeItem('aiGenTxtLastCheckDate'); } catch {}
    try { localStorage.removeItem('aiGenAccessToken'); } catch {}
  }).catch(() => {});
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(1500);
}

async function doDetect(req) {
  const { id, text } = req;
  const timeoutMs = Number(req.captcha_timeout_ms || 60000);
  const frames = [];
  active = { id, frames };
  const t0 = Date.now();
  await ensureBrowser();
  if (page.isClosed()) { ctx = null; await ensureBrowser(); }
  if (!page.url().startsWith('https://matrix.tencent.com')) {
    await loadPage();
  } else {
    await page.reload({ waitUntil: 'domcontentloaded' }).catch(() => {});
    await page.waitForSelector('button.submit-btn, textarea', { timeout: 30000 }).catch(() => {});
    await page.waitForTimeout(1000);
  }
  await minimize(); // keep the window out of the way until a captcha needs the user
  const ta = await clearExamples();
  await ta.fill(text);
  await page.waitForTimeout(300);
  await page.locator('button.submit-btn').first().click({ timeout: 10000 });

  let outcome = null;
  let captchaShown = false;
  let captchaDeadline = 0;
  const totalDeadline = Date.now() + Math.max(timeoutMs + 180000, 240000);

  while (Date.now() < totalDeadline) {
    await page.waitForTimeout(500);
    // 1) check frames for result / errors
    for (const f of frames) {
      if (f.dir !== 'recv') continue;
      let m; try { m = JSON.parse(f.p); } catch { continue; }
      if (m.confidence !== undefined && m.segment_labels) { outcome = { ok: true, data: m }; break; }
      if (m.status === 'limited') { outcome = { ok: false, error: 'limited', detail: m }; break; }
      if (m.evil_level !== undefined && String(m.evil_level) !== '0' && String(m.evil_level) !== '') { outcome = { ok: false, error: 'evil_level', evil_level: m.evil_level, detail: m }; break; }
      if (m.status === 'failed' && m.msg && !/Invalid request/i.test(m.msg)) { outcome = { ok: false, error: 'detect_failed', message: m.msg }; break; }
    }
    if (outcome) break;

    // 2) captcha visibility
    const cap = await captchaVisible();
    if (cap) {
      if (!captchaShown) {
        captchaShown = true;
        captchaDeadline = Date.now() + timeoutMs;
        await bringToFront();
        emit({ id, event: 'captcha', message: '验证码已弹出，请手动完成后脚本会自动继续', timeout_ms: timeoutMs });
      } else if (Date.now() > captchaDeadline) {
        outcome = { ok: false, error: 'captcha_timeout', message: '验证码超时未完成' };
        break;
      }
    } else if (captchaShown) {
      // captcha disappeared; keep waiting for WS result
    }
  }
  active = null;
  if (!outcome) outcome = { ok: false, error: 'timeout', message: '检测超时' };
  outcome.elapsed_ms = Date.now() - t0;
  await minimize().catch(() => {});
  return outcome;
}

let rotateCount = 0;

rl.on('line', async (line) => {
  let req; try { req = JSON.parse(line); } catch { return; }
  if (req.op === 'detect') {
    if (busy) { emit({ id: req.id, event: 'error', error: 'busy' }); return; }
    busy = true;
    try {
      let res = await doDetect(req);
      if (res.ok) {
        rotateCount += 1;
        emit({ id: req.id, event: 'result', data: res.data, elapsed_ms: res.elapsed_ms });
        if (rotateCount >= ROTATE_AFTER) {
          rotateCount = 0;
          await resetFingerprint().catch(() => {});
          emit({ id: req.id, event: 'rotated', reason: 'count' });
        }
      } else if (res.error === 'limited') {
        // rotate the fingerprint BEFORE reporting the error so an immediate retry sees a fresh context
        await resetFingerprint().catch(() => {});
        emit({ id: req.id, event: 'error', error: 'limited', message: 'limited', rotated: true });
      } else if (res.error === 'evil_level') {
        emit({ id: req.id, event: 'error', error: 'evil_level', evil_level: res.evil_level, message: '触发 evil_level 风控' });
      } else if (res.error === 'captcha_timeout') {
        emit({ id: req.id, event: 'error', error: 'captcha_timeout', message: '验证码超时未完成' });
      } else {
        emit({ id: req.id, event: 'error', error: res.error || 'unknown', message: res.message || '' });
      }
    } catch (e) {
      emit({ id: req.id, event: 'error', error: 'driver_error', message: String(e && e.stack || e).slice(0, 600) });
    } finally {
      busy = false;
    }
  } else if (req.op === 'rotate') {
    try { await ensureBrowser(); await resetFingerprint(); emit({ id: req.id, event: 'rotated', reason: 'manual' }); }
    catch (e) { emit({ id: req.id, event: 'error', error: 'rotate_failed', message: String(e).slice(0, 300) }); }
  } else if (req.op === 'quit') {
    try { if (ctx) await ctx.close(); } catch {}
    process.exit(0);
  }
});
