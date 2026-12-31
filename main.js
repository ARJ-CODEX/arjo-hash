'use strict';
const { app, BrowserWindow, clipboard, ipcMain, dialog, shell, Menu } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');
const core = require('./src/core.js');
const engine = require('./src/engine.js');
const storage = require('./src/storage.js');

const SMOKE = process.env.ARJO_HASH_SMOKE === '1';
/* Smoke must never seed/overwrite the real user profile. */
if (SMOKE) app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-hash-smoke-userdata-')));
/* Anchor hrefs are normalized by Chromium: a bare origin gains a trailing
   slash. Allow both spellings or two of the three A.R.J links do nothing. */
const ALLOWED_EXTERNAL = new Set([
  'https://github.com/ARJ-CODEX',
  'https://arj-apps.pages.dev',
  'https://arj-apps.pages.dev/',
  'https://arj-donate.pages.dev',
  'https://arj-donate.pages.dev/',
]);

let win = null;
let data = storage.emptyData();
let dataFile = null;
let saveChain = Promise.resolve();
/* Exactly one hashing job at a time; cancel flips its signal and the
   streaming engine stops at the next chunk boundary. */
let activeJob = null;

function loadData() {
  dataFile = path.join(app.getPath('userData'), 'arjo-hash.json');
  data = storage.loadDataFile(dataFile);
}
function saveData() {
  const snapshot = data;
  saveChain = saveChain.then(
    () => storage.saveDataFile(dataFile, snapshot),
    () => storage.saveDataFile(dataFile, snapshot));
  return saveChain;
}

function createWindow() {
  win = new BrowserWindow({
    width: 1120, height: 780, minWidth: 480, minHeight: 560,
    title: 'ARJO Hash',
    icon: path.join(__dirname, 'assets', 'icon-256.png'),
    backgroundColor: '#14100c',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  Menu.setApplicationMenu(null);
  win.loadFile(path.join(__dirname, 'src', 'index.html'));
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (ALLOWED_EXTERNAL.has(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  const indexUrl = require('url').pathToFileURL(path.join(__dirname, 'src', 'index.html')).href;
  win.webContents.on('will-navigate', (event, url) => {
    if (url !== indexUrl && !url.startsWith(indexUrl + '#') && !url.startsWith(indexUrl + '?')) {
      event.preventDefault();
    }
  });
  win.on('closed', () => {
    if (activeJob) activeJob.signal.cancelled = true;
    win = null;
  });
  return win;
}

function sendProgress(view, payload) {
  if (win && !win.isDestroyed()) win.webContents.send('hash:progress', { view, ...payload });
}

/* Run fn(signal) as the single active job; concurrent starts are rejected
   honestly instead of queueing invisibly. Cancellation returns partial
   results where the caller collected them (fn may attach err.partial). */
async function runJob(fn) {
  if (activeJob) return { ok: false, error: 'Another hashing job is already running.' };
  const job = { signal: { cancelled: false } };
  activeJob = job;
  try {
    return await fn(job.signal);
  } catch (err) {
    if (err && err.code === 'ARJO_CANCELLED') {
      return { ok: true, canceled: true, ...(err.partial || {}) };
    }
    return { ok: false, error: err.message || 'Job failed.' };
  } finally {
    if (activeJob === job) activeJob = null;
  }
}

function validPath(p) {
  return typeof p === 'string' && p.length > 0 && p.length <= 4096 && !p.includes('\0');
}
function validHmac(h) {
  if (!h) return null;
  if (typeof h !== 'object' || typeof h.key !== 'string') return null;
  const check = core.validateKey(h.key, h.encoding);
  if (!check.ok) return { error: check.error };
  return { key: h.key, encoding: check.encoding, algo: core.isAlgo(h.algo) ? h.algo : 'sha256' };
}

/* Atomic export: unique tmp beside the target (wx, never follows a planted
   symlink), byte-verify the tmp, then rename over the target (a symlink
   target is replaced, not followed). A failed write leaves the old file. */
async function writeExportVerified(filePath, buffer, mode = 0o644) {
  const tmp = filePath + '.tmp-' + process.pid + '-' + require('crypto').randomBytes(6).toString('hex');
  try {
    await fs.promises.writeFile(tmp, buffer, { mode, flag: 'wx' });
    await fs.promises.chmod(tmp, mode).catch(() => {});
    const written = await fs.promises.readFile(tmp);
    if (!written.equals(buffer)) throw new Error('Write verification failed.');
    await fs.promises.rename(tmp, filePath);
  } catch (err) {
    try { await fs.promises.unlink(tmp); } catch (_) { /* already gone */ }
    throw err;
  }
}

function registerIpc() {
  const fromMainWindow = (e) => !!win && !win.isDestroyed() && e.sender === win.webContents;
  const reject = { ok: false, error: 'Rejected.' };

  ipcMain.handle('hash:get-data', (e) => (fromMainWindow(e) ? data : storage.emptyData()));

  ipcMain.handle('hash:save-data', async (e, incoming) => {
    if (!fromMainWindow(e)) return { ok: false, saveError: 'Rejected.' };
    data = storage.normalizeData(incoming);
    const ok = await saveData();
    return { ok, saveError: ok ? '' : 'Could not save to disk. Settings/history will not survive a restart.' };
  });

  ipcMain.handle('hash:pick-files', async (e, opts) => {
    if (!fromMainWindow(e)) return reject;
    const result = await dialog.showOpenDialog(win, {
      title: opts && opts.exactlyTwo ? 'Choose two files to compare' : 'Choose files to hash',
      properties: ['openFile', 'multiSelections'],
    });
    if (result.canceled || !result.filePaths.length) return { ok: false, canceled: true };
    if (result.filePaths.length > 500) {
      return { ok: false, error: 'Too many files: ' + result.filePaths.length + ' chosen, limit is 500. Nothing was hashed.' };
    }
    return { ok: true, paths: result.filePaths };
  });

  ipcMain.handle('hash:pick-folder', async (e) => {
    if (!fromMainWindow(e)) return reject;
    const result = await dialog.showOpenDialog(win, {
      title: 'Choose a folder to hash',
      properties: ['openDirectory'],
    });
    if (result.canceled || !result.filePaths[0]) return { ok: false, canceled: true };
    return { ok: true, path: result.filePaths[0] };
  });

  ipcMain.handle('hash:pick-sums', async (e) => {
    if (!fromMainWindow(e)) return reject;
    const result = await dialog.showOpenDialog(win, {
      title: 'Choose a checksum (sums) file',
      properties: ['openFile'],
      filters: [
        { name: 'Checksum files', extensions: ['sha256', 'sha512', 'sha1', 'md5', 'sum', 'sums', 'txt'] },
        { name: 'All files', extensions: ['*'] },
      ],
    });
    if (result.canceled || !result.filePaths[0]) return { ok: false, canceled: true };
    return { ok: true, path: result.filePaths[0] };
  });

  ipcMain.handle('hash:hash-files', async (e, job) => {
    if (!fromMainWindow(e)) return reject;
    if (!job || !Array.isArray(job.paths) || !job.paths.length || job.paths.length > 500 ||
        !job.paths.every(validPath)) {
      return { ok: false, error: 'Invalid file list.' };
    }
    const hmac = validHmac(job.hmac);
    if (hmac && hmac.error) return { ok: false, error: hmac.error };
    const algos = core.normalizeAlgos(job.algos);
    const view = job.view === 'cmp' ? 'cmp' : 'file';
    return runJob(async (signal) => {
      const results = [];
      try {
        for (let i = 0; i < job.paths.length; i++) {
          if (signal.cancelled) {
            const err = new engine.CancelledError();
            err.partial = { results };
            throw err;
          }
          try {
            const r = await engine.hashFile(job.paths[i], {
              algos, hmac, signal,
              onProgress: (done, total) => sendProgress(view, {
                phase: 'file', index: i, count: job.paths.length,
                relPath: path.basename(job.paths[i]), done, total,
              }),
            });
            results.push(r);
          } catch (err) {
            if (err.code === 'ARJO_CANCELLED') { err.partial = { results }; throw err; }
            results.push({
              path: job.paths[i], name: path.basename(job.paths[i]),
              size: null, digests: {}, error: err.message,
            });
          }
          sendProgress(view, { phase: 'batch', index: i + 1, count: job.paths.length, relPath: path.basename(job.paths[i]) });
        }
      } catch (err) {
        if (err.code === 'ARJO_CANCELLED' && !err.partial) err.partial = { results };
        throw err;
      }
      const comparison = typeof job.expected === 'string' && job.expected.trim()
        ? core.detectFromExpected(job.expected) : null;
      return { ok: true, results, comparison };
    });
  });

  ipcMain.handle('hash:hash-text', (e, job) => {
    if (!fromMainWindow(e)) return reject;
    if (!job || typeof job.text !== 'string') return { ok: false, error: 'Nothing to hash.' };
    const check = core.validateTextInput(job.text, job.encoding);
    if (!check.ok) return { ok: false, error: check.error };
    const hmac = validHmac(job.hmac);
    if (hmac && hmac.error) return { ok: false, error: hmac.error };
    try {
      const buf = engine.decodeTextInput(job.text, job.encoding);
      const out = engine.hashBuffer(buf, core.normalizeAlgos(job.algos), hmac);
      return { ok: true, digests: out.digests, hmac: out.hmac || null, size: out.size };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  });

  ipcMain.handle('hash:hash-batch', async (e, job) => {
    if (!fromMainWindow(e)) return reject;
    if (!job || !validPath(job.root)) return { ok: false, error: 'Invalid folder.' };
    let stat;
    try { stat = await fs.promises.stat(job.root); } catch (_) {
      return { ok: false, error: 'Folder not found.' };
    }
    if (!stat.isDirectory()) return { ok: false, error: 'That is not a folder.' };
    if (typeof job.pattern === 'string' && job.pattern.length > core.LIMITS.maxPatternChars) {
      return { ok: false, error: 'Pattern is too long (limit ' + core.LIMITS.maxPatternChars + ' characters).' };
    }
    const algo = core.isAlgo(job.algo) ? job.algo : 'sha256';
    return runJob(async (signal) => {
      try {
        const out = await engine.hashBatch(job.root, {
          algo,
          recursive: job.recursive !== false,
          includeHidden: job.includeHidden === true,
          pattern: typeof job.pattern === 'string' && job.pattern.length <= core.LIMITS.maxPatternChars ? job.pattern : '',
          signal,
          onProgress: (p) => sendProgress('batch', p),
        });
        return { ok: true, ...out };
      } catch (err) {
        if (err.code === 'ARJO_CANCELLED' && !err.partial) {
          err.partial = { results: [], duplicates: [], walkErrors: [], totalBytes: 0, durationMs: 0, truncated: false };
        }
        throw err;
      }
    });
  });

  ipcMain.handle('hash:verify-sums', async (e, job) => {
    if (!fromMainWindow(e)) return reject;
    if (!job || !validPath(job.path)) return { ok: false, error: 'Invalid sums file.' };
    let stat;
    try { stat = await fs.promises.stat(job.path); } catch (_) {
      return { ok: false, error: 'Sums file not found.' };
    }
    if (!stat.isFile()) return { ok: false, error: 'That is not a file.' };
    if (stat.size > core.LIMITS.maxSumsBytes) {
      return { ok: false, error: 'Sums file is too large (16 MiB maximum).' };
    }
    let text;
    try { text = await fs.promises.readFile(job.path, 'utf8'); } catch (err) {
      return { ok: false, error: 'Could not read sums file: ' + err.message };
    }
    const defaultAlgo = core.isAlgo(job.defaultAlgo) ? job.defaultAlgo : 'sha256';
    const parsed = core.parseSumsFile(text, defaultAlgo);
    if (!parsed.entries.length && !parsed.malformed.length) {
      return { ok: false, error: 'No checksum entries found in that file.' };
    }
    const baseDir = path.dirname(path.resolve(job.path));
    return runJob(async (signal) => {
      try {
        const out = await engine.verifyEntries(parsed.entries, baseDir, {
          signal,
          onProgress: (p) => sendProgress('verify', p),
        });
        return { ok: true, results: out.results, summary: out.summary, malformed: parsed.malformed };
      } catch (err) {
        if (err.code === 'ARJO_CANCELLED') {
          err.partial = {
            results: (err.partial && err.partial.results) || [],
            summary: (err.partial && err.partial.summary) ||
              { total: 0, ok: 0, mismatch: 0, missing: 0, error: 0, allOk: false },
            malformed: parsed.malformed,
          };
        }
        throw err;
      }
    });
  });

  ipcMain.handle('hash:cancel', (e) => {
    if (!fromMainWindow(e)) return reject;
    if (activeJob) activeJob.signal.cancelled = true;
    return { ok: true, wasRunning: !!activeJob };
  });

  ipcMain.handle('hash:export', async (e, payload) => {
    if (!fromMainWindow(e)) return reject;
    const job = payload && payload.job;
    const format = payload && payload.format;
    if (!job || typeof job !== 'object' || !Array.isArray(job.results) ||
        !['txt', 'json', 'csv', 'sums'].includes(format)) {
      return { ok: false, error: 'Nothing valid to export.' };
    }
    if (job.results.length > core.LIMITS.maxBatchFiles) {
      return { ok: false, error: 'Too many results to export.' };
    }
    /* Rebuild the job from whitelisted fields: renderer input is untrusted,
       and no key/text field can ride along into a report. */
    const algos = core.normalizeAlgos(job.algos);
    const cleanJob = {
      kind: ['file', 'text', 'batch', 'verify'].includes(job.kind) ? job.kind : 'hash',
      title: typeof job.title === 'string' ? job.title.slice(0, 1000) : '',
      createdAt: new Date().toISOString(),
      algos,
      results: job.results.map((r) => {
        const digests = {};
        if (r && r.digests && typeof r.digests === 'object') {
          for (const a of core.ALGORITHMS) {
            const v = r.digests[a.id];
            if (typeof v === 'string' && v.length === a.hexLength && /^[0-9a-f]+$/i.test(v)) {
              digests[a.id] = v.toLowerCase();
            }
          }
        }
        return {
          name: r && typeof r.name === 'string' ? r.name.slice(0, 500) : '',
          path: r && typeof r.path === 'string' ? r.path.slice(0, 4096) : '',
          relPath: r && typeof r.relPath === 'string' ? r.relPath.slice(0, 4096) : '',
          size: r && Number.isFinite(r.size) && r.size >= 0 ? r.size : null,
          digests,
          status: r && typeof r.status === 'string' ? r.status.slice(0, 20) : '',
          expected: r && typeof r.expected === 'string' && /^[0-9a-f]+$/i.test(r.expected) ? r.expected.toLowerCase() : '',
          error: r && typeof r.error === 'string' ? r.error.slice(0, 500) : '',
        };
      }),
    };
    let content;
    let defaultName;
    let filters;
    if (format === 'sums') {
      const algo = algos[0];
      content = core.formatSums(cleanJob.results, algo);
      if (!content) return { ok: false, error: 'No digests to write as a sums file.' };
      defaultName = 'checksums.' + algo.replace(/[^a-z0-9]/g, '');
      filters = [{ name: 'Checksum file', extensions: [algo.replace(/[^a-z0-9]/g, ''), 'txt'] }];
    } else {
      content = core.buildReport(cleanJob, format);
      defaultName = 'arjo-hash-report.' + format;
      filters = [{ name: format.toUpperCase(), extensions: [format] }];
    }
    const result = await dialog.showSaveDialog(win, {
      title: 'Export ARJO Hash report',
      defaultPath: defaultName,
      filters,
    });
    if (result.canceled || !result.filePath) return { ok: false, canceled: true };
    try {
      await writeExportVerified(result.filePath, Buffer.from(content, 'utf8'), 0o600);
      return { ok: true, path: result.filePath };
    } catch (err) {
      return { ok: false, error: 'Export failed: ' + err.message };
    }
  });

  ipcMain.handle('hash:copy', (e, text) => {
    if (!fromMainWindow(e)) return reject;
    if (typeof text !== 'string' || !text || text.length > 4096) {
      return { ok: false, error: 'Nothing to copy.' };
    }
    clipboard.writeText(text);
    if (clipboard.readText() !== text) return { ok: false, error: 'Copy could not be verified.' };
    return { ok: true };
  });

  ipcMain.handle('hash:read-clipboard', (e) => {
    if (!fromMainWindow(e)) return reject;
    try {
      const raw = clipboard.readText();
      const truncated = raw.length > core.LIMITS.maxTextChars;
      const text = truncated ? raw.slice(0, core.LIMITS.maxTextChars) : raw;
      return { ok: !!text, text, truncated };
    } catch (_) { return { ok: false, text: '' }; }
  });

  ipcMain.handle('hash:open-external', (e, url) => {
    if (!fromMainWindow(e)) return reject;
    if (ALLOWED_EXTERNAL.has(url)) { shell.openExternal(url); return { ok: true }; }
    return { ok: false, error: 'Link not allowed.' };
  });
}

/* Headless smoke: real IPC + real files + real DOM at several sizes.
   Fixtures live in a temp dir and are removed afterwards. */
async function runSmoke() {
  const out = { ok: false, checks: [] };
  const os = require('os');
  const crypto = require('crypto');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-hash-smoke-'));
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('load timeout')), 15000);
      win.webContents.once('did-finish-load', () => { clearTimeout(t); resolve(); });
    });
    await new Promise((r) => setTimeout(r, 600));

    // Fixtures: known content, a name with spaces + markup, a duplicate,
    // a nested file, and a 24 MiB file for the streaming path.
    fs.writeFileSync(path.join(dir, 'abc.txt'), 'abc');
    fs.writeFileSync(path.join(dir, 'empty.bin'), '');
    fs.writeFileSync(path.join(dir, '<img src=x onerror=alert(1)> name.txt'), 'abc');
    fs.mkdirSync(path.join(dir, 'sub'));
    fs.writeFileSync(path.join(dir, 'sub', 'nested.txt'), 'nested');
    const big = Buffer.alloc(24 * 1024 * 1024, 0x61);
    fs.writeFileSync(path.join(dir, 'big.bin'), big);
    const bigSha = crypto.createHash('sha256').update(big).digest('hex');
    const abcSha = crypto.createHash('sha256').update('abc').digest('hex');
    const sumsPath = path.join(dir, 'SHA256SUMS');
    fs.writeFileSync(sumsPath, [
      abcSha + '  abc.txt',
      '0'.repeat(64) + '  empty.bin',
      abcSha + '  missing.txt',
      'this is not a checksum line',
      '',
    ].join('\n'));

    out.ipc = await win.webContents.executeJavaScript(`(async () => {
      const dir = ${JSON.stringify(dir)};
      const text = await window.hashApi.hashText({ text: 'abc', encoding: 'utf8', algos: ['sha256','md5','sha3-256','blake2b512'],
        hmac: { key: 'key', encoding: 'utf8', algo: 'sha256' } });
      const files = await window.hashApi.hashFiles({ paths: [dir + '/abc.txt', dir + '/big.bin', dir + '/nope.txt', dir],
        algos: ['sha256'], expected: ${JSON.stringify(abcSha)} });
      const batch = await window.hashApi.hashBatch({ root: dir, algo: 'sha256', recursive: true, includeHidden: false, pattern: '*.txt' });
      const verify = await window.hashApi.verifySums({ path: ${JSON.stringify(sumsPath)}, defaultAlgo: 'sha256' });
      return { text, files, batchCount: batch.results && batch.results.length,
        batchDups: batch.duplicates, verifySummary: verify.summary, malformed: verify.malformed };
    })()`);
    out.bigShaOk = !!(out.ipc.files.results[1] && out.ipc.files.results[1].digests.sha256 === bigSha);

    // Drive the real UI: type text, read rendered digest; open drawer.
    out.ui = await win.webContents.executeJavaScript(`(async () => {
      document.querySelector('[data-view="text"]').click();
      const input = document.querySelector('#textInput');
      input.value = 'abc';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 700));
      const hexes = Array.from(document.querySelectorAll('#textResults .digest-hex')).map((n) => n.textContent);
      document.querySelector('#menuBtn').click();
      await new Promise((r) => setTimeout(r, 350));
      const drawer = document.querySelector('#drawer');
      const foot = document.querySelector('.arj-menu-foot').getBoundingClientRect();
      return { hexes, drawerOpen: drawer.classList.contains('is-open'),
        footInView: foot.bottom <= window.innerHeight + 1 && foot.top >= 0,
        menuLinks: drawer.querySelectorAll('.arj-links a').length,
        hrefs: Array.from(document.querySelectorAll('.arj-links a')).map((a) => a.href) };
    })()`);

    if (process.env.ARJO_HASH_SHOT) {
      const image = await win.webContents.capturePage();
      fs.writeFileSync(process.env.ARJO_HASH_SHOT, image.toPNG());
    }
    const sizes = [[1120, 780], [820, 620], [520, 700], [480, 560]];
    for (const view of ['file', 'text', 'batch', 'verify', 'compare', 'history', 'guide']) {
      await win.webContents.executeJavaScript(
        `document.querySelector('[data-view="${view}"]').click()`);
      for (const [w, h] of sizes) {
        win.setSize(w, h);
        await new Promise((r) => setTimeout(r, 220));
        const report = await win.webContents.executeJavaScript(`(() => {
          const de = document.documentElement;
          const footer = document.querySelector('.arj-footer');
          const main = document.querySelector('main');
          const fr = footer.getBoundingClientRect();
          const mr = main.getBoundingClientRect();
          let worst = 0;
          document.querySelectorAll('.card, .panel, .digest-row, .drop-zone, h2, .summary-line').forEach((n) => {
            worst = Math.max(worst, n.scrollWidth - n.clientWidth);
          });
          return {
            view: ${JSON.stringify(view)},
            hOverflow: de.scrollWidth > de.clientWidth + 1,
            footerOverlapsMain: fr.top < mr.bottom - 1,
            footerAtBottom: Math.abs(fr.bottom - window.innerHeight) <= 1,
            worstInnerOverflow: worst,
            links: document.querySelectorAll('.arj-links a').length,
            copyText: (document.querySelector('.arj-footer .arj-copy') || {}).textContent || '',
            scriptInjected: !!document.querySelector('main script:not([src])'),
            bridge: typeof window.hashApi,
          };
        })()`);
        out.checks.push({ size: w + 'x' + h, ...report });
      }
    }
    const t = out.ipc.text;
    out.ok = t.ok && t.digests.sha256 === abcSha &&
      t.digests.md5 === '900150983cd24fb0d6963f7d28e17f72' &&
      t.hmac && t.hmac.hex.length === 64 &&
      out.bigShaOk &&
      out.ipc.files.results[0].digests.sha256 === abcSha &&
      !!out.ipc.files.results[2].error && !!out.ipc.files.results[3].error &&
      out.ipc.batchCount === 3 &&
      out.ipc.batchDups.length === 1 && out.ipc.batchDups[0].files.length === 2 &&
      out.ipc.verifySummary.ok === 1 && out.ipc.verifySummary.mismatch === 1 &&
      out.ipc.verifySummary.missing === 1 && out.ipc.malformed.length === 1 &&
      out.ui.hexes.includes(abcSha) && out.ui.drawerOpen && out.ui.footInView &&
      out.ui.menuLinks === 3 &&
      out.ui.hrefs.includes('https://arj-apps.pages.dev/') &&
      out.ui.hrefs.includes('https://arj-donate.pages.dev/') &&
      out.checks.every((c) => !c.hOverflow && !c.footerOverlapsMain && c.footerAtBottom &&
        c.worstInnerOverflow <= 1 && c.links === 6 &&
        c.copyText.trim() === '© A.R.J' && !c.scriptInjected && c.bridge === 'object');
  } catch (err) {
    out.error = err.message;
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) { /* temp */ }
  }
  console.log('ARJO_HASH_SMOKE ' + JSON.stringify(out));
  app.exit(out.ok ? 0 : 1);
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock && !SMOKE) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.whenReady().then(() => {
    loadData();
    registerIpc();
    createWindow();
    if (SMOKE) runSmoke();
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
  app.on('will-quit', () => {
    if (activeJob) activeJob.signal.cancelled = true;
  });
}
