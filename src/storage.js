'use strict';
/* Settings + history persistence: one JSON file in userData, written
   atomically (temp file + rename) with owner-only permissions and a .bak
   copy for corruption recovery. Stores preferences and file names/digests
   only — never HMAC keys and never hashed text. */
const fs = require('fs');
const path = require('path');
const core = require('./core.js');
const crypto = require('crypto');

function emptyData() { return { settings: core.defaultSettings(), history: [] }; }

function normalizeData(raw) {
  if (!raw || typeof raw !== 'object') return emptyData();
  return {
    settings: core.normalizeSettings(raw.settings),
    history: core.normalizeHistory(raw.history),
  };
}

function loadDataFile(file) {
  for (const candidate of [file, file + '.bak']) {
    try {
      const text = fs.readFileSync(candidate, 'utf8');
      if (text.length > 4 * 1024 * 1024) continue;
      return normalizeData(JSON.parse(text));
    } catch (_) { /* try backup, then defaults */ }
  }
  return emptyData();
}

async function saveDataFile(file, data) {
  const payload = JSON.stringify(normalizeData(data), null, 2);
  const dir = path.dirname(file);
  const tmp = path.join(dir, '.arjo-hash-' + process.pid + '-' + crypto.randomBytes(6).toString('hex') + '.tmp');
  try {
    await fs.promises.mkdir(dir, { recursive: true });
    await fs.promises.writeFile(tmp, payload, { mode: 0o600, flag: 'wx' });
    await fs.promises.chmod(tmp, 0o600).catch(() => {});
    try {
      const prev = await fs.promises.readFile(file, 'utf8');
      JSON.parse(prev); // a corrupt main must never overwrite the good backup
      await fs.promises.copyFile(file, file + '.bak');
      await fs.promises.chmod(file + '.bak', 0o600).catch(() => {});
    } catch (_) { /* first save, or corrupt main: keep old .bak */ }
    await fs.promises.rename(tmp, file);
    await fs.promises.chmod(file, 0o600).catch(() => {});
    const written = await fs.promises.readFile(file, 'utf8');
    return written === payload;
  } catch (_) {
    try { await fs.promises.unlink(tmp); } catch (_) { /* already gone */ }
    return false;
  }
}

module.exports = { emptyData, normalizeData, loadDataFile, saveDataFile };
