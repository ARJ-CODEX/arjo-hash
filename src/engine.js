'use strict';
/* ARJO Hash engine (main process / Node only).
   All file hashing is streamed in bounded chunks: a multi-gigabyte file
   uses the same memory as a tiny one. Multiple algorithms and an optional
   HMAC are computed in ONE pass over the file. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const core = require('./core.js');
const hashjs = require('./hashjs.js');

const CHUNK = 1024 * 1024; // 1 MiB read chunks


/* Incremental hasher for any supported id. MD5/SHA-1/SHA-2 use native
   crypto; SHA-3/BLAKE2 use the bundled JS implementations because
   Electron's BoringSSL does not provide them. Same contract either way:
   update(chunk)..., digestHex() once. */
function createHasher(id) {
  const js = hashjs.createJsHasher(id);
  if (js) return js;
  const native = crypto.createHash(core.ALGO_BY_ID[id].node);
  return {
    update(chunk) { native.update(chunk); return this; },
    digestHex() { return native.digest('hex'); },
  };
}

/* HMAC for any supported id. Native where BoringSSL allows it; otherwise
   the standard RFC 2104 construction over the JS hasher. The key buffer
   is used here and never stored. */
function createHmacHasher(id, keyBuf) {
  if (!hashjs.createJsHasher(id)) {
    const native = crypto.createHmac(core.ALGO_BY_ID[id].node, keyBuf);
    return {
      update(chunk) { native.update(chunk); return this; },
      digestHex() { return native.digest('hex'); },
    };
  }
  const blockSize = hashjs.HMAC_BLOCK_SIZE[id];
  let key = keyBuf;
  if (key.length > blockSize) {
    key = Buffer.from(createHasher(id).update(key).digestHex(), 'hex');
  }
  const ipad = Buffer.alloc(blockSize, 0x36);
  const opad = Buffer.alloc(blockSize, 0x5c);
  for (let i = 0; i < key.length; i++) { ipad[i] ^= key[i]; opad[i] ^= key[i]; }
  const inner = createHasher(id);
  inner.update(ipad);
  return {
    update(chunk) { inner.update(chunk); return this; },
    digestHex() {
      const innerHex = inner.digestHex();
      return createHasher(id).update(opad)
        .update(Buffer.from(innerHex, 'hex')).digestHex();
    },
  };
}

function decodeKey(key, encoding) {
  const v = core.validateKey(key, encoding);
  if (!v.ok) throw new Error(v.error);
  if (v.encoding === 'hex') return Buffer.from(v.normalized, 'hex');
  if (v.encoding === 'base64') return Buffer.from(v.normalized, 'base64');
  return Buffer.from(v.normalized, 'utf8');
}

function decodeTextInput(text, encoding) {
  const v = core.validateTextInput(text, encoding);
  if (!v.ok) throw new Error(v.error);
  if (v.encoding === 'hex') return Buffer.from(v.normalized, 'hex');
  if (v.encoding === 'base64') return Buffer.from(v.normalized, 'base64');
  return Buffer.from(v.normalized, v.encoding);
}

/* Hash an in-memory buffer (text tab). Returns {algoId: hex} plus, when a
   key is given, {hmac: {algoId: hex}}. The key is used and dropped. */
function hashBuffer(buf, algos, hmac) {
  const ids = core.normalizeAlgos(algos);
  const digests = {};
  for (const id of ids) {
    digests[id] = createHasher(id).update(buf).digestHex();
  }
  const out = { digests, size: buf.length };
  if (hmac && hmac.key) {
    const keyBuf = decodeKey(hmac.key, hmac.encoding);
    const algo = core.isAlgo(hmac.algo) ? hmac.algo : 'sha256';
    out.hmac = { algo, hex: createHmacHasher(algo, keyBuf).update(buf).digestHex() };
  }
  return out;
}

class CancelledError extends Error {
  constructor() { super('Cancelled.'); this.code = 'ARJO_CANCELLED'; }
}

/* Stream-hash one regular file.
   opts: {algos, hmac:{key,encoding,algo}|null, signal:{cancelled},
          onProgress(bytesDone, totalBytes)}
   Rejects directories, FIFOs, devices and sockets up front (opening a FIFO
   would block forever). Detects the file changing size/mtime mid-read and
   fails instead of returning a digest of a torn read. */
async function hashFile(filePath, opts = {}) {
  const ids = core.normalizeAlgos(opts.algos);
  const signal = opts.signal || { cancelled: false };
  let stat;
  let handle = null;
  try {
    // Open first (non-blocking, so a FIFO swapped in after a stat cannot
    // hang the job forever), then fstat the opened file itself.
    handle = await fs.promises.open(filePath, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
    stat = await handle.stat(); // follows symlinks
  } catch (err) {
    if (handle) { try { await handle.close(); } catch (_) { /* ignore */ } handle = null; }
    const e = new Error(err.code === 'ENOENT' ? 'File not found.' :
      err.code === 'EACCES' || err.code === 'EPERM' ? 'Permission denied.' :
      'Cannot access file: ' + err.message);
    e.code = err.code || 'ESTAT';
    throw e;
  }
  if (!stat.isFile()) {
    try { await handle.close(); } catch (_) { /* ignore */ }
    const e = new Error(stat.isDirectory() ? 'That is a folder, not a file.' :
      'Not a regular file (device, pipe or socket); refusing to read it.');
    e.code = 'ENOTFILE';
    throw e;
  }
  const hashes = ids.map((id) => ({ id, hash: createHasher(id) }));
  let hmacObj = null;
  let hmacAlgo = null;
  if (opts.hmac && opts.hmac.key) {
    hmacAlgo = core.isAlgo(opts.hmac.algo) ? opts.hmac.algo : 'sha256';
    hmacObj = createHmacHasher(hmacAlgo, decodeKey(opts.hmac.key, opts.hmac.encoding));
  }
  const started = Date.now();
  let done = 0;
  let lastProgress = 0;
  const stream = handle.createReadStream({ highWaterMark: CHUNK, autoClose: true });
  try {
    for await (const chunk of stream) {
      if (signal.cancelled) { stream.destroy(); throw new CancelledError(); }
      for (const h of hashes) h.hash.update(chunk);
      if (hmacObj) hmacObj.update(chunk);
      done += chunk.length;
      const now = Date.now();
      if (opts.onProgress && (now - lastProgress >= 120 || done === stat.size)) {
        lastProgress = now;
        opts.onProgress(done, stat.size);
      }
    }
  } catch (err) {
    if (err instanceof CancelledError) throw err;
    if (signal.cancelled) throw new CancelledError();
    const e = new Error(err.code === 'EACCES' || err.code === 'EPERM'
      ? 'Permission denied while reading.' : 'Read failed: ' + err.message);
    e.code = err.code || 'EREAD';
    throw e;
  }
  if (signal.cancelled) throw new CancelledError();
  // Torn-read guard: size or mtime changed while streaming => digest is
  // meaningless; say so instead of returning a confident wrong answer.
  let after = null;
  try { after = await fs.promises.stat(filePath); } catch (_) { after = null; }
  if (!after || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || done !== stat.size) {
    const e = new Error('File changed while it was being hashed; result discarded. Hash it again.');
    e.code = 'ECHANGED';
    throw e;
  }
  const digests = {};
  for (const h of hashes) digests[h.id] = h.hash.digestHex();
  const out = {
    path: filePath,
    name: path.basename(filePath),
    size: stat.size,
    mtimeMs: stat.mtimeMs,
    digests,
    durationMs: Date.now() - started,
  };
  if (hmacObj) out.hmac = { algo: hmacAlgo, hex: hmacObj.digestHex() };
  return out;
}

/* Walk a folder collecting regular files. Iterative (no recursion limit),
   symlinked folders are not followed (loop-proof), symlinked files are
   hashed through their target, hidden files optional, count capped.
   Returns {files:[absPath...] sorted, errors:[{path,error}], truncated}. */
async function walkFolder(root, opts = {}) {
  const recursive = opts.recursive !== false;
  const includeHidden = opts.includeHidden === true;
  const pattern = typeof opts.pattern === 'string' ? opts.pattern : '';
  const maxFiles = Math.min(opts.maxFiles || core.LIMITS.maxBatchFiles, core.LIMITS.maxBatchFiles);
  const signal = opts.signal || { cancelled: false };
  const files = [];
  const errors = [];
  let truncated = false;
  const queue = [root];
  const visitedDirs = new Set();
  while (queue.length) {
    if (signal.cancelled) throw new CancelledError();
    const dir = queue.shift();
    let real;
    try { real = await fs.promises.realpath(dir); } catch (_) { real = dir; }
    if (visitedDirs.has(real)) continue;
    visitedDirs.add(real);
    let entries;
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if (errors.length < 500) errors.push({ path: dir, error: 'Cannot read folder: ' + (err.code || err.message) });
      else truncated = true;
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (!includeHidden && entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (recursive) queue.push(full);
      } else if (entry.isSymbolicLink()) {
        let targetStat = null;
        try { targetStat = await fs.promises.stat(full); } catch (_) { targetStat = null; }
        if (!targetStat) {
          if (errors.length < 500) errors.push({ path: full, error: 'Broken symbolic link.' });
          else truncated = true;
        } else if (targetStat.isFile()) {
          if (core.matchesPattern(entry.name, pattern)) files.push(full);
        }
        // Symlinked folders are deliberately not followed.
      } else if (entry.isFile()) {
        if (core.matchesPattern(entry.name, pattern)) files.push(full);
      }
      // FIFOs/devices/sockets are skipped, never opened.
      if (files.length > maxFiles) {
        files.length = maxFiles;
        truncated = true;
        queue.length = 0;
        break;
      }
    }
  }
  files.sort((a, b) => a.localeCompare(b));
  return { files, errors, truncated };
}

/* Hash many files sequentially (disk-friendly, bounded memory).
   Per-file failures are collected, never abort the whole batch. */
async function hashBatch(root, opts = {}) {
  const algo = core.isAlgo(opts.algo) ? opts.algo : 'sha256';
  const signal = opts.signal || { cancelled: false };
  const walk = await walkFolder(root, { ...opts, signal });
  const results = [];
  const started = Date.now();
  let totalBytes = 0;
  for (let i = 0; i < walk.files.length; i++) {
    if (signal.cancelled) {
      const err = new CancelledError();
      err.partial = { results, duplicates: core.groupDuplicates(results, algo),
        walkErrors: walk.errors, truncated: walk.truncated,
        totalBytes, durationMs: Date.now() - started };
      throw err;
    }
    const file = walk.files[i];
    const relPath = path.relative(root, file) || path.basename(file);
    try {
      const r = await hashFile(file, {
        algos: [algo], signal,
        onProgress: opts.onProgress
          ? (done, total) => opts.onProgress({ phase: 'file', index: i, count: walk.files.length, relPath, done, total })
          : undefined,
      });
      totalBytes += r.size;
      results.push({ ...r, relPath });
    } catch (err) {
      if (err instanceof CancelledError) {
        err.partial = { results, duplicates: core.groupDuplicates(results, algo),
          walkErrors: walk.errors, truncated: walk.truncated,
          totalBytes, durationMs: Date.now() - started };
        throw err;
      }
      results.push({ path: file, relPath, name: path.basename(file), size: null, digests: {}, error: err.message });
    }
    if (opts.onProgress) {
      opts.onProgress({ phase: 'batch', index: i + 1, count: walk.files.length, relPath });
    }
  }
  return {
    root, algo, results,
    walkErrors: walk.errors, truncated: walk.truncated,
    totalBytes, durationMs: Date.now() - started,
    duplicates: core.groupDuplicates(results, algo),
  };
}

/* Verify a parsed sums file against files on disk. Paths resolve relative
   to the sums file's folder (GNU convention); absolute paths are used as-is.
   Statuses: ok / mismatch / missing / error. */
async function verifyEntries(entries, baseDir, opts = {}) {
  const signal = opts.signal || { cancelled: false };
  const results = [];
  for (let i = 0; i < entries.length; i++) {
    if (signal.cancelled) {
      const err = new CancelledError();
      err.partial = { results, summary: core.summarizeVerify(results) };
      throw err;
    }
    const entry = entries[i];
    const resolved = path.isAbsolute(entry.path) ? entry.path : path.join(baseDir, entry.path);
    const base = {
      name: path.basename(entry.path), path: resolved, relPath: entry.path,
      expected: entry.hex, algo: entry.algo, line: entry.line,
      ambiguous: entry.ambiguous,
    };
    try {
      const r = await hashFile(resolved, {
        algos: [entry.algo], signal,
        onProgress: opts.onProgress
          ? (done, total) => opts.onProgress({ phase: 'file', index: i, count: entries.length, relPath: entry.path, done, total })
          : undefined,
      });
      const actual = r.digests[entry.algo];
      results.push({
        ...base, size: r.size, digests: r.digests,
        status: actual === entry.hex ? 'ok' : 'mismatch',
      });
    } catch (err) {
      if (err instanceof CancelledError) {
        err.partial = { results, summary: core.summarizeVerify(results) };
        throw err;
      }
      results.push({
        ...base, size: null, digests: {},
        status: err.code === 'ENOENT' ? 'missing' : 'error',
        error: err.code === 'ENOENT' ? 'File not found.' : err.message,
      });
    }
    if (opts.onProgress) opts.onProgress({ phase: 'batch', index: i + 1, count: entries.length, relPath: entry.path });
  }
  return { results, summary: core.summarizeVerify(results) };
}

module.exports = {
  CHUNK, CancelledError, createHasher, createHmacHasher, decodeKey, decodeTextInput,
  hashBuffer, hashFile, walkFolder, hashBatch, verifyEntries,
};
