'use strict';
/* ARJO Hash core: pure logic shared by main, renderer and tests.
   No Node/Electron APIs here so it can load in the sandboxed renderer. */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.HashCore = api;
})(typeof self !== 'undefined' ? self : this, function () {

  /* Algorithm registry. `node` is the OpenSSL name passed to crypto.
     `legacy` algorithms are for compatibility checks only, never security. */
  const ALGORITHMS = [
    { id: 'md5', label: 'MD5', node: 'md5', hexLength: 32, legacy: true, family: 'MD' },
    { id: 'sha1', label: 'SHA-1', node: 'sha1', hexLength: 40, legacy: true, family: 'SHA-1' },
    { id: 'sha224', label: 'SHA-224', node: 'sha224', hexLength: 56, family: 'SHA-2' },
    { id: 'sha256', label: 'SHA-256', node: 'sha256', hexLength: 64, family: 'SHA-2' },
    { id: 'sha384', label: 'SHA-384', node: 'sha384', hexLength: 96, family: 'SHA-2' },
    { id: 'sha512', label: 'SHA-512', node: 'sha512', hexLength: 128, family: 'SHA-2' },
    { id: 'sha3-224', label: 'SHA3-224', node: 'sha3-224', hexLength: 56, family: 'SHA-3' },
    { id: 'sha3-256', label: 'SHA3-256', node: 'sha3-256', hexLength: 64, family: 'SHA-3' },
    { id: 'sha3-384', label: 'SHA3-384', node: 'sha3-384', hexLength: 96, family: 'SHA-3' },
    { id: 'sha3-512', label: 'SHA3-512', node: 'sha3-512', hexLength: 128, family: 'SHA-3' },
    { id: 'blake2s256', label: 'BLAKE2s-256', node: 'blake2s256', hexLength: 64, family: 'BLAKE2' },
    { id: 'blake2b512', label: 'BLAKE2b-512', node: 'blake2b512', hexLength: 128, family: 'BLAKE2' },
  ];
  const ALGO_BY_ID = {};
  for (const a of ALGORITHMS) ALGO_BY_ID[a.id] = a;

  const LIMITS = {
    maxTextChars: 5000000,
    maxKeyChars: 8192,
    maxBatchFiles: 10000,
    maxSumsBytes: 16 * 1024 * 1024,
    maxSumsEntries: 10000,
    maxHistory: 200,
    maxPatternChars: 200,
  };

  function isAlgo(id) { return typeof id === 'string' && !!ALGO_BY_ID[id]; }
  function algoLabel(id) { return ALGO_BY_ID[id] ? ALGO_BY_ID[id].label : String(id || ''); }

  /* Accept only known ids, de-duplicated, registry order, at least one. */
  function normalizeAlgos(list, fallback) {
    const wanted = new Set(Array.isArray(list) ? list.filter(isAlgo) : []);
    const out = ALGORITHMS.filter((a) => wanted.has(a.id)).map((a) => a.id);
    if (out.length) return out;
    return (fallback && fallback.length ? fallback : ['sha256']).filter(isAlgo);
  }

  function cleanHex(value) {
    if (typeof value !== 'string') return '';
    return value.replace(/[\s:_-]/g, '').toLowerCase();
  }
  function isHex(value) { return /^[0-9a-f]+$/i.test(cleanHex(value)) && cleanHex(value).length > 0; }

  /* Which algorithms could produce a digest of this hex length? Several
     share lengths (SHA-256 / SHA3-256 / BLAKE2s-256), so this returns all
     candidates; callers must not pretend the length identifies one. */
  function algosForHexLength(len) {
    return ALGORITHMS.filter((a) => a.hexLength === len).map((a) => a.id);
  }
  function detectFromExpected(value) {
    const hex = cleanHex(value);
    if (!hex || !/^[0-9a-f]+$/.test(hex)) return { hex: '', candidates: [], valid: false };
    const candidates = algosForHexLength(hex.length);
    return { hex, candidates, valid: candidates.length > 0 };
  }

  /* Compare an expected digest against computed {algoId: hex} results.
     Returns per-candidate verdicts; match is true only on exact equality. */
  function compareExpected(expected, digests) {
    const det = detectFromExpected(expected);
    if (!det.valid) return { valid: false, hex: det.hex, candidates: [], matches: [], match: false };
    const matches = det.candidates.filter(
      (id) => digests && typeof digests[id] === 'string' && digests[id].toLowerCase() === det.hex);
    return { valid: true, hex: det.hex, candidates: det.candidates, matches, match: matches.length > 0 };
  }

  function hexToBase64(hex) {
    const clean = cleanHex(hex);
    if (!clean || clean.length % 2 || !/^[0-9a-f]+$/.test(clean)) return '';
    let bin = '';
    for (let i = 0; i < clean.length; i += 2) bin += String.fromCharCode(parseInt(clean.slice(i, i + 2), 16));
    if (typeof btoa === 'function') return btoa(bin);
    return Buffer.from(bin, 'binary').toString('base64'); // Node (tests/main)
  }

  /* Validate an HMAC key in text / hex / base64 form. Returns a descriptor;
     decoding to bytes happens in the main process. The key itself is never
     stored, logged or included in reports. */
  function validateKey(key, encoding) {
    if (typeof key !== 'string' || key.length === 0) return { ok: false, error: 'Enter an HMAC key.' };
    if (key.length > LIMITS.maxKeyChars) return { ok: false, error: 'Key is too long.' };
    if (encoding === 'hex') {
      const clean = cleanHex(key);
      if (!clean || clean.length % 2 || !/^[0-9a-f]+$/.test(clean)) {
        return { ok: false, error: 'Hex key must be an even number of hex digits.' };
      }
      return { ok: true, encoding, normalized: clean };
    }
    if (encoding === 'base64') {
      const compact = key.replace(/\s/g, '');
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact) || compact.length % 4 === 1) {
        return { ok: false, error: 'Key is not valid Base64.' };
      }
      return { ok: true, encoding, normalized: compact };
    }
    return { ok: true, encoding: 'utf8', normalized: key };
  }

  /* Validate text-hash input bytes described by encoding. */
  function validateTextInput(text, encoding) {
    if (typeof text !== 'string') return { ok: false, error: 'Nothing to hash.' };
    if (text.length > LIMITS.maxTextChars) return { ok: false, error: 'Text is too large (5,000,000 characters maximum).' };
    if (encoding === 'hex') {
      const clean = cleanHex(text);
      if (clean.length % 2 || (clean && !/^[0-9a-f]+$/.test(clean))) {
        return { ok: false, error: 'Hex input must be an even number of hex digits.' };
      }
      return { ok: true, encoding, normalized: clean };
    }
    if (encoding === 'base64') {
      const compact = text.replace(/\s/g, '');
      if (compact && (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact) || compact.length % 4 === 1)) {
        return { ok: false, error: 'Input is not valid Base64.' };
      }
      return { ok: true, encoding, normalized: compact };
    }
    return { ok: true, encoding: encoding === 'utf16le' ? 'utf16le' : 'utf8', normalized: text };
  }

  /* ---- Checksum ("sums") file parsing ------------------------------------
     Supports the formats real tools emit:
       GNU:   <hex><space><space|*><path>     (md5sum/sha256sum; * = binary)
       GNU escaped: \<hex>  <path with \n \\ escapes>  (leading backslash)
       BSD:   SHA256 (<path>) = <hex>         (also SHA3-256, BLAKE2b512...)
       Plain: <hex>  <path> with any whitespace, optional quotes on path
     Blank lines and #-comments are skipped. Anything else is reported as a
     malformed line, never silently dropped. */
  const BSD_NAMES = {
    MD5: 'md5', SHA1: 'sha1', 'SHA-1': 'sha1', SHA224: 'sha224', 'SHA-224': 'sha224',
    SHA256: 'sha256', 'SHA-256': 'sha256', SHA384: 'sha384', 'SHA-384': 'sha384',
    SHA512: 'sha512', 'SHA-512': 'sha512',
    'SHA3-224': 'sha3-224', 'SHA3-256': 'sha3-256', 'SHA3-384': 'sha3-384', 'SHA3-512': 'sha3-512',
    BLAKE2S256: 'blake2s256', 'BLAKE2S-256': 'blake2s256',
    BLAKE2B512: 'blake2b512', 'BLAKE2B-512': 'blake2b512',
  };

  function unescapeGnuPath(p) {
    return p.replace(/\\(n|r|t|\\|\*| )/g, (m, c) =>
      (c === 'n' ? '\n' : c === 'r' ? '\r' : c === 't' ? '\t' : c));
  }
  function escapeGnuPath(p) {
    // Leading '*' would be read back as the binary marker, and leading or
    // trailing spaces would be trimmed by parsers: escape those too, in the
    // leading-backslash form, so our own sums files round-trip exactly.
    const needs = /[\n\r\\]/.test(p) || p.startsWith('*') || p.startsWith(' ') || p.endsWith(' ');
    if (!needs) return p;
    let out = p.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
    if (out.startsWith('*')) out = '\\*' + out.slice(1);
    if (out.startsWith(' ')) out = '\\ ' + out.slice(1);
    if (out.endsWith(' ')) out = out.slice(0, -1) + '\\ ';
    return '\\' + out;
  }

  function parseSumsFile(text, defaultAlgo) {
    const entries = [];
    const malformed = [];
    if (typeof text !== 'string') return { entries, malformed: [{ line: 0, text: '', reason: 'Not text.' }] };
    const lines = text.split(/\r\n|\r|\n/);
    for (let i = 0; i < lines.length; i++) {
      let line = lines[i];
      const lineNo = i + 1;
      if (!line.trim() || line.trimStart().startsWith('#')) continue;
      if (entries.length + malformed.length >= LIMITS.maxSumsEntries) {
        malformed.push({ line: lineNo, text: '', reason: 'Entry limit reached; remaining lines ignored.' });
        break;
      }
      let escaped = false;
      if (line.startsWith('\\')) { escaped = true; line = line.slice(1); }
      // BSD style: NAME (path) = hex
      const bsd = line.match(/^([A-Za-z0-9-]+)\s*\((.*)\)\s*=\s*([0-9a-fA-F]+)\s*$/);
      if (bsd) {
        const algo = BSD_NAMES[bsd[1].toUpperCase()];
        const hex = bsd[3].toLowerCase();
        if (!algo) { malformed.push({ line: lineNo, text: lines[i].slice(0, 200), reason: 'Unknown algorithm "' + bsd[1] + '".' }); continue; }
        if (hex.length !== ALGO_BY_ID[algo].hexLength) {
          malformed.push({ line: lineNo, text: lines[i].slice(0, 200), reason: 'Digest length does not match ' + algoLabel(algo) + '.' });
          continue;
        }
        entries.push({ algo, hex, path: bsd[2], line: lineNo });
        continue;
      }
      // GNU / plain style: hex, whitespace, optional * (binary marker), path
      const gnu = escaped
        ? line.match(/^([0-9a-fA-F]+)[ \t]+(\*?)(.*)$/)
        : line.match(/^([0-9a-fA-F]+)[ \t]+\*?(.*\S)\s*$/);
      if (gnu && escaped) gnu[2] = gnu[3];
      if (gnu) {
        const hex = gnu[1].toLowerCase();
        let p = gnu[2];
        if (p.length >= 2 && ((p[0] === '"' && p.endsWith('"')) || (p[0] === "'" && p.endsWith("'")))) {
          p = p.slice(1, -1);
        }
        if (escaped) p = unescapeGnuPath(p);
        const candidates = algosForHexLength(hex.length);
        if (!candidates.length) {
          malformed.push({ line: lineNo, text: lines[i].slice(0, 200), reason: 'Digest length ' + hex.length + ' matches no known algorithm.' });
          continue;
        }
        // Prefer the caller's default when the length is ambiguous, and
        // record the ambiguity instead of hiding it.
        const algo = candidates.includes(defaultAlgo) ? defaultAlgo : candidates[0];
        entries.push({ algo, hex, path: p, line: lineNo, ambiguous: candidates.length > 1 ? candidates : undefined });
        continue;
      }
      malformed.push({ line: lineNo, text: lines[i].slice(0, 200), reason: 'Unrecognized checksum line.' });
    }
    return { entries, malformed };
  }

  /* GNU-format sums text for one algorithm: "<hex>  <path>" per line.
     Paths that need escaping get the leading-backslash form GNU tools use. */
  function formatSums(entries, algo) {
    const lines = [];
    for (const e of entries) {
      const hex = e.digests && e.digests[algo] ? e.digests[algo] : e.hex;
      const p = e.relPath || e.path || e.name || '';
      if (!hex || !p) continue;
      const ep = escapeGnuPath(p);
      lines.push(ep.startsWith('\\') ? '\\' + hex + '  ' + ep.slice(1) : hex + '  ' + ep);
    }
    return lines.join('\n') + (lines.length ? '\n' : '');
  }

  function summarizeVerify(results) {
    const s = { total: results.length, ok: 0, mismatch: 0, missing: 0, error: 0 };
    for (const r of results) {
      if (r.status === 'ok') s.ok++;
      else if (r.status === 'mismatch') s.mismatch++;
      else if (r.status === 'missing') s.missing++;
      else s.error++;
    }
    s.allOk = s.total > 0 && s.ok === s.total;
    return s;
  }

  /* Group batch results that share a digest (duplicate files). */
  function groupDuplicates(results, algo) {
    const byHex = new Map();
    for (const r of results) {
      const hex = r.digests && r.digests[algo];
      if (!hex || r.error) continue;
      if (!byHex.has(hex)) byHex.set(hex, []);
      byHex.get(hex).push(r);
    }
    return Array.from(byHex.entries())
      .filter(([, group]) => group.length > 1)
      .map(([hex, group]) => ({ hex, files: group.map((g) => g.relPath || g.path || g.name) }));
  }

  /* Simple filename glob: * and ? only, case-insensitive, no path separators
     in the pattern semantics (matched against the file name). */
  function globToRegExp(pattern) {
    const esc = String(pattern).replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*+/g, '.*').replace(/\?/g, '.');
    return new RegExp('^' + esc + '$', 'i');
  }
  /* Wildcard match (* and ?) by dynamic programming: the equivalent regex
     ('.*a.*a.*b') backtracks exponentially on adversarial patterns such as
     '*a*a*a*a*b' against a long run of 'a' file names and hangs the batch. */
  function globMatch(name, pattern) {
    const n = String(name).toLowerCase();
    const p = String(pattern).toLowerCase();
    let prev = new Array(n.length + 1).fill(false);
    prev[0] = true;
    for (let i = 1; i <= p.length; i++) {
      const cur = new Array(n.length + 1).fill(false);
      const pc = p[i - 1];
      cur[0] = pc === '*' && prev[0];
      for (let j = 1; j <= n.length; j++) {
        if (pc === '*') cur[j] = prev[j] || cur[j - 1];
        else if (pc === '?' || pc === n[j - 1]) cur[j] = prev[j - 1];
      }
      prev = cur;
    }
    return prev[n.length];
  }
  function matchesPattern(name, pattern) {
    if (!pattern || !String(pattern).trim()) return true;
    return String(pattern).split(/[;,]/).map((p) => p.trim()).filter(Boolean)
      .some((p) => globMatch(name, p));
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return n + ' B';
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let v = n;
    let u = -1;
    do { v /= 1024; u++; } while (v >= 1024 && u < units.length - 1);
    return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[u];
  }
  function formatDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return '—';
    if (ms < 1000) return Math.round(ms) + ' ms';
    const s = ms / 1000;
    if (s < 60) return s.toFixed(1) + ' s';
    return Math.floor(s / 60) + 'm ' + Math.round(s % 60) + 's';
  }

  function csvCell(value) {
    let s = value === null || value === undefined ? '' : String(value);
    // Neutralize spreadsheet formula injection from file names.
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  /* Build an exportable report. `job` = {kind, title, createdAt, algo(s),
     results:[{name,path,relPath,size,digests,status,expected,error}]}.
     HMAC keys and hashed text are never part of a job, by construction. */
  function buildReport(job, format) {
    const results = (job && job.results) || [];
    const algos = normalizeAlgos(job && job.algos, ['sha256']);
    if (format === 'json') {
      return JSON.stringify({
        app: 'ARJO Hash', kind: job.kind || 'hash',
        title: job.title || '', createdAt: job.createdAt || new Date().toISOString(),
        algorithms: algos,
        results: results.map((r) => ({
          name: r.name || '', path: r.relPath || r.path || '', size: r.size ?? null,
          digests: r.digests || {}, status: r.status || (r.error ? 'error' : 'ok'),
          expected: r.expected || undefined, error: r.error || undefined,
        })),
      }, null, 2) + '\n';
    }
    if (format === 'csv') {
      const head = ['file', 'path', 'size_bytes', 'status', ...algos, 'expected', 'error'];
      const rows = results.map((r) => [
        r.name || '', r.relPath || r.path || '', r.size ?? '',
        r.status || (r.error ? 'error' : 'ok'),
        ...algos.map((a) => (r.digests && r.digests[a]) || ''),
        r.expected || '', r.error || '',
      ].map(csvCell).join(','));
      return [head.join(','), ...rows].join('\n') + '\n';
    }
    // Plain text report
    const lines = [
      'ARJO Hash report',
      'Kind: ' + (job.kind || 'hash'),
      job.title ? 'Source: ' + job.title : null,
      'Created: ' + (job.createdAt || new Date().toISOString()),
      'Algorithms: ' + algos.map(algoLabel).join(', '),
      '',
    ].filter(Boolean);
    for (const r of results) {
      lines.push((r.relPath || r.path || r.name || '(unnamed)') +
        (Number.isFinite(r.size) ? '  (' + formatBytes(r.size) + ')' : '') +
        (r.status ? '  [' + r.status.toUpperCase() + ']' : ''));
      for (const a of algos) {
        if (r.digests && r.digests[a]) lines.push('  ' + algoLabel(a) + ': ' + r.digests[a]);
      }
      if (r.expected) lines.push('  Expected: ' + r.expected);
      if (r.error) lines.push('  Error: ' + r.error);
    }
    return lines.join('\n') + '\n';
  }

  /* Settings: only display/behaviour preferences. Never keys or content. */
  function defaultSettings() {
    return {
      algos: ['sha256'],
      batchAlgo: 'sha256',
      uppercase: false,
      recursive: true,
      includeHidden: false,
      pattern: '',
      verifyAlgo: 'sha256',
    };
  }
  function normalizeSettings(raw) {
    const d = defaultSettings();
    if (!raw || typeof raw !== 'object') return d;
    return {
      algos: normalizeAlgos(raw.algos, d.algos),
      batchAlgo: isAlgo(raw.batchAlgo) ? raw.batchAlgo : d.batchAlgo,
      uppercase: raw.uppercase === true,
      recursive: raw.recursive !== false,
      includeHidden: raw.includeHidden === true,
      pattern: typeof raw.pattern === 'string' ? raw.pattern.slice(0, LIMITS.maxPatternChars) : '',
      verifyAlgo: isAlgo(raw.verifyAlgo) ? raw.verifyAlgo : d.verifyAlgo,
    };
  }

  /* History entries: file names + digests only (no text, no keys). */
  function normalizeHistory(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const h of raw.slice(0, LIMITS.maxHistory)) {
      if (!h || typeof h !== 'object') continue;
      const digests = {};
      if (h.digests && typeof h.digests === 'object') {
        for (const a of ALGORITHMS) {
          const v = h.digests[a.id];
          if (typeof v === 'string' && v.length === a.hexLength && /^[0-9a-f]+$/i.test(v)) {
            digests[a.id] = v.toLowerCase();
          }
        }
      }
      if (!Object.keys(digests).length) continue;
      out.push({
        kind: ['file', 'batch', 'verify', 'text'].includes(h.kind) ? h.kind : 'file',
        name: typeof h.name === 'string' ? h.name.slice(0, 300) : '',
        size: Number.isFinite(h.size) && h.size >= 0 ? h.size : null,
        at: Number.isFinite(h.at) ? h.at : 0,
        digests,
        status: typeof h.status === 'string' ? h.status.slice(0, 20) : '',
      });
      if (out.length >= LIMITS.maxHistory) break;
    }
    return out;
  }

  return {
    ALGORITHMS, ALGO_BY_ID, LIMITS, BSD_NAMES,
    isAlgo, algoLabel, normalizeAlgos, cleanHex, isHex,
    algosForHexLength, detectFromExpected, compareExpected, hexToBase64,
    validateKey, validateTextInput,
    parseSumsFile, formatSums, summarizeVerify, groupDuplicates,
    globToRegExp, matchesPattern, formatBytes, formatDuration,
    csvCell, buildReport, defaultSettings, normalizeSettings, normalizeHistory,
  };
});
