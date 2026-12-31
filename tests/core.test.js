'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const core = require('../src/core.js');

test('registry: 12 algorithms, unique ids, sane hex lengths', () => {
  assert.equal(core.ALGORITHMS.length, 12);
  assert.equal(new Set(core.ALGORITHMS.map((a) => a.id)).size, 12);
  for (const a of core.ALGORITHMS) assert.ok(a.hexLength % 2 === 0 && a.hexLength >= 32);
});

test('normalizeAlgos: whitelist, dedupe, registry order, fallback', () => {
  assert.deepEqual(core.normalizeAlgos(['sha512', 'md5', 'md5', 'evil', 42]), ['md5', 'sha512']);
  assert.deepEqual(core.normalizeAlgos([]), ['sha256']);
  assert.deepEqual(core.normalizeAlgos(null), ['sha256']);
  assert.deepEqual(core.normalizeAlgos(['nope'], ['sha1']), ['sha1']);
});

test('detectFromExpected: ambiguity is reported, not hidden', () => {
  const d64 = core.detectFromExpected('a'.repeat(64));
  assert.deepEqual(d64.candidates, ['sha256', 'sha3-256', 'blake2s256']);
  assert.deepEqual(core.detectFromExpected('A'.repeat(32)).candidates, ['md5']);
  assert.deepEqual(core.detectFromExpected('ab '.repeat(0) + 'ab'.repeat(20)).candidates, ['sha1']);
  assert.equal(core.detectFromExpected('xyz').valid, false);
  assert.equal(core.detectFromExpected('').valid, false);
  assert.equal(core.detectFromExpected('a'.repeat(63)).valid, false);
  // Spaces/colons from other tools are tolerated.
  const spaced = core.detectFromExpected(('ab '.repeat(21) + 'cd').slice(0, 95));
  assert.equal(spaced.hex.length % 2, 0);
});

test('compareExpected: exact match only, case-insensitive', () => {
  const digests = { sha256: 'a'.repeat(64), 'sha3-256': 'b'.repeat(64) };
  assert.equal(core.compareExpected('A'.repeat(64), digests).match, true);
  assert.deepEqual(core.compareExpected('b'.repeat(64), digests).matches, ['sha3-256']);
  assert.equal(core.compareExpected('c'.repeat(64), digests).match, false);
  assert.equal(core.compareExpected('garbage', digests).valid, false);
});

test('hexToBase64 round-trips and rejects bad hex', () => {
  assert.equal(core.hexToBase64(''), '');
  assert.equal(core.hexToBase64('abc'), ''); // odd length
  assert.equal(core.hexToBase64('zz'), '');
  const b64 = core.hexToBase64('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(Buffer.from(b64, 'base64').toString('hex'),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('validateKey: text/hex/base64 boundaries', () => {
  assert.equal(core.validateKey('', 'utf8').ok, false);
  assert.equal(core.validateKey('k', 'utf8').ok, true);
  assert.equal(core.validateKey('abc', 'hex').ok, false); // odd
  assert.equal(core.validateKey('zz', 'hex').ok, false);
  assert.equal(core.validateKey('0b0b', 'hex').normalized, '0b0b');
  assert.equal(core.validateKey('aGVsbG8=', 'base64').ok, true);
  assert.equal(core.validateKey('a', 'base64').ok, false);
  assert.equal(core.validateKey('!!!', 'base64').ok, false);
  assert.equal(core.validateKey('x'.repeat(8193), 'utf8').ok, false);
});

test('validateTextInput: encodings and cap', () => {
  assert.equal(core.validateTextInput('hello', 'utf8').ok, true);
  assert.equal(core.validateTextInput('', 'hex').ok, true);
  assert.equal(core.validateTextInput('abc', 'hex').ok, false);
  assert.equal(core.validateTextInput('aGVsbG8=', 'base64').ok, true);
  assert.equal(core.validateTextInput('%%%', 'base64').ok, false);
  assert.equal(core.validateTextInput('x'.repeat(5000001), 'utf8').ok, false);
  assert.equal(core.validateTextInput(42, 'utf8').ok, false);
});

const SHA256_ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

test('parseSumsFile: GNU text/binary, spaces in path, CRLF, comments', () => {
  const text = [
    '# comment',
    '',
    SHA256_ABC + '  abc.txt',
    SHA256_ABC + ' *binary file.bin',
    SHA256_ABC.toUpperCase() + '\ttabbed.txt',
    'd41d8cd98f00b204e9800998ecf8427e  empty file.txt',
  ].join('\r\n');
  const { entries, malformed } = core.parseSumsFile(text, 'sha256');
  assert.equal(malformed.length, 0);
  assert.equal(entries.length, 4);
  assert.equal(entries[1].path, 'binary file.bin');
  assert.equal(entries[3].algo, 'md5');
  assert.equal(entries[0].hex, SHA256_ABC);
  assert.deepEqual(entries[0].ambiguous, ['sha256', 'sha3-256', 'blake2s256']);
});

test('parseSumsFile: ambiguous length honours caller default', () => {
  const { entries } = core.parseSumsFile(SHA256_ABC + '  f.txt', 'sha3-256');
  assert.equal(entries[0].algo, 'sha3-256');
  const { entries: e2 } = core.parseSumsFile(SHA256_ABC + '  f.txt', 'md5');
  assert.equal(e2[0].algo, 'sha256'); // md5 not a candidate -> first candidate
});

test('parseSumsFile: BSD format names its algorithm', () => {
  const text = [
    'SHA256 (my file.txt) = ' + SHA256_ABC,
    'SHA3-256 (other.txt) = ' + 'a'.repeat(64),
    'MD5 (old.txt) = d41d8cd98f00b204e9800998ecf8427e',
    'BLAKE2b512 (big.bin) = ' + 'b'.repeat(128),
    'SHA999 (nope.txt) = ' + 'c'.repeat(64),
    'SHA256 (short.txt) = abc123',
  ].join('\n');
  const { entries, malformed } = core.parseSumsFile(text, 'sha256');
  assert.deepEqual(entries.map((e) => e.algo), ['sha256', 'sha3-256', 'md5', 'blake2b512']);
  assert.equal(entries[0].path, 'my file.txt');
  assert.equal(malformed.length, 2);
});

test('parseSumsFile: GNU escaped paths round-trip through formatSums', () => {
  const entries = [
    { relPath: 'plain.txt', digests: { sha256: SHA256_ABC } },
    { relPath: 'with\nnewline.txt', digests: { sha256: SHA256_ABC } },
    { relPath: 'with\\backslash.txt', digests: { sha256: SHA256_ABC } },
    { relPath: 'with space.txt', digests: { sha256: SHA256_ABC } },
  ];
  const sums = core.formatSums(entries, 'sha256');
  const parsed = core.parseSumsFile(sums, 'sha256');
  assert.equal(parsed.malformed.length, 0);
  assert.deepEqual(parsed.entries.map((e) => e.path), entries.map((e) => e.relPath));
});

test('parseSumsFile: malformed lines reported with line numbers', () => {
  const text = [SHA256_ABC + '  ok.txt', 'nonsense here', 'abc123  short.txt', ''].join('\n');
  const { entries, malformed } = core.parseSumsFile(text, 'sha256');
  assert.equal(entries.length, 1);
  assert.equal(malformed.length, 2);
  assert.equal(malformed[0].line, 2);
  assert.equal(malformed[1].line, 3);
});

test('parseSumsFile: entry cap is enforced and reported', () => {
  const line = SHA256_ABC + '  f.txt\n';
  const { entries, malformed } = core.parseSumsFile(line.repeat(10005), 'sha256');
  assert.equal(entries.length, 10000);
  assert.ok(malformed.some((m) => /limit/i.test(m.reason)));
});

test('parseSumsFile fuzz: random garbage never throws', () => {
  let seed = 1234567;
  const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed; };
  const chars = 'abcdef0123456789 \t*()=\\#"\'\n\rXYZ-_/.:';
  for (let round = 0; round < 200; round++) {
    let s = '';
    const len = rnd() % 2000;
    for (let i = 0; i < len; i++) s += chars[rnd() % chars.length];
    const out = core.parseSumsFile(s, 'sha256');
    assert.ok(Array.isArray(out.entries) && Array.isArray(out.malformed));
    for (const e of out.entries) {
      assert.ok(core.isAlgo(e.algo));
      assert.equal(e.hex.length, core.ALGO_BY_ID[e.algo].hexLength);
    }
  }
});

test('summarizeVerify + groupDuplicates', () => {
  const s = core.summarizeVerify([
    { status: 'ok' }, { status: 'ok' }, { status: 'mismatch' },
    { status: 'missing' }, { status: 'error' },
  ]);
  assert.deepEqual(
    { total: s.total, ok: s.ok, mismatch: s.mismatch, missing: s.missing, error: s.error, allOk: s.allOk },
    { total: 5, ok: 2, mismatch: 1, missing: 1, error: 1, allOk: false });
  assert.equal(core.summarizeVerify([{ status: 'ok' }]).allOk, true);
  assert.equal(core.summarizeVerify([]).allOk, false);
  const dups = core.groupDuplicates([
    { relPath: 'a', digests: { sha256: 'x'.repeat(64) } },
    { relPath: 'b', digests: { sha256: 'x'.repeat(64) } },
    { relPath: 'c', digests: { sha256: 'y'.repeat(64) } },
    { relPath: 'd', digests: {}, error: 'nope' },
  ], 'sha256');
  assert.equal(dups.length, 1);
  assert.deepEqual(dups[0].files, ['a', 'b']);
});

test('matchesPattern: glob, list, case-insensitive, regex chars literal', () => {
  assert.equal(core.matchesPattern('a.ISO', '*.iso'), true);
  assert.equal(core.matchesPattern('a.iso.bak', '*.iso'), false);
  assert.equal(core.matchesPattern('x.zip', '*.iso; *.zip'), true);
  assert.equal(core.matchesPattern('anything', ''), true);
  assert.equal(core.matchesPattern('a+b.txt', 'a+b.txt'), true);
  assert.equal(core.matchesPattern('aaab.txt', 'a+b.txt'), false);
  assert.equal(core.matchesPattern('file1.txt', 'file?.txt'), true);
});

test('formatBytes / formatDuration boundaries', () => {
  assert.equal(core.formatBytes(0), '0 B');
  assert.equal(core.formatBytes(1023), '1023 B');
  assert.equal(core.formatBytes(1024), '1.0 KiB');
  assert.equal(core.formatBytes(1536), '1.5 KiB');
  assert.equal(core.formatBytes(-1), '—');
  assert.equal(core.formatDuration(0), '0 ms');
  assert.equal(core.formatDuration(1500), '1.5 s');
  assert.equal(core.formatDuration(90000), '1m 30s');
});

test('buildReport: txt/json/csv, CSV formula injection neutralized', () => {
  const job = {
    kind: 'batch', title: '/tmp/x', algos: ['sha256'],
    results: [
      { name: '=cmd.txt', relPath: '=cmd.txt', size: 3, digests: { sha256: SHA256_ABC }, status: 'ok' },
      { name: 'a,"b".txt', relPath: 'a,"b".txt', size: null, digests: {}, error: 'gone' },
    ],
  };
  const txt = core.buildReport(job, 'txt');
  assert.ok(txt.includes(SHA256_ABC) && txt.includes('ARJO Hash report'));
  const json = JSON.parse(core.buildReport(job, 'json'));
  assert.equal(json.results.length, 2);
  assert.equal(json.results[0].digests.sha256, SHA256_ABC);
  const csv = core.buildReport(job, 'csv');
  assert.ok(csv.includes("'=cmd.txt"), 'formula cell neutralized');
  assert.ok(csv.includes('"a,""b"".txt"'), 'quotes escaped');
  assert.ok(!csv.includes('\n=cmd'), 'no raw formula at line start');
});

test('normalizeSettings / normalizeHistory reject hostile shapes', () => {
  const s = core.normalizeSettings({
    algos: ['sha512', 'evil'], batchAlgo: 'nope', uppercase: 'yes',
    recursive: false, pattern: 'x'.repeat(500), verifyAlgo: 'sha3-256',
  });
  assert.deepEqual(s.algos, ['sha512']);
  assert.equal(s.batchAlgo, 'sha256');
  assert.equal(s.uppercase, false);
  assert.equal(s.recursive, false);
  assert.equal(s.pattern.length, 200);
  assert.equal(s.verifyAlgo, 'sha3-256');
  assert.deepEqual(core.normalizeSettings(null), core.defaultSettings());
  assert.deepEqual(core.normalizeSettings('junk'), core.defaultSettings());

  const h = core.normalizeHistory([
    { kind: 'file', name: 'a.txt', size: 3, at: 1, digests: { sha256: SHA256_ABC.toUpperCase(), md5: 'short', evil: 'a'.repeat(64) } },
    { kind: 'file', name: 'no digests', digests: {} },
    'garbage',
    null,
  ]);
  assert.equal(h.length, 1);
  assert.equal(h[0].digests.sha256, SHA256_ABC);
  assert.equal(h[0].digests.md5, undefined);
  assert.equal(core.normalizeHistory('nope').length, 0);
  const many = Array.from({ length: 300 }, (_, i) => ({
    kind: 'file', name: 'f' + i, size: 1, at: i, digests: { sha256: SHA256_ABC },
  }));
  assert.equal(core.normalizeHistory(many).length, 200);
});
