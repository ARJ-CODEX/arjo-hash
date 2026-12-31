'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const core = require('../src/core.js');
const engine = require('../src/engine.js');
const storage = require('../src/storage.js');

/* Known-answer vectors (empty string and "abc"), cross-checked against an
   independent implementation. */
const VECTORS = {
  md5: ['d41d8cd98f00b204e9800998ecf8427e', '900150983cd24fb0d6963f7d28e17f72'],
  sha1: ['da39a3ee5e6b4b0d3255bfef95601890afd80709', 'a9993e364706816aba3e25717850c26c9cd0d89d'],
  sha224: ['d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f', '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7'],
  sha256: ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  sha384: ['38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b', 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'],
  sha512: ['cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e', 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'],
  'sha3-224': ['6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7', 'e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf'],
  'sha3-256': ['a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a', '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'],
  'sha3-384': ['0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004', 'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25'],
  'sha3-512': ['a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26', 'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0'],
  blake2s256: ['69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9', '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982'],
  blake2b512: ['786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce', 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923'],
};
const ALL = core.ALGORITHMS.map((a) => a.id);

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-hash-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('hashBuffer: every algorithm matches known vectors (empty + abc)', () => {
  for (const [input, idx] of [[Buffer.alloc(0), 0], [Buffer.from('abc'), 1]]) {
    const out = engine.hashBuffer(input, ALL);
    for (const id of ALL) assert.equal(out.digests[id], VECTORS[id][idx], id);
  }
});

test('hashBuffer HMAC: RFC 4231 / RFC 2202 vectors, key encodings agree', () => {
  const hi = Buffer.from('Hi There');
  const byHex = engine.hashBuffer(hi, ['sha256'],
    { key: '0b'.repeat(20), encoding: 'hex', algo: 'sha256' });
  assert.equal(byHex.hmac.hex,
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  const byB64 = engine.hashBuffer(hi, ['sha256'],
    { key: Buffer.alloc(20, 0x0b).toString('base64'), encoding: 'base64', algo: 'sha256' });
  assert.equal(byB64.hmac.hex, byHex.hmac.hex);
  const md5 = engine.hashBuffer(hi, ['md5'],
    { key: '0b'.repeat(16), encoding: 'hex', algo: 'md5' });
  assert.equal(md5.hmac.hex, '9294727a3638bb1c13f48ef8158bfc9d');
  assert.throws(() => engine.hashBuffer(hi, ['sha256'], { key: 'zz', encoding: 'hex', algo: 'sha256' }));
});

test('decodeTextInput: utf8/utf16le/hex/base64', () => {
  assert.equal(engine.decodeTextInput('abc', 'utf8').toString(), 'abc');
  assert.equal(engine.decodeTextInput('abc', 'utf16le').length, 6);
  assert.equal(engine.decodeTextInput('61 62 63', 'hex').toString(), 'abc');
  assert.equal(engine.decodeTextInput('YWJj', 'base64').toString(), 'abc');
  assert.throws(() => engine.decodeTextInput('abc', 'hex'));
});

test('hashFile: all algorithms one pass, empty file, unicode name', async (t) => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'héllo wörld ✓.txt');
  fs.writeFileSync(p, 'abc');
  const r = await engine.hashFile(p, { algos: ALL });
  for (const id of ALL) assert.equal(r.digests[id], VECTORS[id][1], id);
  assert.equal(r.size, 3);
  const empty = path.join(dir, 'empty');
  fs.writeFileSync(empty, '');
  const e = await engine.hashFile(empty, { algos: ALL });
  for (const id of ALL) assert.equal(e.digests[id], VECTORS[id][0], id);
});

test('hashFile: large file streams and matches one-shot digest', async (t) => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'big.bin');
  // 64 MiB of deterministic pseudo-random data, written in chunks.
  const fd = fs.openSync(p, 'w');
  let seed = 99;
  const chunk = Buffer.alloc(1024 * 1024);
  for (let block = 0; block < 64; block++) {
    for (let i = 0; i < chunk.length; i++) {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      chunk[i] = seed >> 16;
    }
    fs.writeSync(fd, chunk);
  }
  fs.closeSync(fd);
  const progress = [];
  const r = await engine.hashFile(p, {
    algos: ['sha256', 'sha3-256', 'blake2b512', 'md5'],
    hmac: { key: 'stream-key', encoding: 'utf8', algo: 'sha256' },
    onProgress: (done, total) => progress.push([done, total]),
  });
  // Independent streamed reference (different chunk size).
  const ref = {};
  for (const id of ['sha256', 'sha3-256', 'blake2b512', 'md5']) {
    ref[id] = crypto.createHash(core.ALGO_BY_ID[id].node);
  }
  const refHmac = crypto.createHmac('sha256', 'stream-key');
  await new Promise((resolve, reject) => {
    const s = fs.createReadStream(p, { highWaterMark: 65537 });
    s.on('data', (c) => { for (const id in ref) ref[id].update(c); refHmac.update(c); });
    s.on('end', resolve); s.on('error', reject);
  });
  for (const id in ref) assert.equal(r.digests[id], ref[id].digest('hex'), id);
  assert.equal(r.hmac.hex, refHmac.digest('hex'));
  assert.equal(r.size, 64 * 1024 * 1024);
  assert.ok(progress.length >= 2, 'progress reported');
  assert.equal(progress[progress.length - 1][0], r.size);
  for (let i = 1; i < progress.length; i++) assert.ok(progress[i][0] >= progress[i - 1][0]);
});

test('hashFile: chunk-boundary sizes hash correctly', async (t) => {
  const dir = tmpDir(t);
  for (const size of [1, 65535, 65536, 1048575, 1048576, 1048577]) {
    const data = crypto.randomBytes(size);
    const p = path.join(dir, 'f' + size);
    fs.writeFileSync(p, data);
    const r = await engine.hashFile(p, { algos: ['sha256'] });
    assert.equal(r.digests.sha256,
      crypto.createHash('sha256').update(data).digest('hex'), 'size ' + size);
  }
});

test('hashFile: rejects folder, missing file, FIFO (no hang)', async (t) => {
  const dir = tmpDir(t);
  await assert.rejects(engine.hashFile(dir, {}), /folder/);
  await assert.rejects(engine.hashFile(path.join(dir, 'nope'), {}),
    (err) => err.code === 'ENOENT');
  const fifo = path.join(dir, 'pipe');
  require('child_process').execFileSync('mkfifo', [fifo]);
  const outcome = await Promise.race([
    engine.hashFile(fifo, {}).then(() => 'resolved', (err) => 'rejected:' + err.code),
    new Promise((r) => setTimeout(() => r('hung'), 3000)),
  ]);
  assert.equal(outcome, 'rejected:ENOTFILE');
});

test('hashFile: cancel stops a large hash promptly', async (t) => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'big.bin');
  fs.writeFileSync(p, Buffer.alloc(32 * 1024 * 1024, 0x62));
  const signal = { cancelled: false };
  const started = Date.now();
  await assert.rejects(
    engine.hashFile(p, {
      algos: ALL, signal,
      onProgress: () => { signal.cancelled = true; },
    }),
    (err) => err.code === 'ARJO_CANCELLED');
  assert.ok(Date.now() - started < 5000, 'cancel is prompt');
});

test('hashFile: file changed mid-read is detected, result discarded', async (t) => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'changing.bin');
  fs.writeFileSync(p, Buffer.alloc(16 * 1024 * 1024, 0x63));
  let mutated = false;
  await assert.rejects(
    engine.hashFile(p, {
      algos: ['sha256'],
      onProgress: () => {
        if (!mutated) { mutated = true; fs.appendFileSync(p, 'x'); }
      },
    }),
    (err) => err.code === 'ECHANGED');
});

test('walkFolder + hashBatch: recursion, hidden, pattern, symlinks, dups', async (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'a.txt'), 'same');
  fs.writeFileSync(path.join(dir, 'b.txt'), 'same');
  fs.writeFileSync(path.join(dir, 'c.iso'), 'other');
  fs.writeFileSync(path.join(dir, '.hidden.txt'), 'hidden');
  fs.mkdirSync(path.join(dir, 'sub'));
  fs.writeFileSync(path.join(dir, 'sub', 'd.txt'), 'nested');
  fs.symlinkSync(path.join(dir, 'a.txt'), path.join(dir, 'link.txt'));
  fs.symlinkSync(dir, path.join(dir, 'loop')); // folder symlink: must not follow
  fs.symlinkSync(path.join(dir, 'gone.txt'), path.join(dir, 'broken.txt'));

  const walk = await engine.walkFolder(dir, { recursive: true, includeHidden: false, pattern: '' });
  const names = walk.files.map((f) => path.relative(dir, f)).sort();
  assert.deepEqual(names, ['a.txt', 'b.txt', 'c.iso', 'link.txt', path.join('sub', 'd.txt')]);
  assert.ok(walk.errors.some((e) => /Broken/.test(e.error)));

  const batch = await engine.hashBatch(dir, { algo: 'sha256', recursive: true, pattern: '*.txt' });
  assert.equal(batch.results.length, 4); // a, b, link, sub/d
  assert.equal(batch.duplicates.length, 1);
  assert.equal(batch.duplicates[0].files.length, 3); // a, b, link
  assert.ok(batch.results.every((r) => !r.error));

  const flat = await engine.hashBatch(dir, { algo: 'sha256', recursive: false, includeHidden: true });
  assert.ok(flat.results.some((r) => r.relPath === '.hidden.txt'));
  assert.ok(!flat.results.some((r) => r.relPath.includes('sub')));
});

test('hashBatch: per-file errors collected, batch continues; cancel works', async (t) => {
  const dir = tmpDir(t);
  for (let i = 0; i < 5; i++) fs.writeFileSync(path.join(dir, 'f' + i + '.txt'), 'data' + i);
  const signal = { cancelled: false };
  await assert.rejects(
    engine.hashBatch(dir, {
      algo: 'sha256', signal,
      onProgress: (p) => { if (p.phase === 'batch' && p.index >= 2) signal.cancelled = true; },
    }),
    (err) => err.code === 'ARJO_CANCELLED');
  const ok = await engine.hashBatch(dir, { algo: 'md5' });
  assert.equal(ok.results.length, 5);
  assert.ok(ok.results.every((r) => r.digests.md5 && r.digests.md5.length === 32));
});

test('verifyEntries: ok / mismatch / missing / absolute / subdir paths', async (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, 'abc.txt'), 'abc');
  fs.mkdirSync(path.join(dir, 'sub'));
  fs.writeFileSync(path.join(dir, 'sub', 'nested.txt'), 'nested');
  const nestedSha = crypto.createHash('sha256').update('nested').digest('hex');
  const sums = [
    VECTORS.sha256[1] + '  abc.txt',
    '0'.repeat(64) + '  abc.txt',
    VECTORS.sha256[1] + '  missing.txt',
    nestedSha + '  sub/nested.txt',
    'SHA256 (' + path.join(dir, 'abc.txt') + ') = ' + VECTORS.sha256[1],
    'MD5 (abc.txt) = ' + VECTORS.md5[1],
  ].join('\n');
  const parsed = core.parseSumsFile(sums, 'sha256');
  assert.equal(parsed.malformed.length, 0);
  const { results, summary } = await engine.verifyEntries(parsed.entries, dir);
  assert.deepEqual(results.map((r) => r.status),
    ['ok', 'mismatch', 'missing', 'ok', 'ok', 'ok']);
  assert.equal(summary.ok, 4);
  assert.equal(summary.allOk, false);
});

test('verifyEntries: cancel mid-verify', async (t) => {
  const dir = tmpDir(t);
  const entries = [];
  for (let i = 0; i < 6; i++) {
    fs.writeFileSync(path.join(dir, 'f' + i), Buffer.alloc(4 * 1024 * 1024, i));
    entries.push({ algo: 'sha256', hex: 'a'.repeat(64), path: 'f' + i, line: i + 1 });
  }
  const signal = { cancelled: false };
  await assert.rejects(
    engine.verifyEntries(entries, dir, {
      signal,
      onProgress: (p) => { if (p.phase === 'batch') signal.cancelled = true; },
    }),
    (err) => err.code === 'ARJO_CANCELLED');
});

test('storage: atomic save, 0600, backup recovery, hostile data normalized', async (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, 'arjo-hash.json');
  assert.deepEqual(storage.loadDataFile(file), storage.emptyData());
  const data = {
    settings: { ...core.defaultSettings(), uppercase: true },
    history: [{ kind: 'file', name: 'a.txt', size: 3, at: 5, digests: { sha256: VECTORS.sha256[1] } }],
  };
  assert.equal(await storage.saveDataFile(file, data), true);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const loaded = storage.loadDataFile(file);
  assert.equal(loaded.settings.uppercase, true);
  assert.equal(loaded.history.length, 1);
  // Corrupt main file -> backup (previous save) is used.
  assert.equal(await storage.saveDataFile(file, { settings: core.defaultSettings(), history: [] }), true);
  fs.writeFileSync(file, '{corrupt');
  const recovered = storage.loadDataFile(file);
  assert.equal(recovered.history.length, 1);
  // No temp files left behind.
  assert.deepEqual(fs.readdirSync(dir).filter((n) => n.endsWith('.tmp')), []);
});
