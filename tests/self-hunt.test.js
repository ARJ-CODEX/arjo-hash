'use strict';
/* Self bug-hunt regressions (2026-12-30): prior bug classes that the
   original suites missed. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const main = read('main.js');
const renderer = read('src/renderer.js');
const pkg = JSON.parse(read('package.json'));

test('deb packaging: afterPack permissions, t64 deps, umask, license/guide shipped', () => {
  assert.equal(pkg.build.afterPack, 'scripts/after-pack.js');
  const deps = pkg.build.deb.depends.join(' ');
  assert.match(deps, /libgtk-3-0 \| libgtk-3-0t64/);
  assert.match(deps, /libatspi2\.0-0 \| libatspi2\.0-0t64/);
  assert.match(deps, /libasound2 \| libasound2t64/);
  assert.match(pkg.scripts['dist:linux'], /^umask 022 && electron-builder/);
  assert.ok(pkg.build.files.includes('LICENSE'));
  assert.ok(pkg.build.files.includes('GUIDE.md'));
  assert.match(pkg.build.linux.maintainer, /A\.R\.J </);
});

test('afterPack walk: dirs 755, files 644, executables 755, setuid kept, symlinks not followed', () => {
  const { walk } = require('../scripts/after-pack.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'afterpack-'));
  try {
    fs.mkdirSync(path.join(dir, 'sub'));
    fs.writeFileSync(path.join(dir, 'sub', 'data.txt'), 'x');
    fs.writeFileSync(path.join(dir, 'app'), 'x');
    fs.writeFileSync(path.join(dir, 'chrome-sandbox'), 'x');
    fs.chmodSync(path.join(dir, 'sub'), 0o2770);
    fs.chmodSync(path.join(dir, 'sub', 'data.txt'), 0o660);
    fs.chmodSync(path.join(dir, 'app'), 0o770);
    fs.chmodSync(path.join(dir, 'chrome-sandbox'), 0o4755);
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'afterpack-out-'));
    const outside = path.join(outsideDir, 'outside.txt');
    fs.writeFileSync(outside, 'x'); fs.chmodSync(outside, 0o600);
    const linkDir = fs.mkdtempSync(path.join(os.tmpdir(), 'afterpack-app-'));
    try {
      fs.symlinkSync(outside, path.join(linkDir, 'link.txt'));
      walk(dir); walk(linkDir);
      assert.equal(fs.statSync(path.join(dir, 'sub')).mode & 0o7777, 0o755);
      assert.equal(fs.statSync(path.join(dir, 'sub', 'data.txt')).mode & 0o7777, 0o644);
      assert.equal(fs.statSync(path.join(dir, 'app')).mode & 0o7777, 0o755);
      assert.equal(fs.statSync(path.join(dir, 'chrome-sandbox')).mode & 0o7777, 0o4755);
      assert.equal(fs.statSync(outside).mode & 0o7777, 0o600, 'symlink target untouched');
    } finally { fs.rmSync(linkDir, { recursive: true, force: true }); fs.rmSync(outsideDir, { recursive: true, force: true }); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('smoke mode isolates userData (never seeds the real profile)', () => {
  assert.match(main, /if \(SMOKE\) \{?\s*\n?\s*(app\.)?setPath\('userData'|if \(SMOKE\) app\.setPath\('userData'/);
});

test('exports are atomic tmp+rename with byte verification, never direct overwrite', () => {
  assert.match(main, /flag: 'wx'/);
  assert.match(main, /rename\(tmp, (filePath|result\.filePath)\)/);
  assert.ok(!/writeFile\(result\.filePath/.test(main), 'no direct write to chosen target');
});

const core = require('../src/core.js');
test('glob matching is not exponential (ReDoS regression)', () => {
  const started = Date.now();
  assert.equal(core.matchesPattern('a'.repeat(200) + '!', '*a*a*a*a*a*a*a*a*b'), false);
  assert.ok(Date.now() - started < 1000, 'must finish fast');
  assert.equal(core.matchesPattern('file.TXT', '*.txt'), true);
  assert.equal(core.matchesPattern('file1.txt', 'file?.txt'), true);
  assert.equal(core.matchesPattern('file.txt', '*.md;*.txt'), true);
});
test('sums files round-trip star/space/backslash/newline names exactly', () => {
  const names = ['*star.txt', ' lead.txt', 'trail.txt ', 'a\nb.txt', 'back\\slash.txt', 'plain.txt'];
  const out = core.formatSums(names.map((relPath, i) => ({
    relPath, digests: { sha256: String(i).repeat(64) },
  })), 'sha256');
  assert.deepEqual(core.parseSumsFile(out, 'sha256').entries.map((e) => e.path), names);
});
test('copy verified; pick/clipboard/pattern caps are honest', () => {
  assert.match(main, /clipboard\.readText\(\) !== text/);
  assert.ok(!/filePaths\.slice\(0, 500\)/.test(main));
  assert.match(main, /truncated/);
  assert.match(main, /Pattern is too long/);
});
test('storage: corrupt main never overwrites good backup; read-back verified', async () => {
  const storage = require('../src/storage.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arjo-hash-storage-'));
  try {
    const file = path.join(dir, 'data.json');
    fs.writeFileSync(file + '.bak', '{"settings":{},"history":[]}');
    fs.writeFileSync(file, 'not json{');
    assert.equal(await storage.saveDataFile(file, storage.emptyData()), true);
    assert.equal(fs.readFileSync(file + '.bak', 'utf8'), '{"settings":{},"history":[]}');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
test('engine opens via fd (FIFO cannot hang) and caps walk errors', () => {
  const engine = read('src/engine.js');
  assert.match(engine, /O_NONBLOCK/);
  assert.match(engine, /handle\.createReadStream/);
  assert.match(engine, /errors\.length < 500/);
});
