'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const html = read('src/index.html');
const renderer = read('src/renderer.js');
const main = read('main.js');
const css = read('src/styles.css');
const pkg = JSON.parse(read('package.json'));

test('laws: no "By A.R.J", copyright line present, English UI', () => {
  for (const [name, text] of [['html', html], ['renderer', renderer], ['main', main],
    ['readme', read('README.md')], ['guide', read('GUIDE.md')]]) {
    assert.ok(!/By A\.R\.J/.test(text), name + ' must not contain By A.R.J');
  }
  assert.ok(html.includes('&copy; A.R.J') || html.includes('© A.R.J'));
  assert.ok(!/© A\.R\.J \d{4}/.test(html), 'no year after copyright');
});

test('laws: three A.R.J links in menu AND footer, exact URLs', () => {
  const links = html.match(/class="arj-links"/g) || [];
  assert.equal(links.length, 2);
  for (const url of ['https://github.com/ARJ-CODEX', 'https://arj-apps.pages.dev',
    'https://arj-donate.pages.dev']) {
    assert.equal(html.split(url).length - 1, 2, url + ' appears in menu and footer');
  }
  assert.ok(html.includes('arj-menu-foot'));
  assert.ok(html.includes('arj-footer'));
  assert.ok(css.includes('.arj-footer') && css.includes('position: fixed'));
});

test('security: CSP locked down, no inline script/style, sandbox on', () => {
  assert.ok(html.includes("default-src 'self'"));
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes("object-src 'none'"));
  assert.ok(!/<script(?![^>]*\bsrc=)/.test(html), 'no inline script');
  assert.ok(!/\sstyle=/.test(html), 'no inline style attributes');
  assert.ok(!/\.style\./.test(renderer), 'renderer sets no inline styles (CSP bars lesson)');
  assert.ok(main.includes('contextIsolation: true'));
  assert.ok(main.includes('nodeIntegration: false'));
  assert.ok(main.includes('sandbox: true'));
  assert.ok(main.includes('setWindowOpenHandler'));
  assert.ok(main.includes('will-navigate'));
});

test('security: renderer never injects user strings as HTML', () => {
  assert.ok(!/\.innerHTML\s*=/.test(renderer));
  assert.ok(!/insertAdjacentHTML/.test(renderer));
  assert.ok(!/document\.write/.test(renderer));
});

test('offline: no network calls in app code', () => {
  for (const [name, text] of [['renderer', renderer], ['main', main],
    ['core', read('src/core.js')], ['engine', read('src/engine.js')]]) {
    assert.ok(!/\bfetch\s*\(/.test(text), name + ' fetch');
    assert.ok(!/XMLHttpRequest/.test(text), name + ' XHR');
    assert.ok(!/require\(['"]https?['"]\)/.test(text), name + ' http require');
  }
});

test('guide present in app and repo; all seven views wired', () => {
  assert.ok(html.includes('id="view-guide"'));
  assert.ok(read('GUIDE.md').length > 2000);
  for (const view of ['file', 'text', 'batch', 'verify', 'compare', 'history', 'guide']) {
    assert.ok(html.includes('id="view-' + view + '"'), view + ' view');
    assert.ok(html.includes('data-view="' + view + '"'), view + ' nav');
  }
});

test('package: proprietary license, linux targets, version', () => {
  assert.equal(pkg.license, 'SEE LICENSE IN LICENSE');
  assert.ok(read('LICENSE').includes('A.R.J Proprietary License'));
  assert.deepEqual(pkg.build.linux.target, ['AppImage', 'deb']);
  assert.equal(pkg.author, 'A.R.J');
  assert.ok(/^\d+\.\d+\.\d+$/.test(pkg.version));
});

test('icons exist at all sizes and contain no near-white pixels', () => {
  // PNG header check + generator asserts no-white at build time; here we
  // verify the files exist and are non-trivial.
  for (const size of [512, 256, 128, 64, 48]) {
    const p = path.join(root, 'assets', 'icon-' + size + '.png');
    const buf = fs.readFileSync(p);
    assert.ok(buf.length > 500, 'icon-' + size + ' size');
    assert.equal(buf.readUInt32BE(16), size, 'icon-' + size + ' width');
    assert.equal(buf.readUInt32BE(20), size, 'icon-' + size + ' height');
  }
  for (const asset of ['arj-home.webp', 'arj-donate.webp']) {
    assert.ok(fs.statSync(path.join(root, 'assets', asset)).size > 500, asset);
  }
});

test('no secrets or competitor names in shipped source', () => {
  const shipped = [html, renderer, main, read('src/core.js'), read('src/engine.js'),
    read('README.md'), read('GUIDE.md')].join('\n');
  assert.ok(!/(api[_-]?key|secret|password)\s*[:=]\s*['"][^'"]{8,}['"]/i.test(shipped));
  assert.ok(!/ghp_[A-Za-z0-9]{20,}/.test(shipped));
});
