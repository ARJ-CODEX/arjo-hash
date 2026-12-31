'use strict';
/* ARJO Hash renderer. All user/file strings are inserted with textContent
   (never innerHTML), so a hostile file name cannot inject markup. */
(function () {
  const core = window.HashCore;
  const api = window.hashApi;
  const $ = (id) => document.getElementById(id);
  const VIEWS = ['file', 'text', 'batch', 'verify', 'compare', 'history', 'guide'];

  let settings = core.defaultSettings();
  let history = [];
  let busy = false; // one hashing job at a time, across all views
  const lastJob = { file: null, text: null, batch: null, verify: null };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function toast(message) {
    const region = $('toastRegion');
    const node = el('div', 'toast', message);
    region.appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }
  function setStatus(text) { $('statusLine').textContent = text; }
  function displayHex(hex) { return settings.uppercase ? hex.toUpperCase() : hex; }

  /* ---- persistence ---- */
  let saveTimer = null;
  function persist() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
      try {
        const res = await api.saveData({ settings, history });
        if (res && res.saveError) toast(res.saveError);
      } catch (_) { toast('Could not save settings/history.'); }
    }, 250);
  }
  function addHistory(entries) {
    for (const e of entries) history.unshift(e);
    history = core.normalizeHistory(history);
    renderHistory();
    persist();
  }

  /* ---- drawer / views ---- */
  function openDrawer(open) {
    $('drawer').classList.toggle('is-open', open);
    $('backdrop').hidden = !open;
    $('menuBtn').setAttribute('aria-expanded', String(open));
  }
  function showView(name) {
    for (const v of VIEWS) $('view-' + v).classList.toggle('is-active', v === name);
    document.querySelectorAll('.nav-item').forEach((b) =>
      b.classList.toggle('is-active', b.dataset.view === name));
    openDrawer(false);
  }
  $('menuBtn').addEventListener('click', () =>
    openDrawer(!$('drawer').classList.contains('is-open')));
  $('drawerClose').addEventListener('click', () => openDrawer(false));
  $('backdrop').addEventListener('click', () => openDrawer(false));
  document.querySelectorAll('.nav-item').forEach((b) =>
    b.addEventListener('click', () => showView(b.dataset.view)));

  /* External links go through the main-process allowlist. */
  document.querySelectorAll('.arj-links a').forEach((a) => {
    a.addEventListener('click', (event) => {
      event.preventDefault();
      api.openExternal(a.href);
    });
  });

  /* ---- algorithm pickers ---- */
  function buildAlgoChips(container, selected, onChange) {
    container.textContent = '';
    for (const algo of core.ALGORITHMS) {
      const label = el('label', 'algo-chip');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.value = algo.id;
      box.checked = selected.includes(algo.id);
      box.addEventListener('change', () => {
        const picked = Array.from(container.querySelectorAll('input:checked')).map((i) => i.value);
        if (!picked.length) { box.checked = true; toast('Keep at least one algorithm selected.'); return; }
        onChange(core.normalizeAlgos(picked));
      });
      label.appendChild(box);
      label.appendChild(el('span', '', algo.label));
      if (algo.legacy) label.appendChild(el('span', 'legacy', 'legacy'));
      container.appendChild(label);
    }
  }
  function fillAlgoSelect(select, selected) {
    select.textContent = '';
    for (const algo of core.ALGORITHMS) {
      const opt = document.createElement('option');
      opt.value = algo.id;
      opt.textContent = algo.label + (algo.legacy ? ' (legacy)' : '');
      select.appendChild(opt);
    }
    select.value = selected;
  }
  function syncAlgoChips(container, selected) {
    container.querySelectorAll('input').forEach((i) => { i.checked = selected.includes(i.value); });
  }

  /* ---- digest rendering ---- */
  function digestRow(algoId, hex, opts = {}) {
    const row = el('div', 'digest-row');
    row.appendChild(el('span', 'digest-algo', opts.label || core.algoLabel(algoId)));
    const code = el('code', 'digest-hex' + (opts.match ? ' match' : ''), displayHex(hex));
    row.appendChild(code);
    const copyBtn = el('button', 'btn btn-ghost btn-small', 'Copy');
    copyBtn.addEventListener('click', async () => {
      const res = await api.copyText(displayHex(hex));
      toast(res && res.ok ? core.algoLabel(algoId) + ' digest copied.' : 'Copy failed.');
    });
    row.appendChild(copyBtn);
    const b64Btn = el('button', 'btn btn-ghost btn-small b64-btn', 'Base64');
    b64Btn.title = 'Copy digest as Base64';
    b64Btn.addEventListener('click', async () => {
      const res = await api.copyText(core.hexToBase64(hex));
      toast(res && res.ok ? 'Base64 digest copied.' : 'Copy failed.');
    });
    row.appendChild(b64Btn);
    return row;
  }

  function resultCard(result, opts = {}) {
    const card = el('div', 'card' + (opts.cardClass ? ' ' + opts.cardClass : ''));
    const title = el('strong', '', result.relPath || result.name || result.path || '(unnamed)');
    card.appendChild(title);
    const meta = el('div', 'card-meta');
    if (Number.isFinite(result.size)) meta.appendChild(el('span', '', core.formatBytes(result.size)));
    if (Number.isFinite(result.durationMs)) meta.appendChild(el('span', '', core.formatDuration(result.durationMs)));
    if (opts.badge) meta.appendChild(el('span', 'badge ' + (opts.badgeClass || ''), opts.badge));
    if (result.path && result.relPath && result.path !== result.relPath) {
      meta.appendChild(el('span', '', result.path));
    }
    if (meta.childNodes.length) card.appendChild(meta);
    if (result.error) card.appendChild(el('p', 'error', result.error));
    const digests = result.digests || {};
    for (const algo of core.ALGORITHMS) {
      if (digests[algo.id]) {
        card.appendChild(digestRow(algo.id, digests[algo.id],
          { match: opts.matchAlgos && opts.matchAlgos.includes(algo.id) }));
      }
    }
    if (result.hmac) {
      card.appendChild(digestRow(result.hmac.algo, result.hmac.hex,
        { label: 'HMAC-' + core.algoLabel(result.hmac.algo) }));
    }
    if (result.expected) {
      card.appendChild(el('p', 'muted', 'Expected (' + core.algoLabel(result.algo) + '): ' + displayHex(result.expected)));
    }
    return card;
  }

  function renderResults(container, results, opts = {}) {
    container.textContent = '';
    if (!results.length) {
      container.appendChild(el('div', 'empty', opts.emptyText || 'No results yet.'));
      return;
    }
    for (const r of results) container.appendChild(resultCard(r, opts.cardOpts ? opts.cardOpts(r) : {}));
  }

  /* ---- expected-digest hint ---- */
  function expectedHint(input, hintEl) {
    const value = input.value.trim();
    if (!value) { hintEl.textContent = ''; return null; }
    const det = core.detectFromExpected(value);
    if (!det.valid) {
      hintEl.textContent = 'That does not look like a digest (hex digits, 32/40/56/64/96/128 of them).';
      return det;
    }
    hintEl.textContent = 'Length matches: ' + det.candidates.map(core.algoLabel).join(', ') +
      (det.candidates.length > 1 ? ' — length alone cannot tell which one.' : '.');
    return det;
  }

  /* ---- job plumbing ---- */
  function setBusy(on, cancelBtn) {
    busy = on;
    document.querySelectorAll('.btn-primary').forEach((b) => { b.disabled = on; });
    if (cancelBtn) cancelBtn.hidden = !on;
  }
  function progressUI(prefix) {
    return {
      show() { $(prefix + 'ProgressWrap').hidden = false; },
      hide() { $(prefix + 'ProgressWrap').hidden = true; },
      update(pct, text) {
        const bar = $(prefix + 'Progress');
        if (pct === null) bar.removeAttribute('value');
        else bar.value = Math.max(0, Math.min(100, pct));
        $(prefix + 'ProgressText').textContent = text;
      },
    };
  }
  api.onProgress((p) => {
    if (!p || !p.view) return;
    const ui = progressUI(p.view);
    if (p.phase === 'file' && p.total > 0) {
      ui.update((p.done / p.total) * 100,
        (p.count > 1 ? 'File ' + (p.index + 1) + ' of ' + p.count + ' — ' : '') +
        p.relPath + ' — ' + core.formatBytes(p.done) + ' of ' + core.formatBytes(p.total));
    } else if (p.phase === 'batch') {
      ui.update(p.count ? (p.index / p.count) * 100 : 100,
        p.index + ' of ' + p.count + ' files done' + (p.relPath ? ' — ' + p.relPath : ''));
    }
  });

  async function exportJob(job, format) {
    if (!job) { toast('Nothing to export yet.'); return; }
    const res = await api.exportReport(job, format);
    if (res && res.ok) toast('Saved to ' + res.path);
    else if (res && !res.canceled) toast(res.error || 'Export failed.');
  }

  function hmacSpec(prefix) {
    if (!$(prefix + 'HmacOn').checked) return null;
    const key = $(prefix + 'HmacKey').value;
    const encoding = $(prefix + 'HmacEnc').value;
    const check = core.validateKey(key, encoding);
    if (!check.ok) throw new Error(check.error);
    return { key, encoding, algo: $(prefix + 'HmacAlgo').value };
  }
  function wireHmac(prefix, onChange) {
    $(prefix + 'HmacOn').addEventListener('change', (e) => {
      $(prefix + 'HmacFields').hidden = !e.target.checked;
      if (onChange) onChange();
    });
    $(prefix + 'HmacShow').addEventListener('click', (e) => {
      const input = $(prefix + 'HmacKey');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      e.target.textContent = show ? 'Hide key' : 'Show key';
    });
    if (onChange) {
      for (const suffix of ['HmacKey', 'HmacEnc', 'HmacAlgo']) {
        $(prefix + suffix).addEventListener('input', onChange);
        $(prefix + suffix).addEventListener('change', onChange);
      }
    }
  }

  /* ================= FILE ================= */
  async function hashFiles(paths) {
    if (busy) { toast('A hashing job is already running.'); return; }
    if (!paths || !paths.length) return;
    let hmac;
    try { hmac = hmacSpec('file'); } catch (err) { $('fileError').textContent = err.message; return; }
    $('fileError').textContent = '';
    setBusy(true, $('fileCancelBtn'));
    const ui = progressUI('file');
    ui.show(); ui.update(0, 'Starting…');
    setStatus('Hashing ' + paths.length + (paths.length === 1 ? ' file…' : ' files…'));
    try {
      const res = await api.hashFiles({
        paths, algos: settings.algos, hmac,
        expected: $('fileExpected').value.trim(),
      });
      if (!res.ok) { $('fileError').textContent = res.error || 'Hashing failed.'; return; }
      const cmp = res.comparison;
      renderResults($('fileResults'), res.results, {
        cardOpts: (r) => {
          if (r.error) return { cardClass: 'is-bad', badge: 'Error', badgeClass: 'bad' };
          if (cmp && cmp.valid) {
            const per = core.compareExpected($('fileExpected').value, r.digests);
            return per.match
              ? { cardClass: 'is-ok', badge: 'Matches expected', badgeClass: 'ok', matchAlgos: per.matches }
              : { cardClass: 'is-warn', badge: 'No match', badgeClass: 'warn' };
          }
          return {};
        },
      });
      lastJob.file = {
        kind: 'file', title: paths.length === 1 ? res.results[0].path : paths.length + ' files',
        algos: settings.algos, results: res.results,
      };
      $('fileExportBtn').disabled = false;
      addHistory(res.results.filter((r) => !r.error).map((r) => ({
        kind: 'file', name: r.name, size: r.size, at: Date.now(), digests: r.digests, status: '',
      })));
      const failed = res.results.filter((r) => r.error).length;
      setStatus(failed ? 'Done with ' + failed + ' error(s).' : 'Done — ' + res.results.length + ' file(s) hashed.');
      if (res.canceled) toast('Cancelled. Partial results shown.');
    } catch (err) {
      $('fileError').textContent = 'Hashing failed: ' + err.message;
    } finally {
      ui.hide();
      setBusy(false, $('fileCancelBtn'));
    }
  }
  $('filePickBtn').addEventListener('click', async () => {
    const res = await api.pickFiles();
    if (res && res.ok) hashFiles(res.paths);
  });
  $('fileCancelBtn').addEventListener('click', () => api.cancelJob());
  $('fileExportBtn').addEventListener('click', () =>
    exportJob(lastJob.file, $('fileExportFormat').value));
  $('fileExpected').addEventListener('input', () => expectedHint($('fileExpected'), $('fileExpectedHint')));
  wireHmac('file');

  const dropZone = $('dropZone');
  dropZone.addEventListener('click', async () => {
    const res = await api.pickFiles();
    if (res && res.ok) hashFiles(res.paths);
  });
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); dropZone.click(); }
  });
  for (const evt of ['dragenter', 'dragover']) {
    dropZone.addEventListener(evt, (e) => { e.preventDefault(); dropZone.classList.add('is-drag'); });
  }
  for (const evt of ['dragleave', 'drop']) {
    dropZone.addEventListener(evt, (e) => { e.preventDefault(); dropZone.classList.remove('is-drag'); });
  }
  dropZone.addEventListener('drop', (e) => {
    const paths = Array.from(e.dataTransfer.files)
      .map((f) => { try { return api.pathForFile(f); } catch (_) { return ''; } })
      .filter(Boolean);
    if (paths.length) hashFiles(paths);
    else toast('Could not read the dropped files. Use “Choose files…” instead.');
  });
  /* Never let a stray drop navigate the window away. */
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  /* ================= TEXT ================= */
  let textTimer = null;
  let textSeq = 0;
  async function hashTextNow() {
    const seq = ++textSeq;
    const text = $('textInput').value;
    const encoding = $('textEncoding').value;
    $('textStats').textContent = text.length + ' characters';
    if (!text && encoding !== 'utf8') { /* empty hex/base64 still hashes as empty */ }
    let hmac;
    try { hmac = hmacSpec('text'); } catch (err) {
      $('textError').textContent = err.message;
      renderResults($('textResults'), [], { emptyText: 'Fix the HMAC key to see digests.' });
      return;
    }
    const check = core.validateTextInput(text, encoding);
    if (!check.ok) {
      $('textError').textContent = check.error;
      renderResults($('textResults'), [], { emptyText: 'Fix the input to see digests.' });
      return;
    }
    $('textError').textContent = '';
    try {
      const res = await api.hashText({ text, encoding, algos: settings.algos, hmac });
      if (seq !== textSeq) return; // a newer keystroke already won
      if (!res.ok) { $('textError').textContent = res.error || 'Hashing failed.'; return; }
      const per = core.compareExpected($('textExpected').value, res.digests);
      const result = { name: 'Text (' + encoding + ')', size: res.size, digests: res.digests, hmac: res.hmac };
      renderResults($('textResults'), [result], {
        cardOpts: () => per.valid
          ? (per.match
            ? { cardClass: 'is-ok', badge: 'Matches expected', badgeClass: 'ok', matchAlgos: per.matches }
            : { cardClass: 'is-warn', badge: 'No match', badgeClass: 'warn' })
          : {},
      });
      lastJob.text = { kind: 'text', title: 'Text input (' + encoding + ')', algos: settings.algos, results: [result] };
      $('textExportBtn').disabled = false;
    } catch (err) {
      if (seq === textSeq) $('textError').textContent = 'Hashing failed: ' + err.message;
    }
  }
  function scheduleTextHash() {
    clearTimeout(textTimer);
    textTimer = setTimeout(hashTextNow, 180);
  }
  $('textInput').addEventListener('input', scheduleTextHash);
  $('textEncoding').addEventListener('change', scheduleTextHash);
  $('textExpected').addEventListener('input', () => {
    expectedHint($('textExpected'), $('textExpectedHint'));
    scheduleTextHash();
  });
  $('textClear').addEventListener('click', () => { $('textInput').value = ''; scheduleTextHash(); $('textInput').focus(); });
  $('textFromClipboard').addEventListener('click', async () => {
    const res = await api.readClipboardText();
    if (res && res.ok) { $('textInput').value = res.text; scheduleTextHash(); if (res.truncated) toast('Clipboard text was longer than the limit and was truncated.'); }
    else toast('Clipboard is empty or unavailable.');
  });
  $('textExportBtn').addEventListener('click', () => exportJob(lastJob.text, 'txt'));
  wireHmac('text', scheduleTextHash);

  /* ================= BATCH ================= */
  $('batchAlgo').addEventListener('change', (e) => { settings.batchAlgo = e.target.value; persist(); });
  $('batchRecursive').addEventListener('change', (e) => { settings.recursive = e.target.checked; persist(); });
  $('batchHidden').addEventListener('change', (e) => { settings.includeHidden = e.target.checked; persist(); });
  $('batchPattern').addEventListener('input', (e) => { settings.pattern = e.target.value.slice(0, 200); persist(); });
  $('batchPickBtn').addEventListener('click', async () => {
    if (busy) { toast('A hashing job is already running.'); return; }
    const picked = await api.pickFolder();
    if (!picked || !picked.ok) return;
    $('batchFolder').textContent = 'Folder: ' + picked.path;
    $('batchError').textContent = '';
    $('batchSummary').textContent = '';
    $('batchDuplicates').textContent = '';
    setBusy(true, $('batchCancelBtn'));
    const ui = progressUI('batch');
    ui.show(); ui.update(null, 'Scanning folder…');
    setStatus('Hashing folder…');
    try {
      const res = await api.hashBatch({
        root: picked.path, algo: settings.batchAlgo,
        recursive: settings.recursive, includeHidden: settings.includeHidden,
        pattern: settings.pattern,
      });
      if (!res.ok) { $('batchError').textContent = res.error || 'Batch failed.'; return; }
      const failed = res.results.filter((r) => r.error).length;
      $('batchSummary').textContent =
        res.results.length + ' file(s), ' + core.formatBytes(res.totalBytes) + ', ' +
        core.formatDuration(res.durationMs) +
        (failed ? ', ' + failed + ' error(s)' : '') +
        (res.truncated ? ' — stopped at the 10,000-file limit' : '') +
        (res.canceled ? ' — cancelled, partial results' : '');
      $('batchSummary').className = 'summary-line' + (failed || res.truncated ? ' bad' : ' good');
      const dupWrap = $('batchDuplicates');
      dupWrap.textContent = '';
      if (res.duplicates && res.duplicates.length) {
        const panel = el('div', 'panel');
        panel.appendChild(el('h3', '', 'Duplicate files (' + res.duplicates.length + ' group(s))'));
        for (const group of res.duplicates) {
          panel.appendChild(el('p', 'muted', displayHex(group.hex)));
          const list = el('ul', '');
          for (const f of group.files) list.appendChild(el('li', '', f));
          panel.appendChild(list);
        }
        dupWrap.appendChild(panel);
      }
      if (res.walkErrors && res.walkErrors.length) {
        const panel = el('div', 'panel');
        panel.appendChild(el('h3', '', 'Skipped during scan (' + res.walkErrors.length + ')'));
        for (const w of res.walkErrors.slice(0, 50)) {
          panel.appendChild(el('p', 'muted', w.path + ' — ' + w.error));
        }
        dupWrap.appendChild(panel);
      }
      renderResults($('batchResults'), res.results, {
        emptyText: 'No files matched in that folder.',
        cardOpts: (r) => r.error ? { cardClass: 'is-bad', badge: 'Error', badgeClass: 'bad' } : {},
      });
      lastJob.batch = {
        kind: 'batch', title: picked.path, algos: [settings.batchAlgo], results: res.results,
      };
      $('batchExportBtn').disabled = !res.results.length;
      addHistory(res.results.filter((r) => !r.error).slice(0, 50).map((r) => ({
        kind: 'batch', name: r.relPath, size: r.size, at: Date.now(), digests: r.digests, status: '',
      })));
      setStatus('Batch done — ' + res.results.length + ' file(s).');
    } catch (err) {
      $('batchError').textContent = 'Batch failed: ' + err.message;
    } finally {
      ui.hide();
      setBusy(false, $('batchCancelBtn'));
    }
  });
  $('batchCancelBtn').addEventListener('click', () => api.cancelJob());
  $('batchExportBtn').addEventListener('click', () =>
    exportJob(lastJob.batch, $('batchExportFormat').value));

  /* ================= VERIFY ================= */
  $('verifyAlgo').addEventListener('change', (e) => { settings.verifyAlgo = e.target.value; persist(); });
  $('verifyPickBtn').addEventListener('click', async () => {
    if (busy) { toast('A hashing job is already running.'); return; }
    const picked = await api.pickSumsFile();
    if (!picked || !picked.ok) return;
    $('verifyFile').textContent = 'Sums file: ' + picked.path;
    $('verifyError').textContent = '';
    $('verifySummary').textContent = '';
    $('verifyMalformed').textContent = '';
    setBusy(true, $('verifyCancelBtn'));
    const ui = progressUI('verify');
    ui.show(); ui.update(null, 'Reading sums file…');
    setStatus('Verifying…');
    try {
      const res = await api.verifySums({ path: picked.path, defaultAlgo: settings.verifyAlgo });
      if (!res.ok) { $('verifyError').textContent = res.error || 'Verification failed.'; return; }
      const s = res.summary;
      $('verifySummary').textContent =
        s.ok + ' OK, ' + s.mismatch + ' mismatch, ' + s.missing + ' missing, ' + s.error +
        ' error — of ' + s.total + ' entr' + (s.total === 1 ? 'y' : 'ies') +
        (res.canceled ? ' (cancelled, partial)' : '') +
        (s.allOk ? '. All files verified.' : '.');
      $('verifySummary').className = 'summary-line ' + (s.allOk && !res.canceled ? 'good' : 'bad');
      if (res.malformed && res.malformed.length) {
        const panel = el('div', 'panel');
        panel.appendChild(el('h3', '', 'Lines that could not be parsed (' + res.malformed.length + ')'));
        for (const m of res.malformed.slice(0, 50)) {
          panel.appendChild(el('p', 'muted', 'Line ' + m.line + ': ' + m.reason + (m.text ? ' — ' + m.text : '')));
        }
        $('verifyMalformed').appendChild(panel);
      }
      renderResults($('verifyResults'), res.results, {
        emptyText: 'The sums file contained no entries.',
        cardOpts: (r) => {
          if (r.status === 'ok') return { cardClass: 'is-ok', badge: 'OK', badgeClass: 'ok' };
          if (r.status === 'mismatch') return { cardClass: 'is-bad', badge: 'Mismatch', badgeClass: 'bad' };
          if (r.status === 'missing') return { cardClass: 'is-warn', badge: 'Missing', badgeClass: 'warn' };
          return { cardClass: 'is-bad', badge: 'Error', badgeClass: 'bad' };
        },
      });
      lastJob.verify = {
        kind: 'verify', title: picked.path,
        algos: Array.from(new Set(res.results.map((r) => r.algo))),
        results: res.results,
      };
      $('verifyExportBtn').disabled = !res.results.length;
      addHistory(res.results.slice(0, 50).map((r) => ({
        kind: 'verify', name: r.relPath, size: r.size, at: Date.now(),
        digests: r.digests, status: r.status,
      })).filter((h) => Object.keys(h.digests).length));
      setStatus(s.allOk ? 'Verification passed.' : 'Verification finished with problems.');
    } catch (err) {
      $('verifyError').textContent = 'Verification failed: ' + err.message;
    } finally {
      ui.hide();
      setBusy(false, $('verifyCancelBtn'));
    }
  });
  $('verifyCancelBtn').addEventListener('click', () => api.cancelJob());
  $('verifyExportBtn').addEventListener('click', () =>
    exportJob(lastJob.verify, $('verifyExportFormat').value));

  /* ================= COMPARE ================= */
  function compareDigests() {
    const a = core.detectFromExpected($('cmpA').value);
    const b = core.detectFromExpected($('cmpB').value);
    const verdict = $('cmpVerdict');
    if (!$('cmpA').value.trim() || !$('cmpB').value.trim()) {
      verdict.textContent = ''; verdict.className = 'summary-line'; return;
    }
    if (!a.valid || !b.valid) {
      verdict.textContent = 'One of these is not a recognizable digest.';
      verdict.className = 'summary-line bad'; return;
    }
    if (a.hex.length !== b.hex.length) {
      verdict.textContent = 'Different lengths (' + a.hex.length + ' vs ' + b.hex.length +
        ' hex digits) — they cannot be the same algorithm, let alone equal.';
      verdict.className = 'summary-line bad'; return;
    }
    const equal = a.hex === b.hex;
    verdict.textContent = equal
      ? 'Identical digests (' + a.candidates.map(core.algoLabel).join(' / ') + ').'
      : 'Digests differ (' + a.candidates.map(core.algoLabel).join(' / ') + ').';
    verdict.className = 'summary-line ' + (equal ? 'good' : 'bad');
  }
  $('cmpA').addEventListener('input', compareDigests);
  $('cmpB').addEventListener('input', compareDigests);
  $('cmpPickBtn').addEventListener('click', async () => {
    if (busy) { toast('A hashing job is already running.'); return; }
    const picked = await api.pickFiles({ exactlyTwo: true });
    if (!picked || !picked.ok) return;
    if (picked.paths.length !== 2) { toast('Choose exactly two files.'); return; }
    $('cmpError').textContent = '';
    $('cmpFileVerdict').textContent = '';
    setBusy(true, $('cmpCancelBtn'));
    const ui = progressUI('cmp');
    ui.show(); ui.update(0, 'Hashing…');
    try {
      const res = await api.hashFiles({ paths: picked.paths, algos: ['sha256', 'sha3-256'], view: 'cmp' });
      if (!res.ok) { $('cmpError').textContent = res.error || 'Compare failed.'; return; }
      renderResults($('cmpResults'), res.results, {
        cardOpts: (r) => r.error ? { cardClass: 'is-bad', badge: 'Error', badgeClass: 'bad' } : {},
      });
      const [r1, r2] = res.results;
      const verdict = $('cmpFileVerdict');
      if (r1.error || r2.error) {
        verdict.textContent = 'Could not compare: one file could not be hashed.';
        verdict.className = 'summary-line bad';
      } else if (r1.digests.sha256 === r2.digests.sha256 && r1.digests['sha3-256'] === r2.digests['sha3-256']) {
        verdict.textContent = 'Files are identical (same size, SHA-256 and SHA3-256).';
        verdict.className = 'summary-line good';
      } else {
        verdict.textContent = 'Files differ' + (r1.size !== r2.size ? ' (different sizes)' : '') + '.';
        verdict.className = 'summary-line bad';
      }
    } catch (err) {
      $('cmpError').textContent = 'Compare failed: ' + err.message;
    } finally {
      ui.hide();
      setBusy(false, $('cmpCancelBtn'));
    }
  });
  $('cmpCancelBtn').addEventListener('click', () => api.cancelJob());

  /* ================= HISTORY ================= */
  function renderHistory() {
    $('historyCount').textContent = history.length
      ? history.length + ' entr' + (history.length === 1 ? 'y' : 'ies') + ' (newest first, kept on this device)'
      : '';
    const list = $('historyList');
    list.textContent = '';
    if (!history.length) {
      list.appendChild(el('div', 'empty', 'Nothing here yet. Hash a file and it will appear.'));
      return;
    }
    for (const h of history) {
      const card = el('div', 'card' + (h.status === 'ok' ? ' is-ok' : h.status ? ' is-bad' : ''));
      card.appendChild(el('strong', '', h.name || '(unnamed)'));
      const meta = el('div', 'card-meta');
      meta.appendChild(el('span', 'badge', h.kind));
      if (h.status) meta.appendChild(el('span', 'badge ' + (h.status === 'ok' ? 'ok' : 'bad'), h.status));
      if (Number.isFinite(h.size)) meta.appendChild(el('span', '', core.formatBytes(h.size)));
      if (h.at) meta.appendChild(el('span', '', new Date(h.at).toLocaleString()));
      card.appendChild(meta);
      for (const algo of core.ALGORITHMS) {
        if (h.digests[algo.id]) card.appendChild(digestRow(algo.id, h.digests[algo.id]));
      }
      list.appendChild(card);
    }
  }
  let confirmResolve = null;
  function confirmDialog(title, text) {
    $('confirmTitle').textContent = title;
    $('confirmText').textContent = text;
    $('confirmModal').hidden = false;
    $('confirmNo').focus();
    return new Promise((resolve) => { confirmResolve = resolve; });
  }
  function closeConfirm(answer) {
    $('confirmModal').hidden = true;
    if (confirmResolve) { confirmResolve(answer); confirmResolve = null; }
  }
  $('confirmYes').addEventListener('click', () => closeConfirm(true));
  $('confirmNo').addEventListener('click', () => closeConfirm(false));
  $('historyClearBtn').addEventListener('click', async () => {
    if (!history.length) { toast('History is already empty.'); return; }
    const yes = await confirmDialog('Clear history?',
      'All ' + history.length + ' history entries will be removed from this device. This cannot be undone.');
    if (!yes) return;
    history = [];
    renderHistory();
    persist();
    toast('History cleared.');
  });

  /* ---- uppercase toggle re-renders visible digests ---- */
  $('uppercaseToggle').addEventListener('change', (e) => {
    settings.uppercase = e.target.checked;
    persist();
    document.querySelectorAll('.digest-hex').forEach((node) => {
      node.textContent = settings.uppercase
        ? node.textContent.toUpperCase() : node.textContent.toLowerCase();
    });
  });

  /* ---- keyboard ---- */
  document.addEventListener('keydown', (e) => {
    const tag = (e.target && e.target.tagName) || '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.target.isContentEditable;
    if (e.key === 'Escape') {
      if (!$('confirmModal').hidden) closeConfirm(false);
      else openDrawer(false);
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'm' || e.key === 'M') {
      openDrawer(!$('drawer').classList.contains('is-open'));
    } else if (/^[1-7]$/.test(e.key)) {
      showView(VIEWS[Number(e.key) - 1]);
    }
  });

  /* ---- init ---- */
  async function init() {
    fillAlgoSelect($('batchAlgo'), settings.batchAlgo);
    fillAlgoSelect($('verifyAlgo'), settings.verifyAlgo);
    fillAlgoSelect($('fileHmacAlgo'), 'sha256');
    fillAlgoSelect($('textHmacAlgo'), 'sha256');
    try {
      const data = await api.getData();
      if (data) {
        settings = core.normalizeSettings(data.settings);
        history = core.normalizeHistory(data.history);
      }
    } catch (_) { /* defaults stand */ }
    $('uppercaseToggle').checked = settings.uppercase;
    $('batchAlgo').value = settings.batchAlgo;
    $('verifyAlgo').value = settings.verifyAlgo;
    $('batchRecursive').checked = settings.recursive;
    $('batchHidden').checked = settings.includeHidden;
    $('batchPattern').value = settings.pattern;
    const onAlgos = (picked) => {
      settings.algos = picked;
      syncAlgoChips($('fileAlgos'), picked);
      syncAlgoChips($('textAlgos'), picked);
      persist();
      scheduleTextHash();
    };
    buildAlgoChips($('fileAlgos'), settings.algos, onAlgos);
    buildAlgoChips($('textAlgos'), settings.algos, onAlgos);
    renderResults($('fileResults'), [], { emptyText: 'Hashed files will appear here.' });
    renderResults($('batchResults'), [], { emptyText: 'Batch results will appear here.' });
    renderResults($('verifyResults'), [], { emptyText: 'Verification results will appear here.' });
    renderResults($('cmpResults'), [], { emptyText: 'Compared files will appear here.' });
    renderHistory();
    hashTextNow();
  }
  init();
})();
