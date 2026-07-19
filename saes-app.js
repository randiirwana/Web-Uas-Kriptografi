/* =========================================================================
   APP.JS — lapisan UI / orkestrasi tampilan untuk S-AES.
   Semua fungsi di sini murni presentasi. Pemanggilan algoritma dilakukan
   lewat objek global `AES` (saes.js). Tidak ada logika kriptografi di sini.
   ========================================================================= */

(() => {
  const els = {
    plaintext: document.getElementById('plaintextInput'),
    key: document.getElementById('keyInput'),
    ptHint: document.getElementById('ptHint'),
    modeButtons: Array.from(document.querySelectorAll('.mode-btn')),
    runBtn: document.getElementById('runBtn'),
    runBtnLabel: document.getElementById('runBtnLabel'),
    resetBtn: document.getElementById('resetBtn'),
    exampleBtn: document.getElementById('exampleBtn'),
    detailToggle: document.getElementById('detailToggle'),
    errorMsg: document.getElementById('errorMsg'),
    outputRow: document.getElementById('outputRow'),
    outputLabel: document.getElementById('outputLabel'),
    outputValueBin: document.getElementById('outputValueBin'),
    outputValueHex: document.getElementById('outputValueHex'),
    copyBtn: document.getElementById('copyBtn'),
    workspace: document.getElementById('workspace'),
    roundNavList: document.getElementById('roundNavList'),
    keyExpansionSection: document.getElementById('keyExpansionSection'),
    roundsContainer: document.getElementById('roundsContainer'),
    sboxTable: document.getElementById('sboxTable'),
    invSboxTable: document.getElementById('invSboxTable'),
  };

  let mode = 'encrypt';

  // ---------------------------------------------------------------------
  // Render tabel referensi S-Box / Inverse S-Box (selalu tampil, D.3)
  // ---------------------------------------------------------------------
  function renderRefTable(el, table) {
    el.innerHTML = '';
    const headRow = document.createElement('tr');
    headRow.innerHTML = '<td>in</td>' + table.map((_, i) => `<td>${i.toString(16).toUpperCase()}</td>`).join('');
    const valRow = document.createElement('tr');
    valRow.innerHTML = '<td>out</td>' + table.map(v => `<td>${v.toString(16).toUpperCase()}</td>`).join('');
    el.append(headRow, valRow);
  }
  renderRefTable(els.sboxTable, AES.SBOX);
  renderRefTable(els.invSboxTable, AES.INV_SBOX);

  // ---------------------------------------------------------------------
  // Mode switch
  // ---------------------------------------------------------------------
  els.modeButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      mode = btn.dataset.mode;
      els.modeButtons.forEach(b => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-checked', b === btn ? 'true' : 'false');
      });
      els.runBtnLabel.textContent = mode === 'encrypt' ? 'SUBMIT — Jalankan Enkripsi' : 'SUBMIT — Jalankan Dekripsi';
      els.ptHint.textContent = mode === 'encrypt'
        ? 'Tepat 16 digit, hanya karakter 0 dan 1 (plaintext)'
        : 'Tepat 16 digit, hanya karakter 0 dan 1 (ciphertext)';
      clearOutput();
    });
  });

  // ---------------------------------------------------------------------
  // Reset
  // ---------------------------------------------------------------------
  els.resetBtn.addEventListener('click', () => {
    els.plaintext.value = '';
    els.key.value = '';
    els.plaintext.classList.remove('invalid');
    els.key.classList.remove('invalid');
    clearOutput();
    els.workspace.hidden = true;
    els.roundNavList.innerHTML = '';
    els.keyExpansionSection.innerHTML = '';
    els.roundsContainer.innerHTML = '';
  });

  els.exampleBtn.addEventListener('click', () => {
    els.plaintext.value = '0110111101101011';
    els.key.value = '1010011100111011';
    if (mode === 'encrypt') {
      els.runBtn.click();
    } else {
      els.modeButtons.find(btn => btn.dataset.mode === 'encrypt').click();
      els.plaintext.value = '0110111101101011';
      els.key.value = '1010011100111011';
      els.runBtn.click();
    }
  });

  function clearOutput() {
    els.errorMsg.textContent = '';
    els.outputRow.hidden = true;
    els.outputValueBin.textContent = '—';
    els.outputValueHex.textContent = '—';
  }

  // ---------------------------------------------------------------------
  // Copy button
  // ---------------------------------------------------------------------
  els.copyBtn.addEventListener('click', async () => {
    const text = els.outputValueBin.textContent;
    if (!text || text === '—') return;
    try {
      await navigator.clipboard.writeText(text);
      els.copyBtn.textContent = 'Tersalin';
      els.copyBtn.classList.add('copied');
      setTimeout(() => { els.copyBtn.textContent = 'Salin'; els.copyBtn.classList.remove('copied'); }, 1500);
    } catch (e) { /* clipboard unavailable */ }
  });

  // Only allow 0/1 while typing (UI convenience, not crypto logic)
  [els.plaintext, els.key].forEach(input => {
    input.addEventListener('input', () => {
      input.value = input.value.replace(/[^01]/g, '').slice(0, 16);
    });
  });

  // ---------------------------------------------------------------------
  // RUN
  // ---------------------------------------------------------------------
  els.runBtn.addEventListener('click', () => {
    clearOutput();
    els.plaintext.classList.remove('invalid');
    els.key.classList.remove('invalid');

    const rawInput = els.plaintext.value.trim();
    const rawKey = els.key.value.trim();

    if (!AES.isBin16(rawInput)) {
      showError('Plaintext/ciphertext harus tepat 16 digit biner (hanya 0 dan 1).');
      els.plaintext.classList.add('invalid');
      return;
    }
    if (!AES.isBin16(rawKey)) {
      showError('Kunci harus tepat 16 digit biner (hanya 0 dan 1).');
      els.key.classList.add('invalid');
      return;
    }

    let result;
    try {
      result = mode === 'encrypt' ? AES.encryptBlock(rawInput, rawKey) : AES.decryptBlock(rawInput, rawKey);
    } catch (e) {
      showError(
        `Perhitungan berhenti: ${e.message} ` +
        `Lengkapi dulu fungsi tersebut di saes.js, lalu klik SUBMIT lagi.`
      );
      renderPartialFailure(e);
      return;
    }

    const outNibbles = mode === 'encrypt' ? result.cipherNibbles : result.plainNibbles;
    els.outputLabel.textContent = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
    els.outputValueBin.textContent = AES.nibblesToBin(outNibbles);
    els.outputValueHex.textContent = AES.nibblesToHex(outNibbles);
    els.outputRow.hidden = false;

    renderWorkspace(result, mode);
  });

  function showError(msg) { els.errorMsg.textContent = msg; }

  function renderPartialFailure(e) {
    els.workspace.hidden = false;
    els.roundNavList.innerHTML = '';
    els.keyExpansionSection.innerHTML = '';
    els.roundsContainer.innerHTML = `
      <div class="stub-note">
        <strong>Belum bisa ditampilkan.</strong> ${escapeHtml(e.message)}<br>
        Isi fungsi yang bersangkutan di <code>saes.js</code> sesuai pseudocode
        pada komentarnya, lalu jalankan lagi. Visualisasi akan muncul begitu
        seluruh fungsi inti (keyExpansion, subNibbles, shiftRows,
        mixColumns, addRoundKey) selesai kamu implementasikan.
      </div>`;
  }

  function escapeHtml(str) {
    const d = document.createElement('div');
    d.textContent = str;
    return d.innerHTML;
  }

  // ---------------------------------------------------------------------
  // RENDER: State matrix 2x2 sebagai nibble-tile
  // ---------------------------------------------------------------------
  function renderStateTable(state, opts = {}) {
    const { compareTo = null, keyStyle = false } = opts;
    const table = document.createElement('table');
    table.className = 'state-table';
    // 2 baris, 2 kolom. index: col*2+row -> tapi kita pakai 4-elemen
    // column-major seperti didefinisikan di saes.js: [n0(r0c0), n1(r1c0), n2(r0c1), n3(r1c1)]
    for (let row = 0; row < 2; row++) {
      const tr = document.createElement('tr');
      for (let col = 0; col < 2; col++) {
        const idx = col * 2 + row;
        const td = document.createElement('td');
        const tile = document.createElement('div');
        const val = state[idx];
        const changed = compareTo && compareTo[idx] !== val;
        tile.className = 'nibble-tile' + (changed ? ' changed' : '') + (keyStyle ? ' key-tile' : '');
        tile.innerHTML = `<span class="nib-hex">${val.toString(16).toUpperCase()}</span><span class="nib-bin">${val.toString(2).padStart(4, '0')}</span>`;
        td.appendChild(tile);
        tr.appendChild(td);
      }
      table.appendChild(tr);
    }
    return table;
  }

  function matrixPair(beforeState, afterState, beforeLabel, afterLabel, keyStyle = false) {
    const wrap = document.createElement('div');
    wrap.className = 'matrix-pair';

    const beforeBlock = document.createElement('div');
    beforeBlock.className = 'matrix-block';
    beforeBlock.innerHTML = `<span class="matrix-caption">${beforeLabel}</span>`;
    beforeBlock.appendChild(renderStateTable(beforeState, { keyStyle }));

    const arrow = document.createElement('span');
    arrow.className = 'matrix-arrow';
    arrow.textContent = '→';

    const afterBlock = document.createElement('div');
    afterBlock.className = 'matrix-block';
    afterBlock.innerHTML = `<span class="matrix-caption">${afterLabel}</span>`;
    afterBlock.appendChild(renderStateTable(afterState, { compareTo: beforeState, keyStyle }));

    wrap.append(beforeBlock, arrow, afterBlock);
    return wrap;
  }

  function stageBlock(name, desc, pairEl, gfDetail = null) {
    const block = document.createElement('div');
    block.className = 'stage-block';
    block.innerHTML = `<div class="stage-head"><span class="stage-name">${name}</span><span class="stage-desc">${desc}</span></div>`;
    block.appendChild(pairEl);
    if (gfDetail && gfDetail.length) {
      const gf = document.createElement('div');
      gf.className = 'gf-detail';
      gf.innerHTML = '<div class="gf-detail-title">Rincian perhitungan GF(2⁴)</div>' +
        gfDetail.map(line => `<div>${escapeHtml(line)}</div>`).join('');
      block.appendChild(gf);
    }
    return block;
  }

  // ---------------------------------------------------------------------
  // RENDER: Key Expansion section
  // ---------------------------------------------------------------------
  function renderKeyExpansion(kx) {
    const wrap = document.createElement('div');
    wrap.className = 'keyexp-card';
    wrap.innerHTML = `
      <div class="keyexp-head">
        <span class="round-badge key">KEY SCHEDULE</span>
        <span class="keyexp-title">Key Expansion</span>
      </div>
      <p class="keyexp-desc">
        Kunci 16-bit diperluas menjadi w0..w5 melalui RotWord, SubWord, dan
        XOR dengan RCON, lalu digabung menjadi tiga subkunci K0, K1, K2.
      </p>
    `;
    const steps = document.createElement('div');
    steps.className = 'word-steps';
    const labels = ['w0', 'w1', 'w2', 'w3', 'w4', 'w5'];
    kx.w.forEach((val, i) => {
      const row = document.createElement('div');
      row.className = 'word-step';
      row.innerHTML = `<span class="w-name">${labels[i]}</span><span class="w-eq">=</span><span class="w-val">${val.toString(2).padStart(8, '0')}</span><span class="w-eq">(0x${val.toString(16).padStart(2, '0').toUpperCase()})</span>`;
      steps.appendChild(row);
    });
    wrap.appendChild(steps);

    const grid = document.createElement('div');
    grid.className = 'roundkey-grid';
    [['K0', kx.K0], ['K1', kx.K1], ['K2', kx.K2]].forEach(([label, rk]) => {
      const item = document.createElement('div');
      item.className = 'roundkey-item';
      item.innerHTML = `<div class="roundkey-item-label">${label}</div>`;
      item.appendChild(renderStateTable(rk, { keyStyle: true }));
      grid.appendChild(item);
    });
    wrap.appendChild(grid);

    els.keyExpansionSection.innerHTML = '';
    const section = document.createElement('div');
    section.id = 'kx-section';
    section.appendChild(wrap);
    els.keyExpansionSection.appendChild(section);
  }

  // ---------------------------------------------------------------------
  // RENDER: Round navigator
  // ---------------------------------------------------------------------
  function renderRoundNav(items) {
    els.roundNavList.innerHTML = '';
    items.forEach(({ id, label }) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'round-nav-item';
      btn.dataset.target = id;
      btn.innerHTML = `<span class="dot"></span>${label}`;
      btn.addEventListener('click', () => {
        document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
      els.roundNavList.appendChild(btn);
    });

    const observer = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          const id = entry.target.id;
          els.roundNavList.querySelectorAll('.round-nav-item').forEach(b => {
            b.classList.toggle('active', b.dataset.target === id);
          });
        }
      });
    }, { rootMargin: '-20% 0px -70% 0px' });

    items.forEach(({ id }) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
  }

  // ---------------------------------------------------------------------
  // RENDER: Encryption rounds
  // ---------------------------------------------------------------------
  function renderEncryptionRounds(trace) {
    const container = els.roundsContainer;
    container.innerHTML = '';
    const navItems = [{ id: 'kx-section', label: 'Key Expansion' }];

    const initCard = document.createElement('details');
    initCard.className = 'round-card';
    initCard.id = 'round-initial';
    initCard.open = true;
    initCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">INITIAL</span>
          <div><div class="round-title">Initial AddRoundKey</div><div class="round-sub">State awal → AddRoundKey dengan K0</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    initCard.querySelector('.round-body').appendChild(
      stageBlock('AddRoundKey · K0', 'XOR plaintext dengan subkunci K0',
        matrixPair(trace.initial.plainState, trace.initial.afterAddRoundKey, 'State awal', 'Setelah AddRoundKey')));
    container.appendChild(initCard);
    navItems.push({ id: 'round-initial', label: 'Initial AddRoundKey' });

    const [r1, r2] = trace.rounds;

    const card1 = document.createElement('details');
    card1.className = 'round-card';
    card1.id = 'round-1';
    card1.open = true;
    card1.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">RONDE 1</span>
          <div><div class="round-title">Round 1</div><div class="round-sub">SubNibbles → ShiftRows → MixColumns → AddRoundKey</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body1 = card1.querySelector('.round-body');
    body1.appendChild(stageBlock('SubNibbles', 'Substitusi tiap nibble via S-Box', matrixPair(r1.beforeSubNibbles, r1.afterSubNibbles, 'Sebelum', 'Sesudah')));
    body1.appendChild(stageBlock('ShiftRows', 'Tukar posisi nibble baris kedua', matrixPair(r1.beforeShiftRows, r1.afterShiftRows, 'Sebelum', 'Sesudah')));
    body1.appendChild(stageBlock('MixColumns', 'Perkalian tiap kolom di GF(2⁴)', matrixPair(r1.beforeMixColumns, r1.afterMixColumns, 'Sebelum', 'Sesudah'), r1.gfDetail));
    body1.appendChild(stageBlock('AddRoundKey · K1', 'XOR dengan subkunci K1', matrixPair(r1.beforeAddRoundKey, r1.afterAddRoundKey, 'Sebelum', 'Sesudah')));
    container.appendChild(card1);
    navItems.push({ id: 'round-1', label: 'Round 1' });

    const card2 = document.createElement('details');
    card2.className = 'round-card';
    card2.id = 'round-2';
    card2.open = true;
    card2.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">FINAL · RONDE 2</span>
          <div><div class="round-title">Round 2 (Final Round)</div><div class="round-sub">SubNibbles → ShiftRows → AddRoundKey (tanpa MixColumns)</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body2 = card2.querySelector('.round-body');
    body2.appendChild(stageBlock('SubNibbles', 'Substitusi tiap nibble via S-Box', matrixPair(r2.beforeSubNibbles, r2.afterSubNibbles, 'Sebelum', 'Sesudah')));
    body2.appendChild(stageBlock('ShiftRows', 'Tukar posisi nibble baris kedua', matrixPair(r2.beforeShiftRows, r2.afterShiftRows, 'Sebelum', 'Sesudah')));
    body2.appendChild(stageBlock('AddRoundKey · K2', 'XOR dengan subkunci K2 — hasil akhir = Ciphertext', matrixPair(r2.beforeAddRoundKey, r2.afterAddRoundKey, 'Sebelum', 'Ciphertext')));
    container.appendChild(card2);
    navItems.push({ id: 'round-2', label: 'Round 2 (Final)' });

    return navItems;
  }

  // ---------------------------------------------------------------------
  // RENDER: Decryption rounds
  // ---------------------------------------------------------------------
  function renderDecryptionRounds(trace) {
    const container = els.roundsContainer;
    container.innerHTML = '';
    const navItems = [{ id: 'kx-section', label: 'Key Expansion' }];

    const initCard = document.createElement('details');
    initCard.className = 'round-card';
    initCard.id = 'round-initial';
    initCard.open = true;
    initCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge decrypt">INITIAL</span>
          <div><div class="round-title">Initial AddRoundKey</div><div class="round-sub">Ciphertext → AddRoundKey dengan K2</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    initCard.querySelector('.round-body').appendChild(
      stageBlock('AddRoundKey · K2', 'XOR ciphertext dengan subkunci K2',
        matrixPair(trace.initial.cipherState, trace.initial.afterAddRoundKey, 'Ciphertext', 'Setelah AddRoundKey')));
    container.appendChild(initCard);
    navItems.push({ id: 'round-initial', label: 'Initial AddRoundKey' });

    const [r1, r2] = trace.rounds;

    const card1 = document.createElement('details');
    card1.className = 'round-card';
    card1.id = 'round-1';
    card1.open = true;
    card1.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge decrypt">INVERSE RONDE 1</span>
          <div><div class="round-title">Inverse Round 1</div><div class="round-sub">InvShiftRows → InvSubNibbles → AddRoundKey → InvMixColumns</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body1 = card1.querySelector('.round-body');
    body1.appendChild(stageBlock('InvShiftRows', 'Tukar kembali posisi nibble baris kedua', matrixPair(r1.beforeInvShiftRows, r1.afterInvShiftRows, 'Sebelum', 'Sesudah')));
    body1.appendChild(stageBlock('InvSubNibbles', 'Substitusi tiap nibble via Inverse S-Box', matrixPair(r1.beforeInvSubNibbles, r1.afterInvSubNibbles, 'Sebelum', 'Sesudah')));
    body1.appendChild(stageBlock('AddRoundKey · K1', 'XOR dengan subkunci K1', matrixPair(r1.beforeAddRoundKey, r1.afterAddRoundKey, 'Sebelum', 'Sesudah')));
    body1.appendChild(stageBlock('InvMixColumns', 'Perkalian dengan matriks invers di GF(2⁴)', matrixPair(r1.beforeInvMixColumns, r1.afterInvMixColumns, 'Sebelum', 'Sesudah'), r1.gfDetail));
    container.appendChild(card1);
    navItems.push({ id: 'round-1', label: 'Inverse Round 1' });

    const card2 = document.createElement('details');
    card2.className = 'round-card';
    card2.id = 'round-2';
    card2.open = true;
    card2.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge decrypt">FINAL · INVERSE RONDE 2</span>
          <div><div class="round-title">Inverse Round 2 (Final)</div><div class="round-sub">InvShiftRows → InvSubNibbles → AddRoundKey (K0)</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body2 = card2.querySelector('.round-body');
    body2.appendChild(stageBlock('InvShiftRows', 'Tukar kembali posisi nibble baris kedua', matrixPair(r2.beforeInvShiftRows, r2.afterInvShiftRows, 'Sebelum', 'Sesudah')));
    body2.appendChild(stageBlock('InvSubNibbles', 'Substitusi tiap nibble via Inverse S-Box', matrixPair(r2.beforeInvSubNibbles, r2.afterInvSubNibbles, 'Sebelum', 'Sesudah')));
    body2.appendChild(stageBlock('AddRoundKey · K0', 'XOR dengan subkunci K0 — hasil akhir = Plaintext', matrixPair(r2.beforeAddRoundKey, r2.afterAddRoundKey, 'Sebelum', 'Plaintext')));
    container.appendChild(card2);
    navItems.push({ id: 'round-2', label: 'Inverse Round 2 (Final)' });

    return navItems;
  }

  // ---------------------------------------------------------------------
  // Orkestrasi render workspace
  // ---------------------------------------------------------------------
  function renderWorkspace(result, mode) {
    els.workspace.hidden = false;
    renderKeyExpansion(result.trace.kx);
    const navItems = mode === 'encrypt' ? renderEncryptionRounds(result.trace) : renderDecryptionRounds(result.trace);
    renderRoundNav(navItems);
    applyDetailToggle();
  }

  // ---------------------------------------------------------------------
  // Toggle detail proses
  // ---------------------------------------------------------------------
  els.detailToggle.addEventListener('change', applyDetailToggle);
  function applyDetailToggle() {
    const show = els.detailToggle.checked;
    document.querySelectorAll('.round-card').forEach(card => { card.style.display = show ? '' : 'none'; });
    els.keyExpansionSection.style.display = show ? '' : 'none';
  }
})();
