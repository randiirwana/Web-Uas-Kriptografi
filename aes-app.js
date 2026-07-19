/* =========================================================================
   APP.JS — lapisan UI / orkestrasi tampilan.
   Semua fungsi di sini murni presentasi (render tabel, navigasi, animasi,
   validasi input). Tidak ada logika kriptografi di file ini — semua
   pemanggilan algoritma AES dilakukan lewat objek global `AES` (aes.js).
   ========================================================================= */

(() => {
  const els = {
    plaintext: document.getElementById('plaintextInput'),
    key: document.getElementById('keyInput'),
    ptHint: document.getElementById('ptHint'),
    keyHint: document.getElementById('keyHint'),
    modeButtons: Array.from(document.querySelectorAll('.mode-btn')),
    runBtn: document.getElementById('runBtn'),
    runBtnLabel: document.getElementById('runBtnLabel'),
    resetBtn: document.getElementById('resetBtn'),
    exampleBtn: document.getElementById('exampleBtn'),
    detailToggle: document.getElementById('detailToggle'),
    errorMsg: document.getElementById('errorMsg'),
    outputRow: document.getElementById('outputRow'),
    outputLabel: document.getElementById('outputLabel'),
    outputValue: document.getElementById('outputValue'),
    copyBtn: document.getElementById('copyBtn'),
    workspace: document.getElementById('workspace'),
    roundNavList: document.getElementById('roundNavList'),
    keyExpansionSection: document.getElementById('keyExpansionSection'),
    roundsContainer: document.getElementById('roundsContainer'),
  };

  let mode = 'encrypt';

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
      els.runBtnLabel.textContent = mode === 'encrypt' ? 'Jalankan Enkripsi' : 'Jalankan Dekripsi';
      els.ptHint.textContent = mode === 'encrypt'
        ? 'Teks (maks 16 karakter) atau 32 digit hex'
        : 'Ciphertext dalam 32 digit hex';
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

  // ---------------------------------------------------------------------
  // Example Data
  // ---------------------------------------------------------------------
  els.exampleBtn.addEventListener('click', () => {
    els.plaintext.value = 'Kriptografi128';
    els.key.value = '000102030405060708090a0b0c0d0e0f';
    if (mode === 'encrypt') {
      els.runBtn.click();
    } else {
      els.modeButtons.find(btn => btn.dataset.mode === 'encrypt').click();
      els.plaintext.value = 'Kriptografi128';
      els.key.value = '000102030405060708090a0b0c0d0e0f';
      els.runBtn.click();
    }
  });

  function clearOutput() {
    els.errorMsg.textContent = '';
    els.outputRow.hidden = true;
    els.outputValue.textContent = '—';
  }

  // ---------------------------------------------------------------------
  // Copy button
  // ---------------------------------------------------------------------
  els.copyBtn.addEventListener('click', async () => {
    const text = els.outputValue.textContent;
    if (!text || text === '—') return;
    try {
      await navigator.clipboard.writeText(text);
      els.copyBtn.textContent = 'Tersalin';
      els.copyBtn.classList.add('copied');
      setTimeout(() => {
        els.copyBtn.textContent = 'Salin';
        els.copyBtn.classList.remove('copied');
      }, 1500);
    } catch (e) { /* clipboard unavailable — silently ignore */ }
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

    // --- Validasi input dasar (murni UI, bukan logika AES) ---
    if (!rawInput) {
      showError('Plaintext/ciphertext tidak boleh kosong.');
      els.plaintext.classList.add('invalid');
      return;
    }
    if (!AES.isHex32(rawKey)) {
      showError('Kunci harus berupa 32 digit karakter hex (16 byte).');
      els.key.classList.add('invalid');
      return;
    }
    if (mode === 'decrypt' && !AES.isHex32(rawInput)) {
      showError('Untuk dekripsi, ciphertext harus berupa 32 digit hex.');
      els.plaintext.classList.add('invalid');
      return;
    }

    let inputBytes, keyBytes;
    try {
      inputBytes = AES.inputToBytes(rawInput);
      keyBytes = AES.hexToBytes(rawKey);
    } catch (e) {
      showError(e.message);
      els.plaintext.classList.add('invalid');
      return;
    }

    // --- Panggil algoritma AES (di aes.js) ---
    let result;
    try {
      result = mode === 'encrypt'
        ? AES.encryptBlock(inputBytes, keyBytes)
        : AES.decryptBlock(inputBytes, keyBytes);
    } catch (e) {
      showError(
        `Perhitungan berhenti: ${e.message} ` +
        `Lengkapi dulu fungsi tersebut di aes.js, lalu klik ${mode === 'encrypt' ? 'Jalankan Enkripsi' : 'Jalankan Dekripsi'} lagi.`
      );
      // Tetap render workspace sejauh trace yang berhasil dikumpulkan,
      // supaya kamu bisa lihat progres round mana yang sudah benar.
      renderPartialFailure(e);
      return;
    }

    const outHex = AES.bytesToHex(mode === 'encrypt' ? result.ciphertext : result.plaintext);
    els.outputLabel.textContent = mode === 'encrypt' ? 'Ciphertext (hex)' : 'Plaintext (hex)';
    els.outputValue.textContent = outHex;
    els.outputRow.hidden = false;

    renderWorkspace(result, mode);
  });

  function showError(msg) {
    els.errorMsg.textContent = msg;
  }

  function renderPartialFailure(e) {
    els.workspace.hidden = false;
    els.roundNavList.innerHTML = '';
    els.keyExpansionSection.innerHTML = '';
    els.roundsContainer.innerHTML = `
      <div class="stub-note">
        <strong>Belum bisa ditampilkan.</strong> ${escapeHtml(e.message)}<br>
        Isi fungsi yang bersangkutan di <code>aes.js</code> sesuai pseudocode
        pada komentarnya, lalu jalankan lagi. Visualisasi round-by-round akan
        muncul begitu seluruh fungsi inti (keyExpansion, subBytes, shiftRows,
        mixColumns, addRoundKey) selesai kamu implementasikan.
      </div>`;
  }

  function escapeHtml(str) {
    const d = document.createElement('div');
    d.textContent = str;
    return d.innerHTML;
  }

  // ---------------------------------------------------------------------
  // RENDER: State matrix sebagai tabel byte-tile 4x4
  // ---------------------------------------------------------------------
  function renderStateTable(state, opts = {}) {
    const { compareTo = null, keyStyle = false } = opts;
    const table = document.createElement('table');
    table.className = 'state-table';
    for (let row = 0; row < 4; row++) {
      const tr = document.createElement('tr');
      for (let col = 0; col < 4; col++) {
        const idx = col * 4 + row; // column-major
        const td = document.createElement('td');
        const tile = document.createElement('div');
        const val = state[idx];
        const changed = compareTo && compareTo[idx] !== val;
        tile.className = 'byte-tile' + (changed ? ' changed' : '') + (keyStyle ? ' key-tile' : '');
        tile.textContent = val.toString(16).padStart(2, '0').toUpperCase();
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

  function stageBlock(name, desc, pairEl) {
    const block = document.createElement('div');
    block.className = 'stage-block';
    block.innerHTML = `<div class="stage-head"><span class="stage-name">${name}</span><span class="stage-desc">${desc}</span></div>`;
    block.appendChild(pairEl);
    return block;
  }

  // ---------------------------------------------------------------------
  // RENDER: Key Expansion section
  // ---------------------------------------------------------------------
  function renderKeyExpansion(roundKeys) {
    const wrap = document.createElement('div');
    wrap.className = 'keyexp-card';
    wrap.innerHTML = `
      <div class="keyexp-head">
        <span class="round-badge key">KEY SCHEDULE</span>
        <span class="keyexp-title">Key Expansion</span>
      </div>
      <p class="keyexp-desc">
        Kunci 128-bit diperluas menjadi 11 Round Key (RK0–RK10) melalui proses
        RotWord, SubWord, dan XOR dengan Rcon setiap 4 word.
      </p>
    `;
    const grid = document.createElement('div');
    grid.className = 'roundkey-grid';
    roundKeys.forEach((rk, i) => {
      const item = document.createElement('div');
      item.className = 'roundkey-item';
      item.id = `rk-${i}`;
      item.innerHTML = `<div class="roundkey-item-label">RK${i}</div>`;
      item.appendChild(renderStateTable(rk, { keyStyle: true }));
      grid.appendChild(item);
    });
    wrap.appendChild(grid);
    els.keyExpansionSection.innerHTML = '';
    els.keyExpansionSection.appendChild(wrap);
  }

  // ---------------------------------------------------------------------
  // RENDER: Round navigator (sidebar)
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

    // Highlight active section on scroll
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
  // RENDER: Encryption round cards
  // ---------------------------------------------------------------------
  function renderEncryptionRounds(trace) {
    const container = els.roundsContainer;
    container.innerHTML = '';
    const navItems = [{ id: 'kx-section', label: 'Key Expansion' }];

    // Initial round card
    const initCard = document.createElement('details');
    initCard.className = 'round-card';
    initCard.id = 'round-initial';
    initCard.open = true;
    initCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">INITIAL</span>
          <div><div class="round-title">Initial Round</div><div class="round-sub">State awal → AddRoundKey dengan RK0</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>
    `;
    const initBody = initCard.querySelector('.round-body');
    initBody.appendChild(stageBlock('AddRoundKey · RK0', 'XOR plaintext dengan Round Key 0',
      matrixPair(trace.initial.plainState, trace.initial.afterAddRoundKey, 'State awal', 'Setelah AddRoundKey')));
    container.appendChild(initCard);
    navItems.push({ id: 'round-initial', label: 'Initial Round' });

    trace.rounds.forEach(step => {
      const isFinal = step.isFinal;
      const card = document.createElement('details');
      card.className = 'round-card';
      card.id = `round-${step.round}`;
      card.innerHTML = `
        <summary>
          <div class="round-card-heading">
            <span class="round-badge">${isFinal ? 'FINAL · RONDE 10' : 'RONDE ' + step.round}</span>
            <div><div class="round-title">${isFinal ? 'Round 10 (Final Round)' : 'Round ' + step.round}</div>
              <div class="round-sub">${isFinal ? 'SubBytes → ShiftRows → AddRoundKey (tanpa MixColumns)' : 'SubBytes → ShiftRows → MixColumns → AddRoundKey'}</div></div>
          </div>
          <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
        </summary>
        <div class="round-body"></div>
      `;
      const body = card.querySelector('.round-body');
      body.appendChild(stageBlock('SubBytes', 'Substitusi tiap byte via S-Box',
        matrixPair(step.beforeSubBytes, step.afterSubBytes, 'Sebelum', 'Sesudah')));
      body.appendChild(stageBlock('ShiftRows', 'Pergeseran siklik tiap baris',
        matrixPair(step.beforeShiftRows, step.afterShiftRows, 'Sebelum', 'Sesudah')));
      if (!isFinal) {
        body.appendChild(stageBlock('MixColumns', 'Perkalian kolom di GF(2⁸)',
          matrixPair(step.beforeMixColumns, step.afterMixColumns, 'Sebelum', 'Sesudah')));
      }
      body.appendChild(stageBlock(`AddRoundKey · RK${step.round}`, 'XOR dengan Round Key ronde ini',
        matrixPair(step.beforeAddRoundKey, step.afterAddRoundKey, 'Sebelum', isFinal ? 'Ciphertext' : 'Sesudah')));
      container.appendChild(card);
      navItems.push({ id: `round-${step.round}`, label: isFinal ? 'Round 10 (Final)' : `Round ${step.round}` });
    });

    return navItems;
  }

  // ---------------------------------------------------------------------
  // RENDER: Decryption round cards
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
          <div><div class="round-title">Initial Step</div><div class="round-sub">Ciphertext → AddRoundKey dengan RK10</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>
    `;
    const initBody = initCard.querySelector('.round-body');
    initBody.appendChild(stageBlock('AddRoundKey · RK10', 'XOR ciphertext dengan Round Key 10',
      matrixPair(trace.initial.cipherState, trace.initial.afterAddRoundKey, 'Ciphertext', 'Setelah AddRoundKey')));
    container.appendChild(initCard);
    navItems.push({ id: 'round-initial', label: 'Initial Step' });

    trace.rounds.forEach(step => {
      const isFinal = step.isFinal;
      const card = document.createElement('details');
      card.className = 'round-card';
      card.id = `round-${step.round}`;
      card.innerHTML = `
        <summary>
          <div class="round-card-heading">
            <span class="round-badge decrypt">${isFinal ? 'FINAL · RONDE 0' : 'RONDE ' + (10 - step.round)}</span>
            <div><div class="round-title">${isFinal ? 'Final Round (Ronde 0)' : 'Ronde ' + (10 - step.round)}</div>
              <div class="round-sub">${isFinal ? 'InvShiftRows → InvSubBytes → AddRoundKey (RK0)' : 'InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns'}</div></div>
          </div>
          <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
        </summary>
        <div class="round-body"></div>
      `;
      const body = card.querySelector('.round-body');
      body.appendChild(stageBlock('InvShiftRows', 'Pergeseran siklik tiap baris (arah berlawanan)',
        matrixPair(step.beforeInvShiftRows, step.afterInvShiftRows, 'Sebelum', 'Sesudah')));
      body.appendChild(stageBlock('InvSubBytes', 'Substitusi tiap byte via Inverse S-Box',
        matrixPair(step.beforeInvSubBytes, step.afterInvSubBytes, 'Sebelum', 'Sesudah')));
      body.appendChild(stageBlock(`AddRoundKey · RK${10 - step.round}`, 'XOR dengan Round Key ronde ini',
        matrixPair(step.beforeAddRoundKey, step.afterAddRoundKey, 'Sebelum', 'Sesudah')));
      if (!isFinal) {
        body.appendChild(stageBlock('InvMixColumns', 'Perkalian kolom dengan matriks invers di GF(2⁸)',
          matrixPair(step.beforeInvMixColumns, step.afterInvMixColumns, 'Sebelum', isFinal ? 'Plaintext' : 'Sesudah')));
      }
      container.appendChild(card);
      navItems.push({ id: `round-${step.round}`, label: isFinal ? 'Final Round' : `Ronde ${10 - step.round}` });
    });

    return navItems;
  }

  // ---------------------------------------------------------------------
  // Orkestrasi render workspace
  // ---------------------------------------------------------------------
  function renderWorkspace(result, mode) {
    els.workspace.hidden = false;

    const kxWrap = document.createElement('div');
    kxWrap.id = 'kx-section';
    els.keyExpansionSection.innerHTML = '';
    els.keyExpansionSection.appendChild(kxWrap);
    renderKeyExpansion(result.roundKeys);
    els.keyExpansionSection.firstChild.id = 'kx-section';

    const navItems = mode === 'encrypt'
      ? renderEncryptionRounds(result.trace)
      : renderDecryptionRounds(result.trace);

    renderRoundNav(navItems);
    applyDetailToggle();
  }

  // ---------------------------------------------------------------------
  // Toggle tampilkan/sembunyikan detail proses
  // ---------------------------------------------------------------------
  els.detailToggle.addEventListener('change', applyDetailToggle);

  function applyDetailToggle() {
    const show = els.detailToggle.checked;
    document.querySelectorAll('.round-card').forEach((card, i) => {
      card.style.display = show ? '' : 'none';
    });
    els.keyExpansionSection.style.display = show ? '' : 'none';
  }

  // ---------------------------------------------------------------------
  // Pipeline hero: highlight current stage on hover (ambient, cosmetic)
  // ---------------------------------------------------------------------
  document.querySelectorAll('.pipe-stage').forEach(stage => {
    stage.addEventListener('mouseenter', () => stage.style.borderColor = 'var(--gold)');
    stage.addEventListener('mouseleave', () => stage.style.borderColor = '');
  });
})();
