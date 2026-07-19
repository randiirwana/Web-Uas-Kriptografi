/* =========================================================================
   SDES-APP.JS — lapisan UI untuk S-DES. Murni presentasi; algoritma
   dipanggil lewat objek global SDES (sdes.js).
   ========================================================================= */

(() => {
  const els = {
    plaintext: document.getElementById('plaintextInput'),
    key: document.getElementById('keyInput'),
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
  };

  let mode = 'encrypt';

  // ---------------------------------------------------------------------
  // Render tabel referensi
  // ---------------------------------------------------------------------
  function renderListTable(el, arr) { el.textContent = arr.join('  '); }
  renderListTable(document.getElementById('tblP10'), SDES.P10);
  renderListTable(document.getElementById('tblP8'), SDES.P8);
  renderListTable(document.getElementById('tblIP'), SDES.IP);
  renderListTable(document.getElementById('tblIPInv'), SDES.IP_INV);
  renderListTable(document.getElementById('tblEP'), SDES.EP);
  renderListTable(document.getElementById('tblP4'), SDES.P4);

  function renderSboxTable(el, table) {
    el.innerHTML = '';
    table.forEach(row => {
      const tr = document.createElement('tr');
      tr.innerHTML = row.map(v => `<td>${v}</td>`).join('');
      el.appendChild(tr);
    });
  }
  renderSboxTable(document.getElementById('tblS0'), SDES.S0);
  renderSboxTable(document.getElementById('tblS1'), SDES.S1);

  // ---------------------------------------------------------------------
  // Mode switch / reset / copy
  // ---------------------------------------------------------------------
  els.modeButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      mode = btn.dataset.mode;
      els.modeButtons.forEach(b => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-checked', b === btn ? 'true' : 'false');
      });
      els.runBtnLabel.textContent = mode === 'encrypt' ? 'Submit — Jalankan Enkripsi' : 'Submit — Jalankan Dekripsi';
      clearOutput();
    });
  });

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
    els.plaintext.value = '01110010';
    els.key.value = '1010000010';
    if (mode === 'encrypt') {
      els.runBtn.click();
    } else {
      els.modeButtons.find(btn => btn.dataset.mode === 'encrypt').click();
      els.plaintext.value = '01110010';
      els.key.value = '1010000010';
      els.runBtn.click();
    }
  });

  function clearOutput() {
    els.errorMsg.textContent = '';
    els.outputRow.hidden = true;
    els.outputValueBin.textContent = '—';
    els.outputValueHex.textContent = '—';
  }

  els.copyBtn.addEventListener('click', async () => {
    const text = els.outputValueBin.textContent;
    if (!text || text === '—') return;
    try {
      await navigator.clipboard.writeText(text);
      els.copyBtn.textContent = 'Tersalin';
      els.copyBtn.classList.add('copied');
      setTimeout(() => { els.copyBtn.textContent = 'Salin'; els.copyBtn.classList.remove('copied'); }, 1500);
    } catch (e) {}
  });

  [els.plaintext].forEach(input => input.addEventListener('input', () => { input.value = input.value.replace(/[^01]/g, '').slice(0, 8); }));
  els.key.addEventListener('input', () => { els.key.value = els.key.value.replace(/[^01]/g, '').slice(0, 10); });

  // ---------------------------------------------------------------------
  // RUN
  // ---------------------------------------------------------------------
  els.runBtn.addEventListener('click', () => {
    clearOutput();
    els.plaintext.classList.remove('invalid');
    els.key.classList.remove('invalid');

    const rawInput = els.plaintext.value.trim();
    const rawKey = els.key.value.trim();

    if (!SDES.isBin(rawInput, 8)) {
      showError('Plaintext/ciphertext harus tepat 8 digit biner.');
      els.plaintext.classList.add('invalid');
      return;
    }
    if (!SDES.isBin(rawKey, 10)) {
      showError('Kunci harus tepat 10 digit biner.');
      els.key.classList.add('invalid');
      return;
    }

    const inputBits = SDES.strToBits(rawInput);
    const keyBits = SDES.strToBits(rawKey);

    let result;
    try {
      result = mode === 'encrypt' ? SDES.encryptBlock(inputBits, keyBits) : SDES.decryptBlock(inputBits, keyBits);
    } catch (e) {
      showError(`Perhitungan berhenti: ${e.message} Lengkapi dulu fungsi tersebut di sdes.js, lalu klik Submit lagi.`);
      renderPartialFailure(e);
      return;
    }

    const outBits = mode === 'encrypt' ? result.ciphertext : result.plaintext;
    els.outputLabel.textContent = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
    els.outputValueBin.textContent = SDES.bitsToStr(outBits);
    els.outputValueHex.textContent = SDES.bitsToHex(outBits);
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
        Isi fungsi yang bersangkutan di <code>sdes.js</code> sesuai pseudocode pada komentarnya, lalu jalankan lagi.
      </div>`;
  }

  function escapeHtml(str) { const d = document.createElement('div'); d.textContent = str; return d.innerHTML; }

  // ---------------------------------------------------------------------
  // RENDER: bit strip
  // ---------------------------------------------------------------------
  function bitStrip(bits, compareTo = null) {
    const wrap = document.createElement('div');
    wrap.className = 'bit-group-cells';
    bits.forEach((b, i) => {
      const cell = document.createElement('div');
      cell.className = 'bit-cell' + (compareTo && compareTo[i] !== b ? ' changed' : '');
      cell.textContent = b;
      wrap.appendChild(cell);
    });
    return wrap;
  }

  function bitPair(beforeBits, afterBits, beforeLabel, afterLabel) {
    const wrap = document.createElement('div');
    wrap.className = 'matrix-pair';
    const b1 = document.createElement('div'); b1.className = 'matrix-block';
    b1.innerHTML = `<span class="matrix-caption">${beforeLabel}</span>`;
    b1.appendChild(bitStrip(beforeBits));
    const arrow = document.createElement('span'); arrow.className = 'matrix-arrow'; arrow.textContent = '→';
    const b2 = document.createElement('div'); b2.className = 'matrix-block';
    b2.innerHTML = `<span class="matrix-caption">${afterLabel}</span>`;
    b2.appendChild(bitStrip(afterBits, beforeBits));
    wrap.append(b1, arrow, b2);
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
  // RENDER: Key Expansion
  // ---------------------------------------------------------------------
  function renderKeyExpansion(kx, K1, K2) {
    const wrap = document.createElement('div');
    wrap.className = 'keyexp-card';
    wrap.innerHTML = `
      <div class="keyexp-head"><span class="round-badge key">KEY SCHEDULE</span><span class="keyexp-title">Generate Keys (K1 &amp; K2)</span></div>
      <p class="keyexp-desc">Kunci 10-bit melewati P10, dipecah dua bagian 5-bit, digeser (LS-1/LS-2), lalu P8 untuk membentuk K1 dan K2.</p>
    `;
    const steps = document.createElement('div');
    steps.className = 'word-steps';
    const rows = [
      ['P10(key)', kx.p10],
      ['L0 / R0', kx.L0.concat(kx.R0)],
      ['L1 / R1 (LS-1)', kx.L1.concat(kx.R1)],
      ['K1 = P8(L1‖R1)', K1],
      ['L2 / R2 (LS-2 dari L1/R1)', kx.L2.concat(kx.R2)],
      ['K2 = P8(L2‖R2)', K2],
    ];
    rows.forEach(([label, bits]) => {
      const row = document.createElement('div');
      row.className = 'word-step';
      row.innerHTML = `<span class="w-name">${label}</span>`;
      row.appendChild(bitStrip(bits));
      steps.appendChild(row);
    });
    wrap.appendChild(steps);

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
      btn.addEventListener('click', () => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
      els.roundNavList.appendChild(btn);
    });
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          els.roundNavList.querySelectorAll('.round-nav-item').forEach(b => b.classList.toggle('active', b.dataset.target === entry.target.id));
        }
      });
    }, { rootMargin: '-20% 0px -70% 0px' });
    items.forEach(({ id }) => { const el = document.getElementById(id); if (el) observer.observe(el); });
  }

  // ---------------------------------------------------------------------
  // RENDER: rounds (shared for encrypt/decrypt — labels adapt via params)
  // ---------------------------------------------------------------------
  function renderRoundCard(idx, roundNum, keyLabel, badgeExtra, r, isLast) {
    const card = document.createElement('details');
    card.className = 'round-card';
    card.id = `round-${idx}`;
    card.open = true;
    card.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">${badgeExtra}</span>
          <div><div class="round-title">Round Function ${roundNum}</div><div class="round-sub">E/P → XOR ${keyLabel} → S-Box → P4 → XOR kiri${isLast ? '' : ' → Switch'}</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body = card.querySelector('.round-body');

    body.appendChild(stageBlock('L, R saat ini', 'State sebelum diproses fungsi kompleks fk',
      bitPair(r.L, r.R, 'L (4-bit)', 'R (4-bit)')));
    body.appendChild(stageBlock('Expansion Permutation (E/P)', '4-bit → 8-bit',
      bitPair(r.beforeExpansion, r.afterExpansion, 'R sebelum', 'Setelah E/P')));
    body.appendChild(stageBlock(`XOR dengan ${keyLabel}`, 'XOR hasil ekspansi dengan subkey ronde ini',
      bitPair(r.beforeXorSubkey, r.afterXorSubkey, 'Sebelum', 'Sesudah XOR')));
    body.appendChild(stageBlock('S-Box Substitution', 'S0 untuk 4 bit pertama, S1 untuk 4 bit kedua',
      bitPair(r.beforeSbox, r.afterSbox, '8 bit', '4 bit hasil S-Box')));
    body.appendChild(stageBlock('Permutasi P4', 'Permutasi tetap 4-bit',
      bitPair(r.beforeP4, r.afterP4, 'Sebelum', 'Sesudah P4')));
    body.appendChild(stageBlock('XOR dengan L', 'Hasil P4 di-XOR dengan L (4-bit kiri)',
      bitPair(r.beforeXorLeft, r.afterXorLeft, 'Sebelum', 'L baru')));

    if (!isLast) {
      const swapBlock = document.createElement('div');
      swapBlock.className = 'stage-block';
      swapBlock.innerHTML = `<div class="stage-head"><span class="stage-name">Switch (SW)</span><span class="stage-desc">Tukar posisi L baru dan R</span></div>`;
      swapBlock.appendChild(bitPair(r.afterF.L.concat(r.afterF.R), r.afterSwitch.L.concat(r.afterSwitch.R), 'Sebelum switch (L‖R)', 'Sesudah switch (L‖R)'));
      body.appendChild(swapBlock);
    }

    return card;
  }

  function renderWorkspace(result, mode) {
    els.workspace.hidden = false;
    renderKeyExpansion(result.trace.kx, result.trace.K1, result.trace.K2);

    els.roundsContainer.innerHTML = '';
    const navItems = [{ id: 'kx-section', label: 'Generate Keys' }];

    const initLabel = mode === 'encrypt' ? 'Initial Permutation' : 'Initial Permutation (ciphertext)';
    const initBits = mode === 'encrypt' ? result.trace.initial.plainBits : result.trace.initial.cipherBits;
    const initCard = document.createElement('details');
    initCard.className = 'round-card';
    initCard.id = 'round-ip';
    initCard.open = true;
    initCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">IP</span>
          <div><div class="round-title">Initial Permutation</div><div class="round-sub">Permutasi 8-bit input menggunakan tabel IP</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    initCard.querySelector('.round-body').appendChild(stageBlock('IP', 'Permutasi awal', bitPair(initBits, result.trace.initial.afterIP, 'Input', 'Setelah IP')));
    els.roundsContainer.appendChild(initCard);
    navItems.push({ id: 'round-ip', label: 'Initial Permutation' });

    const key1Label = mode === 'encrypt' ? 'K1' : 'K2';
    const key2Label = mode === 'encrypt' ? 'K2' : 'K1';

    const card1 = renderRoundCard(1, 1, key1Label, 'RONDE 1', result.trace.rounds[0], false);
    els.roundsContainer.appendChild(card1);
    navItems.push({ id: 'round-1', label: 'Round Function 1' });

    const card2 = renderRoundCard(2, 2, key2Label, 'RONDE 2 · FINAL', result.trace.rounds[1], true);
    els.roundsContainer.appendChild(card2);
    navItems.push({ id: 'round-2', label: 'Round Function 2' });

    const finalCard = document.createElement('details');
    finalCard.className = 'round-card';
    finalCard.id = 'round-final';
    finalCard.open = true;
    const finalLabel = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
    const finalBits = mode === 'encrypt' ? result.trace.ciphertext : result.trace.plaintext;
    finalCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">IP⁻¹</span>
          <div><div class="round-title">Final Permutation (IP⁻¹)</div><div class="round-sub">Hasil akhir = ${finalLabel}</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    finalCard.querySelector('.round-body').appendChild(stageBlock('IP⁻¹', 'Permutasi akhir', bitPair(result.trace.beforeFinalIP, finalBits, 'Sebelum', finalLabel)));
    els.roundsContainer.appendChild(finalCard);
    navItems.push({ id: 'round-final', label: 'Final Permutation' });

    renderRoundNav(navItems);
    applyDetailToggle();
  }

  els.detailToggle.addEventListener('change', applyDetailToggle);
  function applyDetailToggle() {
    const show = els.detailToggle.checked;
    document.querySelectorAll('.round-card').forEach(card => { card.style.display = show ? '' : 'none'; });
    els.keyExpansionSection.style.display = show ? '' : 'none';
  }
})();
