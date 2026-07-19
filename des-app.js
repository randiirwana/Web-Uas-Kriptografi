/* =========================================================================
   DES-APP.JS — lapisan UI untuk DES. Murni presentasi; algoritma dipanggil
   lewat objek global DES (des.js).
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
    outputValueHex: document.getElementById('outputValueHex'),
    outputValueBin: document.getElementById('outputValueBin'),
    copyBtn: document.getElementById('copyBtn'),
    workspace: document.getElementById('workspace'),
    roundNavList: document.getElementById('roundNavList'),
    keyExpansionSection: document.getElementById('keyExpansionSection'),
    roundsContainer: document.getElementById('roundsContainer'),
  };

  let mode = 'encrypt';

  function parseBits64(raw) {
    if (DES.isHex(raw, 16)) return DES.hexToBits(raw);
    if (DES.isBin(raw, 64)) return DES.strToBits(raw);
    return null;
  }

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
    els.plaintext.value = '0123456789ABCDEF';
    els.key.value = '133457799BBCDFF1';
    if (mode === 'encrypt') {
      els.runBtn.click();
    } else {
      els.modeButtons.find(btn => btn.dataset.mode === 'encrypt').click();
      els.plaintext.value = '0123456789ABCDEF';
      els.key.value = '133457799BBCDFF1';
      els.runBtn.click();
    }
  });

  function clearOutput() {
    els.errorMsg.textContent = '';
    els.outputRow.hidden = true;
    els.outputValueHex.textContent = '—';
    els.outputValueBin.textContent = '—';
  }

  els.copyBtn.addEventListener('click', async () => {
    const text = els.outputValueHex.textContent;
    if (!text || text === '—') return;
    try {
      await navigator.clipboard.writeText(text);
      els.copyBtn.textContent = 'Tersalin';
      els.copyBtn.classList.add('copied');
      setTimeout(() => { els.copyBtn.textContent = 'Salin'; els.copyBtn.classList.remove('copied'); }, 1500);
    } catch (e) {}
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

    const inputBits = parseBits64(rawInput);
    if (!inputBits) {
      showError('Plaintext/ciphertext harus 16 digit hex atau 64 digit biner.');
      els.plaintext.classList.add('invalid');
      return;
    }
    const keyBits = parseBits64(rawKey);
    if (!keyBits) {
      showError('Kunci harus 16 digit hex atau 64 digit biner.');
      els.key.classList.add('invalid');
      return;
    }

    let result;
    try {
      result = mode === 'encrypt' ? DES.encryptBlock(inputBits, keyBits) : DES.decryptBlock(inputBits, keyBits);
    } catch (e) {
      showError(`Perhitungan berhenti: ${e.message} Lengkapi dulu fungsi tersebut di des.js, lalu klik Submit lagi.`);
      renderPartialFailure(e);
      return;
    }

    const outBits = mode === 'encrypt' ? result.ciphertext : result.plaintext;
    els.outputLabel.textContent = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
    els.outputValueHex.textContent = DES.bitsToHex(outBits);
    els.outputValueBin.textContent = DES.bitsToStr(outBits);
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
        Isi fungsi yang bersangkutan di <code>des.js</code> sesuai pseudocode pada komentarnya, lalu jalankan lagi.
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
    wrap.style.flexDirection = 'column';
    wrap.style.alignItems = 'flex-start';
    wrap.style.gap = '14px';
    const b1 = document.createElement('div'); b1.className = 'matrix-block';
    b1.innerHTML = `<span class="matrix-caption">${beforeLabel}</span>`;
    b1.appendChild(bitStrip(beforeBits));
    const b2 = document.createElement('div'); b2.className = 'matrix-block';
    b2.innerHTML = `<span class="matrix-caption">${afterLabel}</span>`;
    b2.appendChild(bitStrip(afterBits, beforeBits.length === afterBits.length ? beforeBits : null));
    wrap.append(b1, b2);
    return wrap;
  }

  function stageBlock(name, desc, pairEl) {
    const block = document.createElement('div');
    block.className = 'stage-block';
    block.innerHTML = `<div class="stage-head"><span class="stage-name">${name}</span><span class="stage-desc">${desc}</span></div>`;
    block.appendChild(pairEl);
    return block;
  }

  function bitsToHexChunk(bits) { return DES.bitsToHex(bits); }

  // ---------------------------------------------------------------------
  // RENDER: Key schedule
  // ---------------------------------------------------------------------
  function renderKeySchedule(kx, subkeys) {
    const wrap = document.createElement('div');
    wrap.className = 'keyexp-card';
    wrap.innerHTML = `
      <div class="keyexp-head"><span class="round-badge key">KEY SCHEDULE</span><span class="keyexp-title">Generate Subkeys (K1–K16)</span></div>
      <p class="keyexp-desc">Kunci 64-bit melewati PC-1 (56 bit), dipecah C0/D0 (28-bit), digeser tiap ronde sesuai jadwal shift, lalu PC-2 menghasilkan subkey 48-bit tiap ronde.</p>
    `;

    const pc1Row = document.createElement('div');
    pc1Row.className = 'word-step';
    pc1Row.innerHTML = `<span class="w-name">PC-1(key)</span>`;
    pc1Row.appendChild(bitStrip(kx.pc1));
    wrap.appendChild(pc1Row);

    const cdWrap = document.createElement('div');
    cdWrap.className = 'perm-table-wrap';
    cdWrap.style.marginTop = '14px';
    const cdTable = document.createElement('table');
    cdTable.className = 'perm-table';
    let rowsHtml = '<tr><td>Ronde</td><td>Shift</td><td>Ci (hex)</td><td>Di (hex)</td></tr>';
    for (let i = 0; i <= 16; i++) {
      const shift = i === 0 ? '—' : DES.SHIFT_SCHEDULE[i - 1];
      rowsHtml += `<tr><td>${i}</td><td>${shift}</td><td>${bitsToHexChunk(kx.C[i])}</td><td>${bitsToHexChunk(kx.D[i])}</td></tr>`;
    }
    cdTable.innerHTML = rowsHtml;
    cdWrap.appendChild(cdTable);
    wrap.appendChild(cdWrap);

    const chipStrip = document.createElement('div');
    chipStrip.className = 'round-key-strip';
    chipStrip.style.marginTop = '16px';
    subkeys.forEach((k, i) => {
      const chip = document.createElement('div');
      chip.className = 'round-key-chip';
      chip.innerHTML = `<span class="rk-label">K${i + 1}</span>${bitsToHexChunk(k)}`;
      chipStrip.appendChild(chip);
    });
    wrap.appendChild(chipStrip);

    els.keyExpansionSection.innerHTML = '';
    const section = document.createElement('div');
    section.id = 'kx-section';
    section.appendChild(wrap);
    els.keyExpansionSection.appendChild(section);
  }

  // ---------------------------------------------------------------------
  // RENDER: nav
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
        const el = document.getElementById(id);
        if (el && el.tagName === 'DETAILS') el.open = true;
        el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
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
  // RENDER: one Feistel round card
  // ---------------------------------------------------------------------
  function renderRoundCard(idx, keyLabel, r, isFinalRound) {
    const card = document.createElement('details');
    card.className = 'round-card';
    card.id = `round-${idx}`;
    card.open = idx === 1;
    card.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">RONDE ${idx}</span>
          <div><div class="round-title">Feistel Round ${idx}</div><div class="round-sub">E → XOR ${keyLabel} → 8 S-Box → P → XOR L${isFinalRound ? ' (ronde terakhir, tanpa swap eksplisit)' : ''}</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    const body = card.querySelector('.round-body');

    body.appendChild(stageBlock('L, R saat ini', 'State sebelum diproses fungsi Feistel f(R, K)',
      bitPair(r.L, r.R, `L${idx - 1} (32-bit)`, `R${idx - 1} (32-bit)`)));
    body.appendChild(stageBlock('Expansion Permutation (E)', '32-bit → 48-bit',
      bitPair(r.beforeExpansion, r.afterExpansion, 'R sebelum', 'Setelah E')));
    body.appendChild(stageBlock(`XOR dengan ${keyLabel}`, 'XOR hasil ekspansi dengan subkey ronde ini',
      bitPair(r.beforeXorSubkey, r.afterXorSubkey, 'Sebelum', 'Sesudah XOR')));
    body.appendChild(stageBlock('S-Box Substitution', '8 kelompok 6-bit → 8 keluaran 4-bit (S1..S8)',
      bitPair(r.beforeSbox, r.afterSbox, '48 bit', '32 bit hasil S-Box')));
    body.appendChild(stageBlock('Permutasi P', 'Permutasi tetap 32-bit',
      bitPair(r.beforeP, r.afterP, 'Sebelum', 'Sesudah P')));
    body.appendChild(stageBlock(`XOR dengan L${idx - 1}`, `Hasil P di-XOR dengan L${idx - 1} → menjadi R${idx}`,
      bitPair(r.beforeXorLeft, r.afterXorLeft, 'Sebelum', `R${idx} baru`)));
    body.appendChild(stageBlock('Swap', `L${idx} = R${idx - 1}, R${idx} = hasil XOR di atas`,
      bitPair(r.L, r.newL, `L${idx - 1} (lama)`, `L${idx} = R${idx - 1}`)));

    return card;
  }

  function renderWorkspace(result, mode) {
    els.workspace.hidden = false;
    renderKeySchedule(result.trace.kx, result.trace.subkeys);

    els.roundsContainer.innerHTML = '';
    const navItems = [{ id: 'kx-section', label: 'Generate Subkeys' }];

    const initLabel = mode === 'encrypt' ? 'Plaintext' : 'Ciphertext';
    const initBits = mode === 'encrypt' ? result.trace.initial.plainBits : result.trace.initial.cipherBits;
    const initCard = document.createElement('details');
    initCard.className = 'round-card';
    initCard.id = 'round-ip';
    initCard.open = true;
    initCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">IP</span>
          <div><div class="round-title">Initial Permutation</div><div class="round-sub">Permutasi 64-bit input menggunakan tabel IP</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    initCard.querySelector('.round-body').appendChild(stageBlock('IP', `${initLabel} → IP`, bitPair(initBits, result.trace.initial.afterIP, initLabel, 'Setelah IP (L0‖R0)')));
    els.roundsContainer.appendChild(initCard);
    navItems.push({ id: 'round-ip', label: 'Initial Permutation' });

    for (let i = 0; i < 16; i++) {
      const keyLabel = mode === 'encrypt' ? `K${i + 1}` : `K${16 - i}`;
      const card = renderRoundCard(i + 1, keyLabel, result.trace.rounds[i], i === 15);
      els.roundsContainer.appendChild(card);
      navItems.push({ id: `round-${i + 1}`, label: `Ronde ${i + 1}` });
    }

    const finalLabel = mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
    const finalBits = mode === 'encrypt' ? result.trace.ciphertext : result.trace.plaintext;
    const finalCard = document.createElement('details');
    finalCard.className = 'round-card';
    finalCard.id = 'round-final';
    finalCard.open = true;
    finalCard.innerHTML = `
      <summary>
        <div class="round-card-heading">
          <span class="round-badge">FP</span>
          <div><div class="round-title">Final Permutation (IP⁻¹)</div><div class="round-sub">R16‖L16 → IP⁻¹ → hasil akhir = ${finalLabel}</div></div>
        </div>
        <svg class="chevron" viewBox="0 0 24 24" fill="none"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </summary>
      <div class="round-body"></div>`;
    finalCard.querySelector('.round-body').appendChild(stageBlock('IP⁻¹', 'Permutasi akhir', bitPair(result.trace.preFinalPermutation, finalBits, 'R16‖L16', finalLabel)));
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
