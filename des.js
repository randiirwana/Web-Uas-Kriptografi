/* =========================================================================
   DES (DATA ENCRYPTION STANDARD) CORE MODULE
   =========================================================================
   STATUS OF THIS FILE — baca ini dulu:

   1) SUDAH diimplementasikan (tabel referensi resmi FIPS-46-3 & orkestrasi
      "pipa" saja):
        - Tabel IP, IP_INV, E, P, PC1, PC2, SHIFT_SCHEDULE, dan 8 S-Box
          (SBOXES). Semua sudah dicocokkan dengan dokumen resmi DES
          supplementary material — jangan diubah.
        - Helper konversi hex <-> bit array.
        - encryptBlock() / decryptBlock(): HANYA memanggil fungsi #3 di
          bawah dalam urutan yang benar (16 ronde Feistel), sambil mencatat
          trace untuk divisualisasikan.

   2) WAJIB kamu isi sendiri (dosen akan menanyakan ini saat presentasi):
        - generateSubkeys()
        - initialPermutation() / finalPermutation()
        - expansionPermutation()
        - sboxSubstitution()
        - pPermutation()
        - xorBits()

   REPRESENTASI DATA
   ------------------
   Semua blok data berupa ARRAY BIT (mis. "1011..." -> [1,0,1,1,...]),
   bit paling kiri = bit paling signifikan / posisi 1. Semua tabel
   permutasi menggunakan indeks BASIS-1 sesuai konvensi resmi DES —
   ingat memakai table[i]-1 saat mengambil index array JavaScript.
   ========================================================================= */

const DES = (() => {

  // ---------------------------------------------------------------------
  // 1. TABEL REFERENSI RESMI (FIPS-46-3) — sudah lengkap, jangan diubah.
  // ---------------------------------------------------------------------

  const IP = [
    58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,  59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7
  ];

  const IP_INV = [
    40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25
  ];

  const E_TABLE = [
    32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
    16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1
  ];

  const P_TABLE = [
    16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25
  ];

  const PC1 = [
    57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27, 19,11,3,60,52,44,36,
    63,55,47,39,31,23,15, 7,62,54,46,38,30,22, 14,6,61,53,45,37,29, 21,13,5,28,20,12,4
  ];

  const PC2 = [
    14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
    41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32
  ];

  const SHIFT_SCHEDULE = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];

  const SBOXES = [
    // S1
    [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
     [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
     [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
     [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
    // S2
    [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
     [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
     [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
     [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
    // S3
    [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
     [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
     [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
     [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
    // S4
    [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
     [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
     [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
     [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
    // S5
    [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
     [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
     [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
     [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
    // S6
    [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
     [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
     [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
     [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
    // S7
    [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
     [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
     [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
     [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
    // S8
    [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
     [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
     [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
     [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]]
  ];

  // ---------------------------------------------------------------------
  // 2. HELPER KONVERSI — sudah lengkap.
  // ---------------------------------------------------------------------

  function isHex(str, len) { return new RegExp(`^[0-9a-fA-F]{${len}}$`).test(str); }
  function isBin(str, len) { return new RegExp(`^[01]{${len}}$`).test(str); }

  function hexToBits(hex) {
    const bits = [];
    for (const ch of hex) {
      const v = parseInt(ch, 16);
      for (let i = 3; i >= 0; i--) bits.push((v >> i) & 1);
    }
    return bits;
  }
  function bitsToHex(bits) {
    let hex = '';
    for (let i = 0; i < bits.length; i += 4) {
      hex += parseInt(bits.slice(i, i + 4).join(''), 2).toString(16).toUpperCase();
    }
    return hex;
  }
  function strToBits(str) { return str.split('').map(Number); }
  function bitsToStr(bits) { return bits.join(''); }

  function leftCircularShift(bits, n) {
    const len = bits.length;
    const s = n % len;
    return bits.slice(s).concat(bits.slice(0, s));
  }

  // ---------------------------------------------------------------------
  // 3. FUNGSI YANG WAJIB KAMU IMPLEMENTASIKAN SENDIRI
  //    Jangan ubah nama fungsi & parameter — app.js memanggilnya persis
  //    dengan nama-nama ini.
  // ---------------------------------------------------------------------

  /**
   * GENERATE SUBKEYS (K1..K16)
   * ---------------------------
   * Pseudocode:
   *   1. pc1 = terapkan tabel PC1 terhadap 64-bit key -> hasil 56 bit.
   *   2. C0 = pc1[0..27] (28 bit kiri), D0 = pc1[28..55] (28 bit kanan).
   *   3. Untuk ronde i = 1..16:
   *        Ci = leftCircularShift(C(i-1), SHIFT_SCHEDULE[i-1])
   *        Di = leftCircularShift(D(i-1), SHIFT_SCHEDULE[i-1])
   *        Ki = terapkan tabel PC2 terhadap (Ci || Di) -> hasil 48 bit
   *   "Menerapkan tabel" berarti: untuk setiap posisi j di tabel, ambil
   *   bit ke table[j] (basis-1) dari input sebagai bit ke-j pada output.
   *
   * @param {number[]} keyBits - 64 bit kunci
   * @returns {{subkeys:number[][], trace:object}}
   *   subkeys: array 16 elemen, tiap elemen array 48 bit (K1..K16 berurutan)
   *   trace  : boleh memuat pc1, C[], D[] tiap ronde untuk ditampilkan di UI
   */
  function generateSubkeys(keyBits) {
    const pc1 = PC1.map(i => keyBits[i - 1]);
    let C_val = pc1.slice(0, 28);
    let D_val = pc1.slice(28, 56);
    
    const subkeys = [];
    const C = [C_val.slice()];
    const D = [D_val.slice()];

    for (let i = 0; i < 16; i++) {
      C_val = leftCircularShift(C_val, SHIFT_SCHEDULE[i]);
      D_val = leftCircularShift(D_val, SHIFT_SCHEDULE[i]);
      C.push(C_val.slice());
      D.push(D_val.slice());
      
      const CD = C_val.concat(D_val);
      const Ki = PC2.map(idx => CD[idx - 1]);
      subkeys.push(Ki);
    }
    return { subkeys, trace: { pc1, C, D } };
  }

  /** Initial Permutation — terapkan tabel IP terhadap 64 bit plaintext/ciphertext. */
  function initialPermutation(bits) {
    return IP.map(i => bits[i - 1]);
  }

  /** Final Permutation (IP⁻¹) — terapkan tabel IP_INV terhadap 64 bit. */
  function finalPermutation(bits) {
    return IP_INV.map(i => bits[i - 1]);
  }

  /**
   * EXPANSION PERMUTATION (E)
   * --------------------------
   * Perluas 32 bit (bagian kanan/R) menjadi 48 bit menggunakan tabel
   * E_TABLE (beberapa bit input dipakai lebih dari sekali).
   * @param {number[]} bits32
   * @returns {number[]} 48 bit hasil ekspansi
   */
  function expansionPermutation(bits32) {
    return E_TABLE.map(i => bits32[i - 1]);
  }

  /**
   * S-BOX SUBSTITUTION
   * -------------------
   * Input 48 bit dipecah menjadi 8 kelompok 6-bit. Untuk kelompok ke-k
   * (k=0..7), gunakan SBOXES[k]:
   *   - bit pertama & terakhir kelompok -> BARIS (0-3) sebagai "b0 b5"
   *   - 4 bit tengah -> KOLOM (0-15) sebagai "b1 b2 b3 b4"
   *   - hasil = SBOXES[k][baris][kolom], berupa angka 0-15, diubah
   *     menjadi 4 bit biner.
   * Gabungkan ke-8 hasil (masing-masing 4 bit) -> total output 32 bit.
   *
   * @param {number[]} bits48
   * @returns {number[]} 32 bit hasil substitusi
   */
  function sboxSubstitution(bits48) {
    const out = [];
    for (let i = 0; i < 8; i++) {
      const block = bits48.slice(i * 6, (i + 1) * 6);
      const row = (block[0] << 1) | block[5];
      const col = (block[1] << 3) | (block[2] << 2) | (block[3] << 1) | block[4];
      const val = SBOXES[i][row][col];
      out.push((val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1);
    }
    return out;
  }

  /** Permutasi P — terapkan tabel P_TABLE terhadap 32 bit hasil S-Box. */
  function pPermutation(bits32) {
    return P_TABLE.map(i => bits32[i - 1]);
  }

  /** XOR dua array bit dengan panjang sama. */
  function xorBits(a, b) {
    return a.map((bit, i) => bit ^ b[i]);
  }

  // ---------------------------------------------------------------------
  // 4. ORKESTRASI — SUDAH DIIMPLEMENTASIKAN.
  //    Hanya memanggil fungsi #3 di atas dalam urutan 16 ronde Feistel
  //    yang benar, dan mencatat trace untuk divisualisasikan oleh app.js.
  // ---------------------------------------------------------------------

  function clone(b) { return b.slice(); }

  // Fungsi Feistel f(R, subkey): expansion -> XOR -> S-Box -> P.
  // Murni wiring memanggil fungsi #3 secara berurutan.
  function feistelF(R32, subkey48, stepLog) {
    stepLog.beforeExpansion = clone(R32);
    const expanded = expansionPermutation(R32);
    stepLog.afterExpansion = clone(expanded);

    stepLog.beforeXorSubkey = clone(expanded);
    const xored = xorBits(expanded, subkey48);
    stepLog.afterXorSubkey = clone(xored);

    stepLog.beforeSbox = clone(xored);
    const sboxOut = sboxSubstitution(xored);
    stepLog.afterSbox = clone(sboxOut);

    stepLog.beforeP = clone(sboxOut);
    const pOut = pPermutation(sboxOut);
    stepLog.afterP = clone(pOut);

    return pOut; // 32 bit
  }

  function runFeistelRounds(initialBits64, subkeysInOrder) {
    const trace = { rounds: [] };
    let L = initialBits64.slice(0, 32);
    let R = initialBits64.slice(32, 64);

    for (let i = 0; i < 16; i++) {
      const stepLog = { round: i + 1 };
      stepLog.L = clone(L);
      stepLog.R = clone(R);

      const fOut = feistelF(R, subkeysInOrder[i], stepLog);
      stepLog.beforeXorLeft = clone(fOut);
      const newR = xorBits(fOut, L);
      stepLog.afterXorLeft = clone(newR);

      const newL = R; // swap: L baru = R lama
      stepLog.newL = clone(newL);
      stepLog.newR = clone(newR);

      L = newL;
      R = newR;
      trace.rounds.push(stepLog);
    }

    // Setelah ronde ke-16, TIDAK ada swap lagi — gabungkan sebagai R||L
    trace.preFinalPermutation = R.concat(L);
    return trace;
  }

  function encryptBlock(plainBits, keyBits) {
    const { subkeys, trace: kxTrace } = generateSubkeys(keyBits);
    const trace = { kx: kxTrace, subkeys, initial: {} };

    trace.initial.plainBits = clone(plainBits);
    const afterIP = initialPermutation(plainBits);
    trace.initial.afterIP = clone(afterIP);

    const roundTrace = runFeistelRounds(afterIP, subkeys);
    Object.assign(trace, roundTrace);

    const ciphertext = finalPermutation(trace.preFinalPermutation);
    trace.ciphertext = clone(ciphertext);

    return { ciphertext, trace };
  }

  function decryptBlock(cipherBits, keyBits) {
    const { subkeys, trace: kxTrace } = generateSubkeys(keyBits);
    const reversedSubkeys = subkeys.slice().reverse(); // K16..K1
    const trace = { kx: kxTrace, subkeys, initial: {} };

    trace.initial.cipherBits = clone(cipherBits);
    const afterIP = initialPermutation(cipherBits);
    trace.initial.afterIP = clone(afterIP);

    const roundTrace = runFeistelRounds(afterIP, reversedSubkeys);
    Object.assign(trace, roundTrace);

    const plaintext = finalPermutation(trace.preFinalPermutation);
    trace.plaintext = clone(plaintext);

    return { plaintext, trace };
  }

  return {
    IP, IP_INV, E_TABLE, P_TABLE, PC1, PC2, SHIFT_SCHEDULE, SBOXES,
    isHex, isBin, hexToBits, bitsToHex, strToBits, bitsToStr, leftCircularShift,
    generateSubkeys, initialPermutation, finalPermutation,
    expansionPermutation, sboxSubstitution, pPermutation, xorBits,
    encryptBlock, decryptBlock
  };
})();
