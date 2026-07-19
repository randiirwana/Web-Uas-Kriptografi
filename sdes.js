/* =========================================================================
   S-DES (SIMPLIFIED DES) CORE MODULE
   =========================================================================
   STATUS OF THIS FILE — baca ini dulu:

   1) SUDAH diimplementasikan (data referensi & orkestrasi/pipa saja):
        - Tabel P10, P8, IP, IP-1, EP, P4, S0, S1, jadwal shift (standar
          S-DES, sama seperti pada buku Stallings — bukan rancanganmu
          sendiri, jadi wajar disediakan sebagai referensi).
        - Helper konversi string biner <-> array bit.
        - encryptBlock() / decryptBlock(): HANYA memanggil fungsi #3 di
          bawah dalam urutan yang benar, sambil mencatat trace untuk
          divisualisasikan.

   2) WAJIB kamu isi sendiri (dosen akan menanyakan ini saat presentasi):
        - generateKeys()
        - initialPermutation() / inverseInitialPermutation()
        - expansionPermutation()
        - sboxSubstitution()
        - pPermutation()
        - xorBits()

   REPRESENTASI DATA
   ------------------
   Semua blok data direpresentasikan sebagai ARRAY BIT (bukan string),
   mis. "1011" -> [1,0,1,1], dengan bit paling kiri = bit paling signifikan
   sesuai urutan pada soal. Semua tabel permutasi (P10, P8, IP, dst.)
   menggunakan indeks basis-1 (bit pertama = posisi 1), SESUAI konvensi
   S-DES standar — jadi saat memakai tabel, ingat untuk mengambil
   table[i] - 1 sebagai index array (karena array JavaScript basis-0).
   ========================================================================= */

const SDES = (() => {

  // ---------------------------------------------------------------------
  // 1. TABEL REFERENSI (standar S-DES) — sudah lengkap, jangan diubah.
  // ---------------------------------------------------------------------

  const P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6];
  const P8  = [6, 3, 7, 4, 8, 5, 10, 9];
  const IP  = [2, 6, 3, 1, 4, 8, 5, 7];
  const IP_INV = [4, 1, 3, 5, 7, 2, 8, 6];
  const EP  = [4, 1, 2, 3, 2, 3, 4, 1];
  const P4  = [2, 4, 3, 1];

  const S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
  ];
  const S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
  ];

  // ---------------------------------------------------------------------
  // 2. HELPER KONVERSI — sudah lengkap.
  // ---------------------------------------------------------------------

  function isBin(str, len) { return new RegExp(`^[01]{${len}}$`).test(str); }
  function strToBits(str) { return str.split('').map(Number); }
  function bitsToStr(bits) { return bits.join(''); }
  function bitsToHex(bits) {
    let hex = '';
    for (let i = 0; i < bits.length; i += 4) {
      hex += parseInt(bits.slice(i, i + 4).join(''), 2).toString(16).toUpperCase();
    }
    return hex;
  }

  // Left circular shift sebuah array bit sejauh n posisi (helper generik,
  // bukan bagian dari "algoritma" S-DES itu sendiri — sama seperti helper
  // konversi lain di atas).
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
   * GENERATE KEYS (K1 & K2)
   * ------------------------
   * Pseudocode:
   *   1. p10 = terapkan tabel P10 terhadap 10-bit key.
   *   2. Pecah p10 menjadi dua bagian 5-bit: L0 (bit 1-5), R0 (bit 6-10).
   *   3. L1 = leftCircularShift(L0, 1), R1 = leftCircularShift(R0, 1).
   *   4. gabungan1 = L1 || R1 (10 bit)
   *      K1 = terapkan tabel P8 terhadap gabungan1.
   *   5. L2 = leftCircularShift(L1, 2), R2 = leftCircularShift(R1, 2).
   *      (pergeseran dilakukan dari hasil L1/R1, BUKAN dari L0/R0 lagi)
   *   6. gabungan2 = L2 || R2 (10 bit)
   *      K2 = terapkan tabel P8 terhadap gabungan2.
   *
   * "Menerapkan tabel P10/P8" berarti: untuk setiap posisi i pada tabel,
   * ambil bit ke table[i] (basis-1) dari input, jadikan bit ke-i pada
   * output.
   *
   * @param {number[]} keyBits - 10 bit kunci
   * @returns {{K1:number[], K2:number[], trace:object}}
   *   K1, K2 masing-masing 8 bit. trace boleh memuat p10, L0,R0,L1,R1,L2,R2
   *   untuk ditampilkan di UI (opsional tapi disarankan).
   */
  function generateKeys(keyBits) {
    const p10 = P10.map(i => keyBits[i - 1]);
    let L0 = p10.slice(0, 5);
    let R0 = p10.slice(5, 10);
    
    let L1 = leftCircularShift(L0, 1);
    let R1 = leftCircularShift(R0, 1);
    const ls1 = L1.concat(R1);
    const K1 = P8.map(i => ls1[i - 1]);
    
    let L2 = leftCircularShift(L1, 2);
    let R2 = leftCircularShift(R1, 2);
    const ls2 = L2.concat(R2);
    const K2 = P8.map(i => ls2[i - 1]);
    
    const trace = { p10: p10.slice(), L0, R0, L1, R1, L2, R2 };
    return { K1, K2, trace };
  }

  /**
   * INITIAL PERMUTATION
   * --------------------
   * Terapkan tabel IP terhadap 8 bit input (lihat cara menerapkan tabel
   * permutasi pada penjelasan generateKeys() di atas).
   * @param {number[]} bits - 8 bit
   * @returns {number[]} 8 bit setelah permutasi
   */
  function initialPermutation(bits) {
    return IP.map(i => bits[i - 1]);
  }

  /** Inverse Initial Permutation — gunakan tabel IP_INV, cara sama. */
  function inverseInitialPermutation(bits) {
    return IP_INV.map(i => bits[i - 1]);
  }

  /**
   * EXPANSION PERMUTATION (E/P)
   * ----------------------------
   * Mengubah 4 bit (setengah kanan state) menjadi 8 bit menggunakan
   * tabel EP (beberapa bit input dipakai lebih dari sekali).
   * @param {number[]} bits4 - 4 bit
   * @returns {number[]} 8 bit hasil ekspansi
   */
  function expansionPermutation(bits4) {
    return EP.map(i => bits4[i - 1]);
  }

  /**
   * S-BOX SUBSTITUTION
   * -------------------
   * Input 8 bit dipecah menjadi dua kelompok 4-bit. Untuk tiap kelompok:
   *   - bit pertama & terakhir (mis. b0,b3) -> menentukan BARIS (0-3)
   *     sebagai bilangan biner 2-bit "b0 b3"
   *   - dua bit tengah (b1,b2) -> menentukan KOLOM (0-3) sebagai "b1 b2"
   *   - hasil = S0[baris][kolom] untuk kelompok pertama (memakai tabel S0),
   *             S1[baris][kolom] untuk kelompok kedua (memakai tabel S1)
   *   - setiap hasil (0-3) diubah menjadi 2 bit biner, lalu digabung
   *     -> total output 4 bit.
   *
   * @param {number[]} bits8 - 8 bit (hasil XOR EP(R) dengan subkey)
   * @returns {number[]} 4 bit hasil substitusi
   */
  function sboxSubstitution(bits8) {
    const left4 = bits8.slice(0, 4);
    const right4 = bits8.slice(4, 8);

    const row0 = (left4[0] << 1) | left4[3];
    const col0 = (left4[1] << 1) | left4[2];
    const val0 = S0[row0][col0];

    const row1 = (right4[0] << 1) | right4[3];
    const col1 = (right4[1] << 1) | right4[2];
    const val1 = S1[row1][col1];

    return [(val0 >> 1) & 1, val0 & 1, (val1 >> 1) & 1, val1 & 1];
  }

  /**
   * P4 PERMUTATION
   * ---------------
   * Terapkan tabel P4 terhadap 4 bit hasil S-Box.
   * @param {number[]} bits4
   * @returns {number[]} 4 bit setelah permutasi P4
   */
  function pPermutation(bits4) {
    return P4.map(i => bits4[i - 1]);
  }

  /**
   * XOR dua array bit dengan panjang sama.
   * @param {number[]} a
   * @param {number[]} b
   * @returns {number[]}
   */
  function xorBits(a, b) {
    return a.map((bit, i) => bit ^ b[i]);
  }

  // ---------------------------------------------------------------------
  // 4. ORKESTRASI — SUDAH DIIMPLEMENTASIKAN.
  //    Hanya memanggil fungsi #3 di atas dalam urutan yang benar dan
  //    mencatat trace untuk divisualisasikan oleh app.js.
  // ---------------------------------------------------------------------

  function clone(b) { return b.slice(); }

  // fk(): fungsi kompleks S-DES — expansion, XOR subkey, S-box, P4, lalu
  // XOR dengan setengah kiri. Ini murni memanggil fungsi #3 secara
  // berurutan (wiring), bukan logika baru.
  function fk(L4, R4, subkey8, stepLog) {
    stepLog.beforeExpansion = clone(R4);
    const expanded = expansionPermutation(R4);
    stepLog.afterExpansion = clone(expanded);

    stepLog.beforeXorSubkey = clone(expanded);
    const xored = xorBits(expanded, subkey8);
    stepLog.afterXorSubkey = clone(xored);

    stepLog.beforeSbox = clone(xored);
    const sboxOut = sboxSubstitution(xored);
    stepLog.afterSbox = clone(sboxOut);

    stepLog.beforeP4 = clone(sboxOut);
    const pOut = pPermutation(sboxOut);
    stepLog.afterP4 = clone(pOut);

    stepLog.beforeXorLeft = clone(pOut);
    const newLeft = xorBits(pOut, L4);
    stepLog.afterXorLeft = clone(newLeft);

    return newLeft; // 4 bit baru untuk menggantikan L
  }

  function encryptBlock(plainBits, keyBits) {
    const { K1, K2, trace: kxTrace } = generateKeys(keyBits);
    const trace = { kx: kxTrace, K1, K2, initial: {}, rounds: [] };

    trace.initial.plainBits = clone(plainBits);
    let state = initialPermutation(plainBits);
    trace.initial.afterIP = clone(state);

    let L = state.slice(0, 4), R = state.slice(4, 8);

    // Round 1 (pakai K1)
    const r1 = {};
    r1.L = clone(L); r1.R = clone(R);
    const newL1 = fk(L, R, K1, r1);
    r1.afterF = { L: clone(newL1), R: clone(R) };
    // Switch (SW): tukar posisi
    L = clone(R); R = clone(newL1);
    r1.afterSwitch = { L: clone(L), R: clone(R) };
    trace.rounds.push(r1);

    // Round 2 (pakai K2, tanpa switch setelahnya)
    const r2 = {};
    r2.L = clone(L); r2.R = clone(R);
    const newL2 = fk(L, R, K2, r2);
    r2.afterF = { L: clone(newL2), R: clone(R) };
    trace.rounds.push(r2);

    const combined = newL2.concat(R);
    trace.beforeFinalIP = clone(combined);
    const ciphertext = inverseInitialPermutation(combined);
    trace.ciphertext = clone(ciphertext);

    return { ciphertext, trace };
  }

  function decryptBlock(cipherBits, keyBits) {
    const { K1, K2, trace: kxTrace } = generateKeys(keyBits);
    const trace = { kx: kxTrace, K1, K2, initial: {}, rounds: [] };

    trace.initial.cipherBits = clone(cipherBits);
    let state = initialPermutation(cipherBits);
    trace.initial.afterIP = clone(state);

    let L = state.slice(0, 4), R = state.slice(4, 8);

    // Round 1 dekripsi (pakai K2)
    const r1 = {};
    r1.L = clone(L); r1.R = clone(R);
    const newL1 = fk(L, R, K2, r1);
    r1.afterF = { L: clone(newL1), R: clone(R) };
    L = clone(R); R = clone(newL1);
    r1.afterSwitch = { L: clone(L), R: clone(R) };
    trace.rounds.push(r1);

    // Round 2 dekripsi (pakai K1, tanpa switch)
    const r2 = {};
    r2.L = clone(L); r2.R = clone(R);
    const newL2 = fk(L, R, K1, r2);
    r2.afterF = { L: clone(newL2), R: clone(R) };
    trace.rounds.push(r2);

    const combined = newL2.concat(R);
    trace.beforeFinalIP = clone(combined);
    const plaintext = inverseInitialPermutation(combined);
    trace.plaintext = clone(plaintext);

    return { plaintext, trace };
  }

  return {
    P10, P8, IP, IP_INV, EP, P4, S0, S1,
    isBin, strToBits, bitsToStr, bitsToHex, leftCircularShift,
    generateKeys, initialPermutation, inverseInitialPermutation,
    expansionPermutation, sboxSubstitution, pPermutation, xorBits,
    encryptBlock, decryptBlock
  };
})();
