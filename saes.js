/* =========================================================================
   S-AES (SIMPLIFIED AES) CORE MODULE
   =========================================================================
   STATUS OF THIS FILE — baca ini dulu:

   1) SUDAH diimplementasikan (murni data referensi & "pipa" orkestrasi,
      bukan logika kriptografi yang wajib kamu kerjakan sendiri):
        - SBOX, INV_SBOX, RCON1, RCON2 (tabel standar S-AES).
        - Helper konversi biner <-> nibble <-> hex.
        - encryptBlock() / decryptBlock(): HANYA memanggil fungsi-fungsi
          di bagian #3 dalam urutan yang benar sesuai spesifikasi tugas,
          sambil mencatat setiap State ke "trace" untuk divisualisasikan.

   2) WAJIB kamu isi sendiri (dosen akan menanyakan ini saat presentasi):
        - keyExpansion()
        - subNibbles() / invSubNibbles()
        - shiftRows() / invShiftRows()
        - gfMultiply4() lalu mixColumns() / invMixColumns()
        - addRoundKey()

   REPRESENTASI STATE
   ------------------
   State S-AES adalah matriks 2x2 nibble (4 bit per sel). Plaintext 16-bit
   dipecah menjadi 4 nibble n0 n1 n2 n3 (dari bit paling kiri/MSB ke kanan),
   lalu disusun ke state SESUAI SPESIFIKASI TUGAS:
        state = [ n0  n2 ]
                [ n1  n3 ]
   Dalam kode ini, state direpresentasikan sebagai array 1D 4 nibble
   [s0, s1, s2, s3] dengan pemetaan KOLOM (column-major), sama seperti AES:
        index 0 -> baris0 kolom0 (n0)
        index 1 -> baris1 kolom0 (n1)
        index 2 -> baris0 kolom1 (n2)
        index 3 -> baris1 kolom1 (n3)
   Setiap nibble bernilai 0-15 (4 bit).

   Kunci 16-bit dipecah menjadi w0 (byte pertama, bit 0-7) dan w1 (byte
   kedua, bit 8-15). Setiap word 8-bit direpresentasikan sebagai 2 nibble:
   w = (nibbleTinggi << 4) | nibbleRendah.
   ========================================================================= */

const AES = (() => {

  // ---------------------------------------------------------------------
  // 1. TABEL REFERENSI — sudah lengkap, jangan diubah.
  // ---------------------------------------------------------------------

  const SBOX = [0x9, 0x4, 0xA, 0xB, 0xD, 0x1, 0x8, 0x5, 0x6, 0x2, 0x0, 0x3, 0xC, 0xE, 0xF, 0x7];

  const INV_SBOX = new Array(16);
  for (let i = 0; i < 16; i++) INV_SBOX[SBOX[i]] = i;

  const RCON1 = 0x80; // 1000 0000
  const RCON2 = 0x30; // 0011 0000

  // Optional: fungsi bantu untuk mencatat rincian perhitungan GF(2^4) agar
  // bisa ditampilkan di UI (mendukung requirement D.2c: "tampilkan detail
  // perhitungan perkalian GF untuk setiap elemen"). Panggil AES.logGf(...)
  // di dalam mixColumns()/invMixColumns() versimu jika ingin rincian itu
  // muncul di bawah tabel State pada tahap MixColumns. Bersifat opsional —
  // aplikasi tetap berjalan tanpa ini.
  let gfLog = [];
  function logGf(line) { gfLog.push(line); }
  function drainGfLog() { const l = gfLog; gfLog = []; return l; }

  // ---------------------------------------------------------------------
  // 2. HELPER KONVERSI — sudah lengkap.
  // ---------------------------------------------------------------------

  function isBin16(str) { return /^[01]{16}$/.test(str); }

  function binToNibbles(bin16) {
    // Mengembalikan [n0, n1, n2, n3] dari string biner 16-bit
    const n = [];
    for (let i = 0; i < 4; i++) n.push(parseInt(bin16.substr(i * 4, 4), 2));
    return n;
  }

  function nibblesToBin(nibbles) {
    return nibbles.map(n => n.toString(2).padStart(4, '0')).join('');
  }

  function nibblesToHex(nibbles) {
    return nibbles.map(n => n.toString(16).toUpperCase()).join('');
  }

  function nibblesToState(n) {
    // n = [n0,n1,n2,n3] -> state column-major [n0,n1,n2,n3] (mapping sama)
    return [n[0], n[1], n[2], n[3]];
  }

  function stateToNibbles(state) { return state.slice(); }

  function binToWordBytes(bin16) {
    // w0 = 8 bit pertama, w1 = 8 bit kedua, masing-masing sebagai integer 0-255
    return [parseInt(bin16.substr(0, 8), 2), parseInt(bin16.substr(8, 8), 2)];
  }

  function byteToNibbles(byte) { return [(byte >> 4) & 0xF, byte & 0xF]; }
  function nibblesToByte(hi, lo) { return ((hi & 0xF) << 4) | (lo & 0xF); }

  // ---------------------------------------------------------------------
  // 3. FUNGSI YANG WAJIB KAMU IMPLEMENTASIKAN SENDIRI
  //    Jangan ubah nama fungsi & parameter — app.js memanggilnya persis
  //    dengan nama-nama ini.
  // ---------------------------------------------------------------------

  /**
   * KEY EXPANSION
   * -------------
   * Pseudocode (sesuai spesifikasi tugas):
   *   w0, w1 = 8 bit pertama & kedua dari kunci 16-bit
   *   w2 = w0 XOR SubWord(RotWord(w1)) XOR RCON1
   *   w3 = w2 XOR w1
   *   w4 = w2 XOR SubWord(RotWord(w3)) XOR RCON2
   *   w5 = w4 XOR w3
   *   K0 = w0 || w1   (gabungan 16 bit)
   *   K1 = w2 || w3
   *   K2 = w4 || w5
   * dengan:
   *   RotWord(w) : tukar posisi nibble tinggi & nibble rendah dari byte w
   *                (mis. w = 1011 0010 -> RotWord(w) = 0010 1011)
   *   SubWord(w) : substitusi masing-masing nibble w memakai SBOX
   *
   * @param {number} w0 - byte pertama kunci (0-255)
   * @param {number} w1 - byte kedua kunci (0-255)
   * @returns {{w:number[], K0:number[], K1:number[], K2:number[]}}
   *   w  : array [w0,w1,w2,w3,w4,w5] (masing-masing byte 0-255), untuk
   *        ditampilkan sebagai rincian perhitungan.
   *   K0/K1/K2 : masing-masing berupa STATE 4-nibble (array 4 elemen,
   *        column-major, sama seperti representasi state di atas) siap
   *        dipakai langsung oleh addRoundKey().
   */
  function keyExpansion(w0, w1) {
    const w = [w0, w1];
    const rotNib = (byte) => ((byte & 0x0F) << 4) | (byte >> 4);
    const subByte = (byte) => (SBOX[byte >> 4] << 4) | SBOX[byte & 0x0F];
    
    w[2] = w[0] ^ 0x80 ^ subByte(rotNib(w[1]));
    w[3] = w[2] ^ w[1];
    
    w[4] = w[2] ^ 0x30 ^ subByte(rotNib(w[3]));
    w[5] = w[4] ^ w[3];
    
    const K0 = [w[0] >> 4, w[0] & 0x0F, w[1] >> 4, w[1] & 0x0F];
    const K1 = [w[2] >> 4, w[2] & 0x0F, w[3] >> 4, w[3] & 0x0F];
    const K2 = [w[4] >> 4, w[4] & 0x0F, w[5] >> 4, w[5] & 0x0F];
    
    return { w, K0, K1, K2 };
  }

  /**
   * SUBNIBBLES
   * ----------
   * Substitusi setiap nibble pada state menggunakan SBOX.
   * @param {number[]} state - 4 nibble (column-major)
   * @returns {number[]} state baru setelah substitusi
   */
  function subNibbles(state) {
    return state.map(n => SBOX[n]);
  }

  /** InvSubNibbles — gunakan INV_SBOX. */
  function invSubNibbles(state) {
    return state.map(n => INV_SBOX[n]);
  }

  /**
   * SHIFTROWS
   * ---------
   * Geser baris kedua matriks state sebesar 1 nibble ke kiri. Karena baris
   * kedua hanya berisi 2 elemen (s1 dan s3), pergeseran 1 posisi berarti
   * kedua elemen itu bertukar tempat.
   *   sebelum: [s0 s2]        sesudah: [s0 s2]
   *            [s1 s3]                 [s3 s1]
   * @param {number[]} state
   * @returns {number[]} state baru
   */
  function shiftRows(state) {
    const newState = state.slice();
    const temp = newState[1];
    newState[1] = newState[3];
    newState[3] = temp;
    return newState;
  }

  /** InvShiftRows — operasinya identik dengan shiftRows (menukar kembali
   *  dua elemen yang sama), karena hanya ada 2 elemen dalam satu baris. */
  function invShiftRows(state) {
    return shiftRows(state);
  }

  /**
   * PERKALIAN DI GF(2^4)
   * ---------------------
   * Perkalian dua nibble (4 bit) dalam Galois Field GF(2^4) dengan
   * polinomial irreducible x^4 + x + 1 (biner 10011, hex 0x13).
   *
   * Pseudocode (mirip xtime tapi untuk 4 bit):
   *   hasil = 0
   *   untuk 4 iterasi:
   *     jika bit terakhir b == 1: hasil ^= a
   *     hi_bit_set = (a & 0x8)          // bit ke-4 (MSB nibble)
   *     a <<= 1
   *     jika hi_bit_set: a ^= 0x13
   *     a &= 0xF                        // batasi tetap 4 bit
   *     b >>= 1
   *   return hasil & 0xF
   *
   * Gunakan logGf(...) opsional untuk mencatat rincian perhitungan tiap
   * pasangan (a,b) agar bisa ditampilkan di UI pada tahap MixColumns.
   *
   * @param {number} a - nibble pertama (0-15)
   * @param {number} b - nibble kedua (0-15)
   * @returns {number} hasil perkalian di GF(2^4) (0-15)
   */
  function gfMultiply4(a, b) {
    let result = 0;
    for (let i = 0; i < 4; i++) {
      if ((b & 1) === 1) result ^= a;
      const hi_bit_set = (a & 0x8);
      a <<= 1;
      if (hi_bit_set) a ^= 0x13;
      a &= 0xF;
      b >>= 1;
    }
    return result & 0xF;
  }

  /**
   * MIXCOLUMNS
   * ----------
   * Setiap kolom (2 nibble: s(0,c) dan s(1,c)) dikalikan dengan matriks
   * tetap di GF(2^4):
   *   [1 4]   [s0]
   *   [4 1] x [s1]
   * artinya untuk tiap kolom:
   *   s0' = (1 • s0) XOR (4 • s1)
   *   s1' = (4 • s0) XOR (1 • s1)
   * gunakan gfMultiply4() untuk tiap perkalian "•" di atas.
   * Lakukan untuk kedua kolom (index 0-1 dan index 2-3).
   *
   * @param {number[]} state
   * @returns {number[]} state baru setelah MixColumns
   */
  function mixColumns(state) {
    const s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
    return [
      gfMultiply4(1, s0) ^ gfMultiply4(4, s1),
      gfMultiply4(4, s0) ^ gfMultiply4(1, s1),
      gfMultiply4(1, s2) ^ gfMultiply4(4, s3),
      gfMultiply4(4, s2) ^ gfMultiply4(1, s3)
    ];
  }

  /**
   * InvMixColumns — gunakan matriks invers dari [1 4; 4 1] di GF(2^4).
   * Silakan turunkan sendiri matriks inversnya (petunjuk: cari determinan
   * di GF(2^4) lalu kalikan dengan adjoint, semua operasi pakai gfMultiply4
   * dan invers perkalian di GF(2^4)), atau jelaskan turunannya di laporan.
   */
  function invMixColumns(state) {
    const s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
    return [
      gfMultiply4(9, s0) ^ gfMultiply4(2, s1),
      gfMultiply4(2, s0) ^ gfMultiply4(9, s1),
      gfMultiply4(9, s2) ^ gfMultiply4(2, s3),
      gfMultiply4(2, s2) ^ gfMultiply4(9, s3)
    ];
  }

  /**
   * ADDROUNDKEY
   * -----------
   * XOR setiap nibble state dengan nibble Round Key pada posisi yang sama.
   * @param {number[]} state
   * @param {number[]} roundKey - 4 nibble (hasil dari keyExpansion(): K0/K1/K2)
   * @returns {number[]} state baru
   */
  function addRoundKey(state, roundKey) {
    return state.map((val, i) => val ^ roundKey[i]);
  }

  // ---------------------------------------------------------------------
  // 4. ORKESTRASI — SUDAH DIIMPLEMENTASIKAN.
  //    Hanya memanggil fungsi #3 dalam urutan sesuai spesifikasi tugas dan
  //    mencatat tiap State ke "trace" untuk divisualisasikan oleh app.js.
  // ---------------------------------------------------------------------

  function clone(state) { return state.slice(); }

  function encryptBlock(plainBin, keyBin) {
    const [w0, w1] = binToWordBytes(keyBin);
    const kx = keyExpansion(w0, w1);

    const trace = { kx, initial: {}, rounds: [] };

    let state = nibblesToState(binToNibbles(plainBin));
    trace.initial.plainState = clone(state);
    state = addRoundKey(state, kx.K0);
    trace.initial.afterAddRoundKey = clone(state);

    // ---- Round 1 ----
    const r1 = {};
    r1.beforeSubNibbles = clone(state);
    state = subNibbles(state);
    r1.afterSubNibbles = clone(state);

    r1.beforeShiftRows = clone(state);
    state = shiftRows(state);
    r1.afterShiftRows = clone(state);

    r1.beforeMixColumns = clone(state);
    state = mixColumns(state);
    r1.afterMixColumns = clone(state);
    r1.gfDetail = drainGfLog();

    r1.beforeAddRoundKey = clone(state);
    state = addRoundKey(state, kx.K1);
    r1.afterAddRoundKey = clone(state);
    trace.rounds.push(r1);

    // ---- Round 2 (final) ----
    const r2 = { isFinal: true };
    r2.beforeSubNibbles = clone(state);
    state = subNibbles(state);
    r2.afterSubNibbles = clone(state);

    r2.beforeShiftRows = clone(state);
    state = shiftRows(state);
    r2.afterShiftRows = clone(state);

    r2.beforeAddRoundKey = clone(state);
    state = addRoundKey(state, kx.K2);
    r2.afterAddRoundKey = clone(state);
    trace.rounds.push(r2);

    return { cipherNibbles: stateToNibbles(state), trace };
  }

  function decryptBlock(cipherBin, keyBin) {
    const [w0, w1] = binToWordBytes(keyBin);
    const kx = keyExpansion(w0, w1);

    const trace = { kx, initial: {}, rounds: [] };

    let state = nibblesToState(binToNibbles(cipherBin));
    trace.initial.cipherState = clone(state);
    state = addRoundKey(state, kx.K2);
    trace.initial.afterAddRoundKey = clone(state);

    // ---- Inverse Round 1 ----
    const r1 = {};
    r1.beforeInvShiftRows = clone(state);
    state = invShiftRows(state);
    r1.afterInvShiftRows = clone(state);

    r1.beforeInvSubNibbles = clone(state);
    state = invSubNibbles(state);
    r1.afterInvSubNibbles = clone(state);

    r1.beforeAddRoundKey = clone(state);
    state = addRoundKey(state, kx.K1);
    r1.afterAddRoundKey = clone(state);

    r1.beforeInvMixColumns = clone(state);
    state = invMixColumns(state);
    r1.afterInvMixColumns = clone(state);
    r1.gfDetail = drainGfLog();
    trace.rounds.push(r1);

    // ---- Inverse Round 2 (final) ----
    const r2 = { isFinal: true };
    r2.beforeInvShiftRows = clone(state);
    state = invShiftRows(state);
    r2.afterInvShiftRows = clone(state);

    r2.beforeInvSubNibbles = clone(state);
    state = invSubNibbles(state);
    r2.afterInvSubNibbles = clone(state);

    r2.beforeAddRoundKey = clone(state);
    state = addRoundKey(state, kx.K0);
    r2.afterAddRoundKey = clone(state);
    trace.rounds.push(r2);

    return { plainNibbles: stateToNibbles(state), trace };
  }

  return {
    SBOX, INV_SBOX, RCON1, RCON2, logGf,
    isBin16, binToNibbles, nibblesToBin, nibblesToHex, nibblesToState, stateToNibbles,
    binToWordBytes, byteToNibbles, nibblesToByte,
    keyExpansion, subNibbles, invSubNibbles, shiftRows, invShiftRows,
    gfMultiply4, mixColumns, invMixColumns, addRoundKey,
    encryptBlock, decryptBlock
  };
})();
