/* =========================================================================
   AES-128 CORE MODULE
   =========================================================================
   STATUS OF THIS FILE — baca ini dulu:

   1) Yang SUDAH diimplementasikan (boleh dipakai langsung, murni "pipa"/
      wiring, bukan logika kriptografi inti):
        - Tabel referensi publik: SBOX, INV_SBOX, RCON (ini adalah data
          standar FIPS-197 yang sama untuk semua implementasi AES di dunia,
          bukan "algoritma" yang perlu kamu rancang sendiri).
        - Helper konversi: hexToBytes, bytesToHex, textToBytes, bytesToState,
          stateToBytes.
        - Orkestrasi encryptBlock() / decryptBlock(): fungsi ini HANYA
          memanggil fungsi-fungsi di bawah dalam urutan yang benar dan
          mencatat setiap State Matrix ke dalam "trace" untuk divisualisasikan
          di UI. Ia tidak melakukan operasi kriptografi itu sendiri.

   2) Yang WAJIB kamu isi sendiri (sesuai ketentuan tugas — dosen akan
      menanyakan ini saat presentasi):
        - keyExpansion()
        - subBytes() / invSubBytes()
        - shiftRows() / invShiftRows()
        - gfMultiply() lalu mixColumns() / invMixColumns()
        - addRoundKey()

      Setiap fungsi di bawah punya:
        a. Penjelasan konsep singkat
        b. Pseudocode langkah-demi-langkah
        c. Bentuk input/output yang WAJIB kamu ikuti (kontrak fungsi) supaya
           nyambung dengan UI (app.js) yang sudah jadi.

      State direpresentasikan sebagai array 1-dimensi berisi 16 angka
      (0-255), dengan urutan KOLOM (column-major), persis seperti definisi
      resmi AES:
        index:  0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
        posisi: s00 s10 s20 s30 s01 s11 s21 s31 s02 s12 s22 s32 s03 s13 s23 s33
      artinya kolom pertama = state[0..3], kolom kedua = state[4..7], dst.
   ========================================================================= */

const AES = (() => {

  // ---------------------------------------------------------------------
  // 1. TABEL REFERENSI PUBLIK (FIPS-197) — sudah lengkap, jangan diubah.
  // ---------------------------------------------------------------------

  const SBOX = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ]);

  // Inverse S-Box diturunkan otomatis dari SBOX (INV_SBOX[SBOX[x]] = x).
  // Ini murni pembalikan tabel, bukan bagian dari logika InvSubBytes yang
  // wajib kamu jelaskan (logika InvSubBytes ada pada FUNGSI invSubBytes()).
  const INV_SBOX = new Uint8Array(256);
  for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

  const RCON = new Uint8Array([
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
  ]);

  // ---------------------------------------------------------------------
  // 2. HELPER KONVERSI — sudah lengkap.
  // ---------------------------------------------------------------------

  function isHex32(str) {
    return /^[0-9a-fA-F]{32}$/.test(str);
  }

  function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // Menerima plaintext sebagai string teks biasa (di-pad dengan 0x00 sampai
  // 16 byte) ATAU 32 karakter hex. Mengembalikan Uint8Array(16).
  function inputToBytes(str) {
    if (isHex32(str)) return hexToBytes(str);
    const enc = new TextEncoder().encode(str);
    if (enc.length > 16) throw new Error('Plaintext teks maksimal 16 karakter (16 byte UTF-8).');
    const out = new Uint8Array(16);
    out.set(enc);
    return out;
  }

  // Bytes berurutan baris (byte 0..15 apa adanya) -> State column-major.
  function bytesToState(bytes) {
    // input bytes: b0 b1 b2 ... b15 (urutan alami blok 16 byte)
    // State AES mengisi kolom pertama dulu: state[0..3] = b0..b3 (kolom 0)
    const state = new Uint8Array(16);
    for (let i = 0; i < 16; i++) state[i] = bytes[i];
    return state;
  }

  function stateToBytes(state) {
    return Uint8Array.from(state);
  }

  // ---------------------------------------------------------------------
  // 3. FUNGSI YANG WAJIB KAMU IMPLEMENTASIKAN SENDIRI
  //    Jangan hapus signature (nama fungsi & parameter) di bawah ini —
  //    app.js memanggilnya persis dengan nama-nama ini.
  // ---------------------------------------------------------------------

  /**
   * KEY EXPANSION
   * -------------
   * Konsep: kunci 128-bit (16 byte / 4 word) diperluas menjadi 44 word
   * (W[0..43]), lalu setiap 4 word berurutan membentuk satu Round Key
   * (RK0..RK10 — total 11 round key, masing-masing 16 byte).
   *
   * Pseudocode:
   *   1. W[0..3] = 4 word pertama, diambil langsung dari key (per 4 byte).
   *   2. Untuk i = 4 s/d 43:
   *        temp = W[i-1]
   *        jika (i % 4 == 0):
   *          temp = SubWord(RotWord(temp)) XOR (Rcon[i/4], 0, 0, 0)
   *        W[i] = W[i-4] XOR temp
   *      dengan:
   *        RotWord([a,b,c,d]) = [b,c,d,a]                (rotasi kiri 1 byte)
   *        SubWord([a,b,c,d]) = [SBOX[a],SBOX[b],SBOX[c],SBOX[d]]
   *   3. RoundKey[r] (r = 0..10) = gabungan W[4r], W[4r+1], W[4r+2], W[4r+3]
   *
   * @param {Uint8Array} keyBytes - 16 byte kunci AES-128
   * @returns {Uint8Array[]} array berisi 11 elemen, masing-masing
   *          Uint8Array(16) merepresentasikan RK0..RK10 dalam format
   *          STATE column-major (sama seperti bytesToState).
   */
  function keyExpansion(keyBytes) {
    const w = new Uint32Array(44);
    for (let i = 0; i < 4; i++) {
      w[i] = (keyBytes[4*i] << 24) | (keyBytes[4*i+1] << 16) | (keyBytes[4*i+2] << 8) | keyBytes[4*i+3];
    }
    
    for (let i = 4; i < 44; i++) {
      let temp = w[i-1];
      if (i % 4 === 0) {
        temp = ((temp << 8) | (temp >>> 24)) >>> 0;
        temp = ((SBOX[(temp >>> 24) & 0xFF] << 24) |
                (SBOX[(temp >>> 16) & 0xFF] << 16) |
                (SBOX[(temp >>> 8) & 0xFF] << 8) |
                SBOX[temp & 0xFF]) >>> 0;
        temp = (temp ^ (RCON[i/4] << 24)) >>> 0;
      }
      w[i] = (w[i-4] ^ temp) >>> 0;
    }
    
    const roundKeys = [];
    for (let r = 0; r <= 10; r++) {
      const rk = new Uint8Array(16);
      for (let c = 0; c < 4; c++) {
        const word = w[r*4 + c];
        rk[c*4 + 0] = (word >>> 24) & 0xFF;
        rk[c*4 + 1] = (word >>> 16) & 0xFF;
        rk[c*4 + 2] = (word >>> 8) & 0xFF;
        rk[c*4 + 3] = word & 0xFF;
      }
      roundKeys.push(rk);
    }
    return roundKeys;
  }

  /**
   * SUBBYTES
   * --------
   * Konsep: setiap byte dalam State disubstitusi menggunakan tabel SBOX
   * (substitusi non-linear berbasis invers multiplikatif di GF(2^8)).
   *
   * Pseudocode:
   *   untuk setiap byte b pada state:
   *     b_baru = SBOX[b]
   *
   * @param {Uint8Array} state - State 16 byte (column-major)
   * @returns {Uint8Array} State baru 16 byte setelah substitusi
   */
  function subBytes(state) {
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = SBOX[state[i]];
    }
    return out;
  }

  /** InvSubBytes — kebalikan dari subBytes(), gunakan INV_SBOX. */
  function invSubBytes(state) {
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = INV_SBOX[state[i]];
    }
    return out;
  }

  /**
   * SHIFTROWS
   * ---------
   * Konsep: State dipandang sebagai matriks 4x4 (4 baris x 4 kolom).
   * Setiap baris digeser secara siklik ke KIRI sejumlah baris ke-r:
   *   baris 0 -> geser 0
   *   baris 1 -> geser 1
   *   baris 2 -> geser 2
   *   baris 3 -> geser 3
   *
   * Ingat representasi column-major: byte pada baris r, kolom c berada
   * di index (c*4 + r) pada array 1D.
   *
   * @param {Uint8Array} state
   * @returns {Uint8Array} State baru setelah pergeseran baris
   */
  function shiftRows(state) {
    const out = new Uint8Array(16);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        out[c*4 + r] = state[((c + r) % 4)*4 + r];
      }
    }
    return out;
  }

  /** InvShiftRows — geser ke KANAN (kebalikan arah shiftRows). */
  function invShiftRows(state) {
    const out = new Uint8Array(16);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        out[c*4 + r] = state[((c - r + 4) % 4)*4 + r];
      }
    }
    return out;
  }

  /**
   * PERKALIAN DI GF(2^8)
   * ---------------------
   * Konsep: perkalian dua byte dalam Galois Field GF(2^8) dengan polinomial
   * irreducible x^8 + x^4 + x^3 + x + 1 (0x11B). Ini adalah operasi dasar
   * yang dipakai berulang kali oleh MixColumns / InvMixColumns.
   *
   * Pseudocode (metode "Russian peasant multiplication" / xtime):
   *   hasil = 0
   *   untuk 8 iterasi:
   *     jika bit terakhir b == 1: hasil ^= a
   *     hi_bit_set = (a & 0x80)
   *     a <<= 1  (lalu batasi ke 8 bit, a &= 0xFF)
   *     jika hi_bit_set: a ^= 0x1B
   *     b >>= 1
   *   return hasil
   *
   * @param {number} a - byte pertama (0-255)
   * @param {number} b - byte kedua (0-255)
   * @returns {number} hasil perkalian di GF(2^8) (0-255)
   */
  function gfMultiply(a, b) {
    let result = 0;
    for (let i = 0; i < 8; i++) {
      if ((b & 1) === 1) result ^= a;
      const hi_bit_set = (a & 0x80);
      a = (a << 1) & 0xFF;
      if (hi_bit_set) a ^= 0x1B;
      b >>= 1;
    }
    return result;
  }

  /**
   * MIXCOLUMNS
   * ----------
   * Konsep: setiap kolom (4 byte) dikalikan dengan matriks tetap di GF(2^8):
   *   [02 03 01 01]   [s0]
   *   [01 02 03 01] x [s1]
   *   [01 01 02 03]   [s2]
   *   [03 01 01 02]   [s3]
   * menggunakan gfMultiply() untuk setiap perkalian, dan XOR (^) untuk
   * penjumlahannya.
   *
   * @param {Uint8Array} state
   * @returns {Uint8Array} State baru setelah MixColumns
   */
  function mixColumns(state) {
    const out = new Uint8Array(16);
    for (let c = 0; c < 4; c++) {
      const s0 = state[c*4 + 0];
      const s1 = state[c*4 + 1];
      const s2 = state[c*4 + 2];
      const s3 = state[c*4 + 3];
      
      out[c*4 + 0] = gfMultiply(2, s0) ^ gfMultiply(3, s1) ^ s2 ^ s3;
      out[c*4 + 1] = s0 ^ gfMultiply(2, s1) ^ gfMultiply(3, s2) ^ s3;
      out[c*4 + 2] = s0 ^ s1 ^ gfMultiply(2, s2) ^ gfMultiply(3, s3);
      out[c*4 + 3] = gfMultiply(3, s0) ^ s1 ^ s2 ^ gfMultiply(2, s3);
    }
    return out;
  }

  /**
   * InvMixColumns — gunakan matriks invers:
   *   [0E 0B 0D 09]
   *   [09 0E 0B 0D]
   *   [0D 09 0E 0B]
   *   [0B 0D 09 0E]
   */
  function invMixColumns(state) {
    const out = new Uint8Array(16);
    for (let c = 0; c < 4; c++) {
      const s0 = state[c*4 + 0];
      const s1 = state[c*4 + 1];
      const s2 = state[c*4 + 2];
      const s3 = state[c*4 + 3];
      
      out[c*4 + 0] = gfMultiply(0x0E, s0) ^ gfMultiply(0x0B, s1) ^ gfMultiply(0x0D, s2) ^ gfMultiply(0x09, s3);
      out[c*4 + 1] = gfMultiply(0x09, s0) ^ gfMultiply(0x0E, s1) ^ gfMultiply(0x0B, s2) ^ gfMultiply(0x0D, s3);
      out[c*4 + 2] = gfMultiply(0x0D, s0) ^ gfMultiply(0x09, s1) ^ gfMultiply(0x0E, s2) ^ gfMultiply(0x0B, s3);
      out[c*4 + 3] = gfMultiply(0x0B, s0) ^ gfMultiply(0x0D, s1) ^ gfMultiply(0x09, s2) ^ gfMultiply(0x0E, s3);
    }
    return out;
  }

  /**
   * ADDROUNDKEY
   * -----------
   * Konsep: XOR setiap byte State dengan byte Round Key pada posisi yang
   * sama.
   *
   * @param {Uint8Array} state
   * @param {Uint8Array} roundKey - 16 byte (column-major, hasil dari
   *        keyExpansion())
   * @returns {Uint8Array} State baru setelah XOR
   */
  function addRoundKey(state, roundKey) {
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = state[i] ^ roundKey[i];
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // 4. ORKESTRASI — SUDAH DIIMPLEMENTASIKAN.
  //    Fungsi-fungsi ini HANYA memanggil fungsi #3 di atas dalam urutan
  //    yang benar dan mencatat setiap State ke dalam "trace" (riwayat)
  //    untuk divisualisasikan oleh app.js. Tidak ada logika kriptografi
  //    baru di sini — murni pipa proses sesuai FIPS-197.
  // ---------------------------------------------------------------------

  function cloneState(state) { return Uint8Array.from(state); }

  /**
   * Menjalankan enkripsi satu blok dan mencatat setiap tahap.
   * @returns {{ciphertext: Uint8Array, roundKeys: Uint8Array[], trace: object}}
   */
  function encryptBlock(plainBytes, keyBytes) {
    const roundKeys = keyExpansion(keyBytes);
    const trace = { keyRounds: roundKeys, initial: {}, rounds: [] };

    let state = bytesToState(plainBytes);
    trace.initial.plainState = cloneState(state);
    state = addRoundKey(state, roundKeys[0]);
    trace.initial.afterAddRoundKey = cloneState(state);

    for (let r = 1; r <= 10; r++) {
      const stepLog = { round: r, isFinal: r === 10 };

      stepLog.beforeSubBytes = cloneState(state);
      state = subBytes(state);
      stepLog.afterSubBytes = cloneState(state);

      stepLog.beforeShiftRows = cloneState(state);
      state = shiftRows(state);
      stepLog.afterShiftRows = cloneState(state);

      if (r !== 10) {
        stepLog.beforeMixColumns = cloneState(state);
        state = mixColumns(state);
        stepLog.afterMixColumns = cloneState(state);
      }

      stepLog.beforeAddRoundKey = cloneState(state);
      state = addRoundKey(state, roundKeys[r]);
      stepLog.afterAddRoundKey = cloneState(state);

      trace.rounds.push(stepLog);
    }

    return { ciphertext: stateToBytes(state), roundKeys, trace };
  }

  /**
   * Menjalankan dekripsi satu blok (equivalent inverse cipher, urutan
   * standar: AddRoundKey(RK10) -> [InvShiftRows, InvSubBytes, AddRoundKey,
   * InvMixColumns] x9 -> InvShiftRows, InvSubBytes, AddRoundKey(RK0)).
   */
  function decryptBlock(cipherBytes, keyBytes) {
    const roundKeys = keyExpansion(keyBytes);
    const trace = { keyRounds: roundKeys, initial: {}, rounds: [] };

    let state = bytesToState(cipherBytes);
    trace.initial.cipherState = cloneState(state);
    state = addRoundKey(state, roundKeys[10]);
    trace.initial.afterAddRoundKey = cloneState(state);

    for (let r = 9; r >= 0; r--) {
      const stepLog = { round: 10 - r, isFinal: r === 0 };

      stepLog.beforeInvShiftRows = cloneState(state);
      state = invShiftRows(state);
      stepLog.afterInvShiftRows = cloneState(state);

      stepLog.beforeInvSubBytes = cloneState(state);
      state = invSubBytes(state);
      stepLog.afterInvSubBytes = cloneState(state);

      stepLog.beforeAddRoundKey = cloneState(state);
      state = addRoundKey(state, roundKeys[r]);
      stepLog.afterAddRoundKey = cloneState(state);

      if (r !== 0) {
        stepLog.beforeInvMixColumns = cloneState(state);
        state = invMixColumns(state);
        stepLog.afterInvMixColumns = cloneState(state);
      }

      trace.rounds.push(stepLog);
    }

    return { plaintext: stateToBytes(state), roundKeys, trace };
  }

  return {
    SBOX, INV_SBOX, RCON,
    isHex32, hexToBytes, bytesToHex, inputToBytes, bytesToState, stateToBytes,
    keyExpansion, subBytes, invSubBytes, shiftRows, invShiftRows,
    gfMultiply, mixColumns, invMixColumns, addRoundKey,
    encryptBlock, decryptBlock
  };
})();
