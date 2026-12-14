/*
 * SHA-1 step-by-step computation engine (pure JS, no dependencies).
 * Browser: window.SHA1Viz   Node: module.exports
 *
 * buildTrace(inputBytes) returns the full computation trace:
 *   { inputBytes, bitLength, paddedBytes, padInfo, blocks: [ { words, schedule, rounds, startH, workingEnd, endH } ], finalHash, finalH }
 * Every step keeps its inputs / intermediates / outputs so the page can replay it.
 * All 32-bit arithmetic is normalized with `>>> 0`.
 *
 * Reference: FIPS PUB 180-4 (SHA-1). Big-endian words and length field.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SHA1Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Initial hash values H0..H4 (FIPS 180-4 §6.1.1)
  var H0 = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

  // Round constants K0..K3 (one per group of 20 rounds)
  var K = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];

  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  // f_t(b,c,d): Ch for t<20, Parity for 20≤t<40 and 60≤t<80, Maj for 40≤t<60
  function ch(b, c, d) { return ((b & c) | (~b & d)) >>> 0; }
  function parity(b, c, d) { return (b ^ c ^ d) >>> 0; }
  function maj(b, c, d) { return ((b & c) | (b & d) | (c & d)) >>> 0; }
  function ft(t, b, c, d) {
    if (t < 20) return ch(b, c, d);
    if (t < 40) return parity(b, c, d);
    if (t < 60) return maj(b, c, d);
    return parity(b, c, d);
  }
  function funcName(t) { return t < 20 ? 'Ch' : (t < 40 ? 'Parity' : (t < 60 ? 'Maj' : 'Parity')); }

  /**
   * Padding: append 0x80, then 0x00 until length ≡ 56 (mod 64),
   * then the original bit length as a 64-bit BIG-endian integer.
   */
  function padMessage(bytes) {
    var bitLen = bytes.length * 8;
    var padded = Array.prototype.slice.call(bytes);
    padded.push(0x80);
    var zeros = 0;
    while (padded.length % 64 !== 56) { padded.push(0x00); zeros++; }
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    for (var i = 3; i >= 0; i--) padded.push((hi >>> (i * 8)) & 0xff);
    for (var j = 3; j >= 0; j--) padded.push((lo >>> (j * 8)) & 0xff);
    return {
      paddedBytes: padded,
      info: {
        originalByteLen: bytes.length,
        bitLength: bitLen,
        bitLengthHi: hi,
        bitLengthLo: lo,
        zeroPadCount: zeros,
        totalBytes: padded.length,
        blockCount: padded.length / 64
      }
    };
  }

  /** Message schedule W0..W79 + 80 compression rounds for one 512-bit block. */
  function processBlock(blockBytes, startH, blockIndex) {
    // ---- message schedule W[0..79] ----
    var W = new Array(80);
    var schedule = new Array(80);
    for (var t = 0; t < 16; t++) {
      var w = ((blockBytes[t * 4] << 24) | (blockBytes[t * 4 + 1] << 16) |
               (blockBytes[t * 4 + 2] << 8) | blockBytes[t * 4 + 3]) >>> 0;
      W[t] = w;
      schedule[t] = { t: t, kind: 'direct', value: w, byteOffset: t * 4 };
    }
    for (var u = 16; u < 80; u++) {
      var x = (W[u - 3] ^ W[u - 8] ^ W[u - 14] ^ W[u - 16]) >>> 0;
      var val = rotl(x, 1);
      W[u] = val;
      schedule[u] = {
        t: u, kind: 'computed', value: val,
        parts: { w3: W[u - 3], w8: W[u - 8], w14: W[u - 14], w16: W[u - 16], xor: x }
      };
    }

    // ---- 80 rounds ----
    var a = startH[0], b = startH[1], c = startH[2], d = startH[3], e = startH[4];
    var rounds = [];
    for (var r = 0; r < 80; r++) {
      var fv = ft(r, b, c, d);
      var temp = add(rotl(a, 5), fv, e, K[(r / 20) | 0], W[r]);
      var next = { a: temp, b: a, c: rotl(b, 30), d: c, e: d };
      rounds.push({
        t: r,
        roundNo: (r / 20) | 0,
        funcName: funcName(r),
        before: [a, b, c, d, e],
        K: K[(r / 20) | 0], W: W[r],
        rotA5: rotl(a, 5),
        f: fv,
        temp: temp,
        rotB30: rotl(b, 30),
        after: [next.a, next.b, next.c, next.d, next.e],
        detail: {
          notB: (~b) >>> 0,
          bAndC: (b & c) >>> 0, notBAndD: (~b & d) >>> 0,
          bAndD: (b & d) >>> 0, cAndD: (c & d) >>> 0,
          bXorC: (b ^ c) >>> 0
        }
      });
      a = next.a; b = next.b; c = next.c; d = next.d; e = next.e;
    }

    var endH = [
      add(startH[0], a), add(startH[1], b), add(startH[2], c),
      add(startH[3], d), add(startH[4], e)
    ];

    return {
      index: blockIndex,
      bytes: blockBytes,
      words: W.slice(0, 16),
      schedule: schedule,
      rounds: rounds,
      startH: startH.slice(),
      workingEnd: [a, b, c, d, e],
      endH: endH
    };
  }

  function buildTrace(inputBytes) {
    var bytes = Array.prototype.slice.call(inputBytes);
    var pad = padMessage(bytes);
    var blocks = [];
    var H = H0.slice();
    for (var i = 0; i < pad.paddedBytes.length; i += 64) {
      var blk = processBlock(pad.paddedBytes.slice(i, i + 64), H, blocks.length);
      blocks.push(blk);
      H = blk.endH;
    }
    var finalHash = H.map(hex32).join('');
    return {
      inputBytes: bytes,
      bitLength: bytes.length * 8,
      paddedBytes: pad.paddedBytes,
      padInfo: pad.info,
      blocks: blocks,
      finalHash: finalHash,
      finalH: H.slice()
    };
  }

  function sha1Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    H0: H0, K: K,
    rotl: rotl, add: add,
    ch: ch, parity: parity, maj: maj, ft: ft, funcName: funcName,
    hex32: hex32, hex8: hex8,
    padMessage: padMessage,
    processBlock: processBlock,
    buildTrace: buildTrace,
    sha1Hex: sha1Hex
  };
});