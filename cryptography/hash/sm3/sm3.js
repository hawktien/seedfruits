/*
 * SM3 step-by-step computation engine (pure JS, no dependencies).
 * Browser: window.SM3Viz   Node: module.exports
 *
 * SM3 is the Chinese commercial cryptography (商用密码) hash standard,
 * published by the State Cryptography Administration as GM/T 0004-2012 and
 * standardized nationally as GB/T 32905-2016. It produces a 256-bit digest.
 *
 * buildTrace(inputBytes) returns the full computation trace:
 *   { inputBytes, bitLength, paddedBytes, padInfo, blocks: [ { words, schedule, rounds, startH, workingEnd, endH } ], finalHash, finalH }
 * Every step keeps its inputs / intermediates / outputs so the page can replay it.
 * All 32-bit arithmetic is normalized with `>>> 0`. Big-endian words & length.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SM3Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Initial values IV (GB/T 32905-2016 §4.1)
  var H0 = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
  ];

  // T_j = 0x79cc4519 for j in 0..15, 0x7a879d8a for j in 16..63
  function Tj(j) { return j < 16 ? 0x79cc4519 : 0x7a879d8a; }

  function rotl(x, n) { n %= 32; return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  // Boolean functions FF_j / GG_j
  function FF(j, x, y, z) { return j < 16 ? (x ^ y ^ z) >>> 0 : ((x & y) | (x & z) | (y & z)) >>> 0; }
  function GG(j, x, y, z) { return j < 16 ? (x ^ y ^ z) >>> 0 : ((x & y) | (~x & z)) >>> 0; }

  // Permutations P0 (compression), P1 (message expansion)
  function P0(x) { return (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0; }
  function P1(x) { return (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0; }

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

  /** Message expansion W0..W67, W'0..W'63 + 64 compression rounds. */
  function processBlock(blockBytes, startH, blockIndex) {
    // ---- message expansion ----
    var W = new Array(68);
    var schedule = new Array(68);
    for (var t = 0; t < 16; t++) {
      var w = ((blockBytes[t * 4] << 24) | (blockBytes[t * 4 + 1] << 16) |
               (blockBytes[t * 4 + 2] << 8) | blockBytes[t * 4 + 3]) >>> 0;
      W[t] = w;
      schedule[t] = { t: t, kind: 'direct', value: w, byteOffset: t * 4 };
    }
    for (var u = 16; u < 68; u++) {
      var x = (W[u - 16] ^ W[u - 9] ^ rotl(W[u - 3], 15)) >>> 0;
      var p1 = P1(x);
      var val = (p1 ^ rotl(W[u - 13], 7) ^ W[u - 6]) >>> 0;
      W[u] = val;
      schedule[u] = {
        t: u, kind: 'computed', value: val,
        parts: {
          w16: W[u - 16], w9: W[u - 9], w3: W[u - 3], w13: W[u - 13], w6: W[u - 6],
          rotW3_15: rotl(W[u - 3], 15),
          xor: x,
          p1Rot15: rotl(x, 15), p1Rot23: rotl(x, 23), p1: p1,
          rotW13_7: rotl(W[u - 13], 7)
        }
      };
    }
    // W'_j = W_j ⊕ W_{j+4}
    var Wp = new Array(64);
    for (var v = 0; v < 64; v++) Wp[v] = (W[v] ^ W[v + 4]) >>> 0;

    // ---- 64 rounds ----
    var a = startH[0], b = startH[1], c = startH[2], d = startH[3];
    var e = startH[4], f = startH[5], g = startH[6], h = startH[7];
    var rounds = [];
    for (var j = 0; j < 64; j++) {
      var rotA12 = rotl(a, 12);
      var tjRot = rotl(Tj(j), j % 32);
      var ss1 = rotl(add(rotA12, e, tjRot), 7);
      var ss2 = (ss1 ^ rotA12) >>> 0;
      var ffv = FF(j, a, b, c);
      var ggv = GG(j, e, f, g);
      var tt1 = add(ffv, d, ss2, Wp[j]);
      var tt2 = add(ggv, h, ss1, W[j]);
      var next = {
        a: tt1,
        b: a,
        c: rotl(b, 9),
        d: c,
        e: P0(tt2),
        f: e,
        g: rotl(f, 19),
        h: g
      };
      rounds.push({
        j: j,
        before: [a, b, c, d, e, f, g, h],
        T: Tj(j), tjRot: tjRot, tjRotAmt: j % 32,
        W: W[j], Wp: Wp[j],
        rotA12: rotA12,
        innerSum: add(rotA12, e, tjRot),
        SS1: ss1, SS2: ss2,
        FF: ffv, GG: ggv,
        TT1: tt1, TT2: tt2,
        rotB9: rotl(b, 9), rotF19: rotl(f, 19),
        p0Rot9: rotl(tt2, 9), p0Rot17: rotl(tt2, 17),
        after: [next.a, next.b, next.c, next.d, next.e, next.f, next.g, next.h],
        detail: {
          aAndB: (a & b) >>> 0, aAndC: (a & c) >>> 0, bAndC: (b & c) >>> 0,
          aXorB: (a ^ b) >>> 0,
          eAndF: (e & f) >>> 0, notE: (~e) >>> 0, notEAndG: (~e & g) >>> 0,
          eXorF: (e ^ f) >>> 0
        }
      });
      a = next.a; b = next.b; c = next.c; d = next.d;
      e = next.e; f = next.f; g = next.g; h = next.h;
    }

    // V(i+1) = ABCDEFGH ⊕ V(i)  (XOR, unlike SHA-256's addition!)
    var endH = [];
    var workingEnd = [a, b, c, d, e, f, g, h];
    for (var q = 0; q < 8; q++) endH.push((workingEnd[q] ^ startH[q]) >>> 0);

    return {
      index: blockIndex,
      bytes: blockBytes,
      words: W.slice(0, 16),
      schedule: schedule,
      Wp: Wp,
      rounds: rounds,
      startH: startH.slice(),
      workingEnd: workingEnd,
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

  function sm3Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    H0: H0, Tj: Tj,
    rotl: rotl, add: add,
    FF: FF, GG: GG, P0: P0, P1: P1,
    hex32: hex32, hex8: hex8,
    padMessage: padMessage,
    processBlock: processBlock,
    buildTrace: buildTrace,
    sm3Hex: sm3Hex
  };
});