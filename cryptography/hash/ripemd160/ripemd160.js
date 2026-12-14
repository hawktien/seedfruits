/*
 * RIPEMD-160 step-by-step computation engine (pure JS, no dependencies).
 * Browser: window.RIPEMD160Viz   Node: module.exports
 *
 * buildTrace(inputBytes) returns the full computation trace:
 *   { inputBytes, bitLength, paddedBytes, padInfo,
 *     blocks: [ { words, left: {rounds,start,end}, right: {rounds,start,end}, startH, endH } ],
 *     finalHash, finalH }
 * Every step keeps its inputs / intermediates / outputs so the page can replay it.
 * All 32-bit arithmetic is normalized with `>>> 0`.
 *
 * Reference: Dobbertin, Bosselaers, Preneel — "RIPEMD-160: A Strengthened
 * Version of RIPEMD" (1996). Little-endian words and length field (like MD5).
 * Two parallel lines (left & right) of 5 rounds × 16 steps each run on the
 * same block; their results are combined crosswise into the chaining value.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.RIPEMD160Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var H0 = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

  // ---- left line ----
  var RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13
  ];
  var SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6
  ];
  var KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];

  // ---- right line ----
  var RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11
  ];
  var SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11
  ];
  var KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  // f1..f5
  function f1(x, y, z) { return (x ^ y ^ z) >>> 0; }
  function f2(x, y, z) { return ((x & y) | (~x & z)) >>> 0; }
  function f3(x, y, z) { return ((x | ~y) ^ z) >>> 0; }
  function f4(x, y, z) { return ((x & z) | (y & ~z)) >>> 0; }
  function f5(x, y, z) { return (x ^ (y | ~z)) >>> 0; }
  var FUNCS = [f1, f2, f3, f4, f5];
  var FUNC_NAMES = ['f₁', 'f₂', 'f₃', 'f₄', 'f₅'];

  /**
   * Padding: append 0x80, then 0x00 until length ≡ 56 (mod 64),
   * then the original bit length as a 64-bit LITTLE-endian integer.
   */
  function padMessage(bytes) {
    var bitLen = bytes.length * 8;
    var padded = Array.prototype.slice.call(bytes);
    padded.push(0x80);
    var zeros = 0;
    while (padded.length % 64 !== 56) { padded.push(0x00); zeros++; }
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    for (var j = 0; j < 4; j++) padded.push((lo >>> (j * 8)) & 0xff);
    for (var i = 0; i < 4; i++) padded.push((hi >>> (i * 8)) & 0xff);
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

  /** One parallel line: 80 steps, recording every intermediate. */
  function processLine(M, startH, R, S, K, funcOrder) {
    var a = startH[0], b = startH[1], c = startH[2], d = startH[3], e = startH[4];
    var rounds = [];
    for (var j = 0; j < 80; j++) {
      var roundNo = (j / 16) | 0;
      var fi = funcOrder[roundNo];
      var fv = FUNCS[fi](b, c, d);
      var t = add(rotl(add(a, fv, M[R[j]], K[roundNo]), S[j]), e);
      var next = { a: e, b: t, c: b, d: rotl(c, 10), e: d };
      rounds.push({
        j: j,
        roundNo: roundNo,
        funcIdx: fi,
        funcName: FUNC_NAMES[fi],
        r: R[j], s: S[j],
        before: [a, b, c, d, e],
        K: K[roundNo], M: M[R[j]],
        f: fv,
        innerSum: add(a, fv, M[R[j]], K[roundNo]),
        rotated: rotl(add(a, fv, M[R[j]], K[roundNo]), S[j]),
        t: t,
        rotC10: rotl(c, 10),
        after: [next.a, next.b, next.c, next.d, next.e],
        detail: {
          notB: (~b) >>> 0, notC: (~c) >>> 0, notD: (~d) >>> 0,
          bXorC: (b ^ c) >>> 0,
          bAndC: (b & c) >>> 0, notBAndD: (~b & d) >>> 0,
          bOrNotC: (b | ~c) >>> 0,
          bAndD: (b & d) >>> 0, cAndNotD: (c & ~d) >>> 0,
          cOrNotD: (c | ~d) >>> 0
        }
      });
      a = next.a; b = next.b; c = next.c; d = next.d; e = next.e;
    }
    return { start: startH.slice(), rounds: rounds, end: [a, b, c, d, e] };
  }

  function processBlock(blockBytes, startH, blockIndex) {
    // ---- 16 message words X0..X15, little-endian ----
    var M = new Array(16);
    for (var t = 0; t < 16; t++) {
      M[t] = ((blockBytes[t * 4 + 3] << 24) | (blockBytes[t * 4 + 2] << 16) |
              (blockBytes[t * 4 + 1] << 8) | blockBytes[t * 4]) >>> 0;
    }

    var left = processLine(M, startH, RL, SL, KL, [0, 1, 2, 3, 4]);
    var right = processLine(M, startH, RR, SR, KR, [4, 3, 2, 1, 0]);

    var L = left.end, Rr = right.end;
    // Crosswise combination (note the shifted indices!)
    var endH = [
      add(startH[1], L[2], Rr[3]),
      add(startH[2], L[3], Rr[4]),
      add(startH[3], L[4], Rr[0]),
      add(startH[4], L[0], Rr[1]),
      add(startH[0], L[1], Rr[2])
    ];

    return {
      index: blockIndex,
      bytes: blockBytes,
      words: M,
      left: left,
      right: right,
      startH: startH.slice(),
      endH: endH
    };
  }

  /** Little-endian serialization of the five state words → 40 hex chars. */
  function serializeLE(H) {
    var out = '';
    for (var i = 0; i < 5; i++) {
      var x = H[i] >>> 0;
      out += hex8(x & 0xff) + hex8((x >>> 8) & 0xff) + hex8((x >>> 16) & 0xff) + hex8((x >>> 24) & 0xff);
    }
    return out;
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
    return {
      inputBytes: bytes,
      bitLength: bytes.length * 8,
      paddedBytes: pad.paddedBytes,
      padInfo: pad.info,
      blocks: blocks,
      finalHash: serializeLE(H),
      finalH: H.slice()
    };
  }

  function ripemd160Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    H0: H0,
    RL: RL, SL: SL, KL: KL, RR: RR, SR: SR, KR: KR,
    rotl: rotl, add: add,
    f1: f1, f2: f2, f3: f3, f4: f4, f5: f5,
    FUNCS: FUNCS, FUNC_NAMES: FUNC_NAMES,
    hex32: hex32, hex8: hex8,
    padMessage: padMessage,
    processBlock: processBlock,
    serializeLE: serializeLE,
    buildTrace: buildTrace,
    ripemd160Hex: ripemd160Hex
  };
});