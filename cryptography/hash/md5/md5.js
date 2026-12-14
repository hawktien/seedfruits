/*
 * MD5 step-by-step computation engine (pure JS, no dependencies).
 * Browser: window.MD5Viz   Node: module.exports
 *
 * buildTrace(inputBytes) returns the full computation trace:
 *   { inputBytes, bitLength, paddedBytes, padInfo, blocks: [ { words, rounds, startH, workingEnd, endH } ], finalHash, finalH }
 * Every step keeps its inputs / intermediates / outputs so the page can replay it.
 * All 32-bit arithmetic is normalized with `>>> 0`.
 *
 * Reference: RFC 1321. Note the little-endian byte order for both the
 * message words and the length field (unlike SHA-1/SHA-256/SM3).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.MD5Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Initial chaining values A,B,C,D (RFC 1321), stored little-endian in memory.
  var H0 = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

  // Per-round left-rotation amounts s[0..63]
  var S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];

  // T[i] = floor(2^32 * abs(sin(i+1))), i = 0..63
  var K = [];
  for (var ki = 0; ki < 64; ki++) K.push(Math.floor(Math.abs(Math.sin(ki + 1)) * 4294967296) >>> 0);

  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  // Round functions F,G,H,I
  function F(x, y, z) { return ((x & y) | (~x & z)) >>> 0; }
  function G(x, y, z) { return ((x & z) | (y & ~z)) >>> 0; }
  function Hf(x, y, z) { return (x ^ y ^ z) >>> 0; }
  function I(x, y, z) { return (y ^ (x | ~z)) >>> 0; }
  var FUNCS = [F, G, Hf, I];
  var FUNC_NAMES = ['F', 'G', 'H', 'I'];

  // Message word index g for step i
  function wordIndex(i) {
    if (i < 16) return i;
    if (i < 32) return (5 * i + 1) % 16;
    if (i < 48) return (3 * i + 5) % 16;
    return (7 * i) % 16;
  }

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

  /** Full 64-step compression of one 512-bit block, recording every intermediate. */
  function processBlock(blockBytes, startH, blockIndex) {
    // ---- 16 message words M0..M15, little-endian ----
    var M = new Array(16);
    for (var t = 0; t < 16; t++) {
      M[t] = ((blockBytes[t * 4 + 3] << 24) | (blockBytes[t * 4 + 2] << 16) |
              (blockBytes[t * 4 + 1] << 8) | blockBytes[t * 4]) >>> 0;
    }

    var a = startH[0], b = startH[1], c = startH[2], d = startH[3];
    var rounds = [];
    for (var i = 0; i < 64; i++) {
      var roundNo = (i / 16) | 0;             // 0..3 → F,G,H,I
      var g = wordIndex(i);
      var fn = FUNCS[roundNo];
      var fv = fn(b, c, d);
      var sum = add(a, fv, K[i], M[g]);       // a + f(b,c,d) + K[i] + M[g]
      var rotated = rotl(sum, S[i]);
      var newB = add(b, rotated);
      var next = { a: d, b: newB, c: b, d: c };
      rounds.push({
        i: i,
        roundNo: roundNo,
        funcName: FUNC_NAMES[roundNo],
        g: g,
        before: [a, b, c, d],
        K: K[i], M: M[g], s: S[i],
        f: fv,
        sum: sum,
        rotated: rotated,
        after: [next.a, next.b, next.c, next.d],
        detail: {
          notB: (~b) >>> 0, notC: (~c) >>> 0, notD: (~d) >>> 0,
          bAndC: (b & c) >>> 0, notBAndD: (~b & d) >>> 0,
          bAndD: (b & d) >>> 0, cAndNotD: (c & ~d) >>> 0,
          bOrNotD: (b | ~d) >>> 0,
          bXorC: (b ^ c) >>> 0
        }
      });
      a = next.a; b = next.b; c = next.c; d = next.d;
    }

    var endH = [add(startH[0], a), add(startH[1], b), add(startH[2], c), add(startH[3], d)];

    return {
      index: blockIndex,
      bytes: blockBytes,
      words: M,
      rounds: rounds,
      startH: startH.slice(),
      workingEnd: [a, b, c, d],
      endH: endH
    };
  }

  /** Little-endian serialization of the four state words → 32 hex chars. */
  function serializeLE(H) {
    var out = '';
    for (var i = 0; i < 4; i++) {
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

  function md5Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    H0: H0, K: K, S: S,
    rotl: rotl, add: add,
    F: F, G: G, H: Hf, I: I,
    FUNCS: FUNCS, FUNC_NAMES: FUNC_NAMES, wordIndex: wordIndex,
    hex32: hex32, hex8: hex8,
    padMessage: padMessage,
    processBlock: processBlock,
    serializeLE: serializeLE,
    buildTrace: buildTrace,
    md5Hex: md5Hex
  };
});