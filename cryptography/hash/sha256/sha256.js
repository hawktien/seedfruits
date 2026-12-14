/*
 * SHA-256 逐步计算引擎(纯 JS,无依赖)
 * 浏览器: window.SHA256Viz   Node: module.exports
 *
 * buildTrace(inputBytes) 返回完整计算轨迹:
 *   { inputBytes, bitLength, paddedBytes, padInfo, blocks: [ { words, schedule, rounds, startH, endH } ], finalHash }
 * 每一步都保留输入 / 中间量 / 输出,供可视化页面逐步回放。
 * 所有 32 位运算用 `>>> 0` 归一化为无符号整数。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SHA256Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // 初始哈希值 H0..H7:前 8 个素数平方根小数部分的前 32 位
  var H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];

  // 轮常量 K0..K63:前 64 个素数立方根小数部分的前 32 位
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function shr(x, n) { return x >>> n; }
  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  // 大 sigma(压缩函数用)
  function bigSigma0(x) { return (rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)) >>> 0; }
  function bigSigma1(x) { return (rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)) >>> 0; }
  // 小 sigma(消息扩展用)
  function smallSigma0(x) { return (rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)) >>> 0; }
  function smallSigma1(x) { return (rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)) >>> 0; }
  function ch(e, f, g) { return ((e & f) ^ (~e & g)) >>> 0; }
  function maj(a, b, c) { return ((a & b) ^ (a & c) ^ (b & c)) >>> 0; }

  /**
   * 填充:原文后追加 0x80,再补 0x00,使总长 ≡ 56 (mod 64),
   * 最后 8 字节写入原文比特长度(64 位大端)。
   */
  function padMessage(bytes) {
    var bitLen = bytes.length * 8;
    var padded = Array.prototype.slice.call(bytes);
    padded.push(0x80);
    var zeros = 0;
    while (padded.length % 64 !== 56) { padded.push(0x00); zeros++; }
    // 64 位大端长度(JS 安全整数范围内高 32 位用除法求)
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

  /** 对一个 512 位分组做完整的消息扩展 + 64 轮压缩,记录全部中间量 */
  function processBlock(blockBytes, startH, blockIndex) {
    // ---- 消息扩展 W[0..63] ----
    var W = new Array(64);
    var schedule = new Array(64);
    for (var t = 0; t < 16; t++) {
      var w = ((blockBytes[t * 4] << 24) | (blockBytes[t * 4 + 1] << 16) |
               (blockBytes[t * 4 + 2] << 8) | blockBytes[t * 4 + 3]) >>> 0;
      W[t] = w;
      schedule[t] = { t: t, kind: 'direct', value: w, byteOffset: t * 4 };
    }
    for (var u = 16; u < 64; u++) {
      var s0 = smallSigma0(W[u - 15]);
      var s1 = smallSigma1(W[u - 2]);
      var val = add(W[u - 16], s0, W[u - 7], s1);
      W[u] = val;
      schedule[u] = {
        t: u, kind: 'computed', value: val,
        parts: {
          w16: W[u - 16], s0: s0, w7: W[u - 7], s1: s1,
          s0Input: W[u - 15], s1Input: W[u - 2],
          s0Rot7: rotr(W[u - 15], 7), s0Rot18: rotr(W[u - 15], 18), s0Shr3: shr(W[u - 15], 3),
          s1Rot17: rotr(W[u - 2], 17), s1Rot19: rotr(W[u - 2], 19), s1Shr10: shr(W[u - 2], 10)
        }
      };
    }

    // ---- 64 轮压缩 ----
    var a = startH[0], b = startH[1], c = startH[2], d = startH[3];
    var e = startH[4], f = startH[5], g = startH[6], h = startH[7];
    var rounds = [];
    for (var r = 0; r < 64; r++) {
      var S1 = bigSigma1(e);
      var chv = ch(e, f, g);
      var temp1 = add(h, S1, chv, K[r], W[r]);
      var S0 = bigSigma0(a);
      var mjv = maj(a, b, c);
      var temp2 = add(S0, mjv);
      var next = {
        a: add(temp1, temp2), // new a = T1 + T2
        b: a, c: b, d: c,
        e: add(d, temp1),
        f: e, g: f, h: g
      };
      rounds.push({
        t: r,
        before: [a, b, c, d, e, f, g, h],
        K: K[r], W: W[r],
        S1: S1, ch: chv, temp1: temp1,
        S0: S0, maj: mjv, temp2: temp2,
        after: [next.a, next.b, next.c, next.d, next.e, next.f, next.g, next.h],
        detail: {
          S1Rot6: rotr(e, 6), S1Rot11: rotr(e, 11), S1Rot25: rotr(e, 25),
          S0Rot2: rotr(a, 2), S0Rot13: rotr(a, 13), S0Rot22: rotr(a, 22),
          notE: (~e) >>> 0, eAndF: (e & f) >>> 0, notEAndG: (~e & g) >>> 0,
          aAndB: (a & b) >>> 0, aAndC: (a & c) >>> 0, bAndC: (b & c) >>> 0
        }
      });
      a = next.a; b = next.b; c = next.c; d = next.d;
      e = next.e; f = next.f; g = next.g; h = next.h;
    }

    var endH = [
      add(startH[0], a), add(startH[1], b), add(startH[2], c), add(startH[3], d),
      add(startH[4], e), add(startH[5], f), add(startH[6], g), add(startH[7], h)
    ];

    return {
      index: blockIndex,
      bytes: blockBytes,
      words: W.slice(0, 16),
      schedule: schedule,
      rounds: rounds,
      startH: startH.slice(),
      workingEnd: [a, b, c, d, e, f, g, h],
      endH: endH
    };
  }

  /** 生成整个输入的完整计算轨迹 */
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

  /** 便捷:直接算最终摘要(与 buildTrace().finalHash 一致) */
  function sha256Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    H0: H0, K: K,
    rotr: rotr, shr: shr, add: add,
    bigSigma0: bigSigma0, bigSigma1: bigSigma1,
    smallSigma0: smallSigma0, smallSigma1: smallSigma1,
    ch: ch, maj: maj,
    hex32: hex32, hex8: hex8,
    padMessage: padMessage,
    processBlock: processBlock,
    buildTrace: buildTrace,
    sha256Hex: sha256Hex
  };
});