/*
 * BLAKE3 step-by-step computation engine (pure JS, no dependencies).
 * Browser: window.BLAKE3Viz   Node: module.exports
 *
 * buildTrace(inputBytes) returns the full computation trace:
 *   { inputBytes, byteLen, chunkCount,
 *     chunks:  [ { index, counter, byteLen, bytes, blocks: [compression], cv } ],
 *     parents: [ { index, left, right, chunkRange, compression, cv, isRoot } ],
 *     root:    { kind: 'block'|'parent', chunkIndex, blockIndex, parentIndex },
 *     finalHash, finalWords }
 *
 * A compression record (chunk block or parent node):
 *   { kind, flags, flagNames, counter, dataLen, bytes[64], words[16], cv[8],
 *     stateInit[16], rounds: [ { round, order[16], gSteps[8] } ],
 *     stateFinal[16], output[16], cvOut[8] }
 *
 * Reference: BLAKE3 spec (https://github.com/BLAKE3-team/BLAKE3-specs).
 * Hash mode only (no key / context), 32-byte output. All 32-bit arithmetic
 * is normalized with `>>> 0`. Message words and CV bytes are little-endian.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BLAKE3Viz = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // IV = the SHA-256 initial chaining values (BLAKE3 reuses them).
  var IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

  // Message word permutation applied between rounds.
  var MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

  var CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8;
  var CHUNK_LEN = 1024, BLOCK_LEN = 64;

  // The 8 g calls of one round: 4 column then 4 diagonal (indices into state[16]).
  var G_POS = [
    [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
    [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]
  ];
  var G_KIND = ['column', 'column', 'column', 'column',
                'diagonal', 'diagonal', 'diagonal', 'diagonal'];

  function add() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s >>> 0;
  }
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function hex32(x) { return (x >>> 0).toString(16).padStart(8, '0'); }
  function hex8(x) { return (x & 0xff).toString(16).padStart(2, '0'); }

  function flagNames(f) {
    var n = [];
    if (f & CHUNK_START) n.push('CHUNK_START');
    if (f & CHUNK_END) n.push('CHUNK_END');
    if (f & PARENT) n.push('PARENT');
    if (f & ROOT) n.push('ROOT');
    return n;
  }

  function wordsToBytes(words) {
    var out = [];
    for (var i = 0; i < words.length; i++) {
      var x = words[i] >>> 0;
      out.push(x & 0xff, (x >>> 8) & 0xff, (x >>> 16) & 0xff, (x >>> 24) & 0xff);
    }
    return out;
  }
  function serializeLE(words) { return wordsToBytes(words).map(hex8).join(''); }

  /**
   * The BLAKE3 g mixing function, recording every intermediate:
   *   a = a + b + mx;  d = ROTR16(d ^ a)
   *   c = c + d;       b = ROTR12(b ^ c)
   *   a = a + b + my;  d = ROTR8(d ^ a)
   *   c = c + d;       b = ROTR7(b ^ c)
   * Mutates the four state words in place.
   */
  function g(s, a, b, c, d, mx, my) {
    var det = {};
    det.s1 = add(s[a], s[b]);
    s[a] = add(det.s1, mx);
    det.x1 = (s[d] ^ s[a]) >>> 0;
    s[d] = rotr(det.x1, 16);
    det.a1 = s[a]; det.d1 = s[d];
    s[c] = add(s[c], s[d]);
    det.x2 = (s[b] ^ s[c]) >>> 0;
    s[b] = rotr(det.x2, 12);
    det.c1 = s[c]; det.b1 = s[b];
    det.s3 = add(s[a], s[b]);
    s[a] = add(det.s3, my);
    det.x3 = (s[d] ^ s[a]) >>> 0;
    s[d] = rotr(det.x3, 8);
    det.a2 = s[a]; det.d2 = s[d];
    s[c] = add(s[c], s[d]);
    det.x4 = (s[b] ^ s[c]) >>> 0;
    s[b] = rotr(det.x4, 7);
    det.c2 = s[c]; det.b2 = s[b];
    return det;
  }

  /**
   * One full compression: 7 rounds × 8 g calls on a 16-word state.
   * blockBytes: 64 bytes (zero-padded); cv: 8-word chaining value;
   * counter: chunk index (0 for parents); dataLen: real bytes in block;
   * flags: CHUNK_START / CHUNK_END / PARENT / ROOT bitmask.
   */
  function compress(blockBytes, cv, counter, flags, dataLen, kind) {
    var M = new Array(16);
    for (var t = 0; t < 16; t++) {
      M[t] = ((blockBytes[t * 4 + 3] << 24) | (blockBytes[t * 4 + 2] << 16) |
              (blockBytes[t * 4 + 1] << 8) | blockBytes[t * 4]) >>> 0;
    }
    // state = cv[0..7] ‖ IV[0..3] ‖ counter_lo ‖ counter_hi ‖ block_len ‖ flags
    var s = cv.slice(0, 8).concat([
      IV[0], IV[1], IV[2], IV[3],
      counter >>> 0, Math.floor(counter / 0x100000000) >>> 0,
      dataLen, flags
    ]);
    var stateInit = s.slice();
    var m = M.slice();
    var order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    var rounds = [];
    for (var r = 0; r < 7; r++) {
      var gSteps = [];
      for (var k = 0; k < 8; k++) {
        var pos = G_POS[k];
        var before = s.slice();
        var mx = m[2 * k], my = m[2 * k + 1];
        var det = g(s, pos[0], pos[1], pos[2], pos[3], mx, my);
        gSteps.push({
          g: k, kind: G_KIND[k],
          a: pos[0], b: pos[1], c: pos[2], d: pos[3],
          mx: mx, my: my, mxIdx: order[2 * k], myIdx: order[2 * k + 1],
          before: before, after: s.slice(), detail: det
        });
      }
      rounds.push({ round: r, order: order.slice(), gSteps: gSteps });
      var nm = new Array(16), no = new Array(16);
      for (var p = 0; p < 16; p++) {
        nm[p] = m[MSG_PERMUTATION[p]];
        no[p] = order[MSG_PERMUTATION[p]];
      }
      m = nm; order = no;
    }
    // Feed-forward: out[i] = s[i] ^ s[i+8]; out[i+8] = s[i+8] ^ cv[i].
    var output = new Array(16);
    for (var i = 0; i < 8; i++) {
      output[i] = (s[i] ^ s[i + 8]) >>> 0;
      output[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
    }
    return {
      kind: kind, flags: flags, flagNames: flagNames(flags),
      counter: counter, dataLen: dataLen,
      bytes: blockBytes.slice(), words: M, cv: cv.slice(),
      stateInit: stateInit, rounds: rounds,
      stateFinal: s.slice(), output: output, cvOut: output.slice(0, 8)
    };
  }

  /** One chunk (≤1024 bytes) → up to 16 chained block compressions. */
  function processChunk(chunkBytes, chunkIndex, rootOnLastBlock) {
    var blocks = [];
    var cv = IV.slice();
    var blockCount = Math.max(1, Math.ceil(chunkBytes.length / BLOCK_LEN));
    for (var b = 0; b < blockCount; b++) {
      var raw = chunkBytes.slice(b * BLOCK_LEN, b * BLOCK_LEN + BLOCK_LEN);
      var dataLen = raw.length;
      var padded = raw.slice();
      while (padded.length < BLOCK_LEN) padded.push(0);
      var flags = 0;
      if (b === 0) flags |= CHUNK_START;
      if (b === blockCount - 1) {
        flags |= CHUNK_END;
        if (rootOnLastBlock) flags |= ROOT;
      }
      var comp = compress(padded, cv, chunkIndex, flags, dataLen, 'chunk');
      comp.chunkIndex = chunkIndex;
      comp.blockIndex = b;
      blocks.push(comp);
      cv = comp.cvOut;
    }
    return {
      index: chunkIndex, counter: chunkIndex,
      byteLen: chunkBytes.length, bytes: chunkBytes,
      blocks: blocks, cv: cv
    };
  }

  function buildTrace(inputBytes) {
    var bytes = Array.prototype.slice.call(inputBytes);
    var chunkCount = Math.max(1, Math.ceil(bytes.length / CHUNK_LEN));
    var chunks = [];
    for (var i = 0; i < chunkCount; i++) {
      chunks.push(processChunk(bytes.slice(i * CHUNK_LEN, (i + 1) * CHUNK_LEN), i, chunkCount === 1));
    }

    var parents = [];
    function cvOf(desc) {
      return desc.kind === 'chunk' ? chunks[desc.index].cv : parents[desc.index].cv;
    }
    // BLAKE3 tree shape: the left subtree is the largest power-of-two chunk
    // count strictly smaller than the total. Parents are recorded in
    // evaluation (post) order; only the topmost node carries ROOT.
    function buildParents(start, count, isRoot) {
      if (count === 1) return { kind: 'chunk', index: start };
      var split = 1;
      while (split * 2 < count) split *= 2;
      var left = buildParents(start, split, false);
      var right = buildParents(start + split, count - split, false);
      var blockBytes = wordsToBytes(cvOf(left)).concat(wordsToBytes(cvOf(right)));
      var flags = PARENT | (isRoot ? ROOT : 0);
      var comp = compress(blockBytes, IV.slice(), 0, flags, BLOCK_LEN, 'parent');
      var node = {
        index: parents.length, left: left, right: right,
        chunkRange: [start, start + count],
        compression: comp, cv: comp.cvOut, isRoot: isRoot
      };
      comp.parentIndex = node.index;
      parents.push(node);
      return { kind: 'parent', index: node.index };
    }

    var root;
    if (chunkCount === 1) {
      root = { kind: 'block', chunkIndex: 0, blockIndex: chunks[0].blocks.length - 1 };
    } else {
      root = buildParents(0, chunkCount, true);
    }
    var finalWords = root.kind === 'block'
      ? chunks[root.chunkIndex].blocks[root.blockIndex].cvOut
      : parents[root.index].cv;
    return {
      inputBytes: bytes, byteLen: bytes.length, chunkCount: chunkCount,
      chunks: chunks, parents: parents, root: root,
      finalHash: serializeLE(finalWords), finalWords: finalWords.slice()
    };
  }

  function blake3Hex(inputBytes) { return buildTrace(inputBytes).finalHash; }

  return {
    IV: IV, MSG_PERMUTATION: MSG_PERMUTATION,
    CHUNK_START: CHUNK_START, CHUNK_END: CHUNK_END, PARENT: PARENT, ROOT: ROOT,
    CHUNK_LEN: CHUNK_LEN, BLOCK_LEN: BLOCK_LEN,
    G_POS: G_POS, G_KIND: G_KIND,
    add: add, rotr: rotr, hex32: hex32, hex8: hex8,
    flagNames: flagNames, wordsToBytes: wordsToBytes, serializeLE: serializeLE,
    g: g, compress: compress, processChunk: processChunk,
    buildTrace: buildTrace, blake3Hex: blake3Hex
  };
});
