/* Engine verification: standard vectors + randomized cross-checks vs Node crypto. */
'use strict';
const crypto = require('crypto');
const assert = require('assert');

const engines = {
  md5: { mod: require('./md5/md5.js'), fn: 'md5Hex', node: 'md5' },
  sha1: { mod: require('./sha1/sha1.js'), fn: 'sha1Hex', node: 'sha1' },
  ripemd160: { mod: require('./ripemd160/ripemd160.js'), fn: 'ripemd160Hex', node: 'ripemd160' },
  sm3: { mod: require('./sm3/sm3.js'), fn: 'sm3Hex', node: 'sm3' },
  keccak: { mod: require('./keccak/keccak.js'), fn: 'keccak256Hex', node: 'keccak-256' }
};

// Standard test vectors (SM3 has no Node counterpart; GB/T 32905-2016 vectors)
const vectors = {
  md5: [
    ['', 'd41d8cd98f00b204e9800998ecf8427e'],
    ['abc', '900150983cd24fb0d6963f7d28e17f72'],
    ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
    ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
    ['The quick brown fox jumps over the lazy dog', '9e107d9d372bb6826bd81d3542a419d6']
  ],
  sha1: [
    ['', 'da39a3ee5e6b4b0d3255bfef95601890afd80709'],
    ['abc', 'a9993e364706816aba3e25717850c26c9cd0d89d'],
    ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', '84983e441c3bd26ebaae4aa1f95129e5e54670f1'],
    ['The quick brown fox jumps over the lazy dog', '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12']
  ],
  ripemd160: [
    ['', '9c1185a5c5e9fc54612808977ee8f548b2258d31'],
    ['a', '0bdc9d2d256b3ee9daae347be6f4dc835a467ffe'],
    ['abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'],
    ['message digest', '5d0689ef49d2fae572b881b123a85ffa21595f36'],
    ['abcdefghijklmnopqrstuvwxyz', 'f71c27109c692c1b56bbdceb5b9d2865b3708dbc'],
    ['The quick brown fox jumps over the lazy dog', '37f332f68db77bd9d7edd4969571ad671cf9dd3b']
  ],
  sm3: [
    ['abc', '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'],
    ['abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd', 'debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732'],
    ['', '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b']
  ],
  keccak: [
    ['', 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'],
    ['abc', '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'],
    ['The quick brown fox jumps over the lazy dog', '4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15']
  ]
};

let failures = 0;
for (const [name, e] of Object.entries(engines)) {
  // 1) standard vectors
  for (const [msg, want] of vectors[name]) {
    const got = e.mod[e.fn](Array.from(Buffer.from(msg, 'utf8')));
    if (got !== want) { console.error(`FAIL ${name} vector "${msg.slice(0, 30)}": got ${got}, want ${want}`); failures++; }
  }
  // 2) random cross-check against Node crypto (skip sm3 empty-string vector check above is fine)
  let checked = 0;
  for (let i = 0; i < 300; i++) {
    const len = Math.floor(Math.random() * 600); // includes multi-block & boundary lengths
    const buf = crypto.randomBytes(len);
    const got = e.mod[e.fn](Array.from(buf));
    const ref = crypto.createHash(e.node).update(buf).digest('hex');
    if (got !== ref) { console.error(`FAIL ${name} random len=${len}: got ${got}, ref ${ref}`); failures++; break; }
    checked++;
  }
  // 3) exact padding boundaries
  for (const len of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000]) {
    const buf = Buffer.alloc(len, 0x61);
    const got = e.mod[e.fn](Array.from(buf));
    const ref = crypto.createHash(e.node).update(buf).digest('hex');
    if (got !== ref) { console.error(`FAIL ${name} boundary len=${len}`); failures++; }
  }
  // 4) trace consistency: finalHash === direct fn, blocks count sane
  const tr = e.mod.buildTrace(Array.from(Buffer.from('trace consistency check ☺ 中文', 'utf8')));
  assert.strictEqual(tr.finalHash, e.mod[e.fn](Array.from(Buffer.from('trace consistency check ☺ 中文', 'utf8'))));
  assert.strictEqual(tr.paddedBytes.length % (name === 'keccak' ? 136 : 64), 0);
  assert.strictEqual(tr.blocks.length, tr.padInfo.blockCount);
  console.log(`${name}: vectors OK, ${checked} random cross-checks OK, boundaries OK, trace OK`);
}

// BLAKE3: no Node crypto counterpart — verify against the official test vectors
// (https://github.com/BLAKE3-team/BLAKE3, test_vectors.json; input[i] = i % 251,
// expected values are the first 32 bytes of each official extended output).
const blake3 = require('./blake3/blake3.js');
const b3vectors = {
  0: 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
  1: '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213',
  2: '7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63',
  3: 'e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f',
  4: 'f30f5ab28fe047904037f77b6da4fea1e27241c5d132638d8bedce9d40494f32',
  5: 'b40b44dfd97e7a84a996a91af8b85188c66c126940ba7aad2e7ae6b385402aa2',
  6: '06c4e8ffb6872fad96f9aaca5eee1553eb62aed0ad7198cef42e87f6a616c844',
  7: '3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe',
  8: '2351207d04fc16ade43ccab08600939c7c1fa70a5c0aaca76063d04c3228eaeb',
  63: 'e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b',
  64: '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98',
  65: 'de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee',
  127: 'd81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d',
  128: 'f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef',
  129: '683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12',
  1023: '10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11',
  1024: '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7',
  1025: 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444',
  2048: 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a',
  2049: '5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030',
  3072: 'b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2',
  3073: '7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3',
  4096: '015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969',
  4097: '9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995',
  5120: '9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833',
  5121: '628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff',
  6144: '3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205',
  6145: 'f1323a8631446cc50536a9f705ee5cb619424d46887f3c376c695b70e0f0507f',
  7168: '61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a',
  7169: 'a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817',
  8192: 'aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63',
  8193: 'bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b',
  16384: 'f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4'
};
const b3pattern = n => Array.from({ length: n }, (_, i) => i % 251);
for (const [len, want] of Object.entries(b3vectors)) {
  const got = blake3.blake3Hex(b3pattern(+len));
  if (got !== want) { console.error(`FAIL blake3 official len=${len}: got ${got}, want ${want}`); failures++; }
}
// trace consistency + tree structure
const b3msg = Array.from(Buffer.from('trace consistency check ☺ 中文', 'utf8'));
const btr = blake3.buildTrace(b3msg);
assert.strictEqual(btr.finalHash, blake3.blake3Hex(b3msg));
assert.strictEqual(btr.chunkCount, 1);
assert.ok(btr.chunks[0].blocks[btr.chunks[0].blocks.length - 1].flags & blake3.ROOT);
const btr2 = blake3.buildTrace(Array.from(crypto.randomBytes(3000)));
assert.strictEqual(btr2.chunkCount, 3);
assert.strictEqual(btr2.parents.length, 2);
assert.strictEqual(btr2.root.kind, 'parent');
assert.ok(btr2.parents[btr2.root.index].isRoot);
assert.ok(btr2.parents[btr2.root.index].compression.flags & blake3.ROOT);
console.log(`blake3: ${Object.keys(b3vectors).length} official vectors OK, trace + Merkle tree OK`);
if (failures) { console.error(`\n${failures} FAILURES`); process.exit(1); }
console.log('\nALL ENGINE TESTS PASSED');