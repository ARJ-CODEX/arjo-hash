'use strict';
/* SHA-3/BLAKE2 are implemented in JS because Electron's BoringSSL lacks
   them. These tests cross-check every JS hasher (and manual HMAC) against
   Node/OpenSSL with adversarial chunk splits — the exact failure mode a
   streaming implementation gets wrong. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const engine = require('../src/engine.js');

const JS_IDS = ['sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'blake2s256', 'blake2b512'];

function seededRandom(seedStart) {
  let seed = seedStart;
  return () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed; };
}

for (const id of JS_IDS) {
  test(id + ': random data, random chunk splits match OpenSSL', () => {
    const rnd = seededRandom(4242);
    for (const size of [0, 1, 55, 56, 63, 64, 65, 71, 72, 73, 103, 104, 105,
      127, 128, 129, 135, 136, 137, 143, 144, 145, 200, 1000, 65537]) {
      const data = crypto.randomBytes(size);
      const h = engine.createHasher(id);
      let i = 0;
      while (i < data.length) {
        const n = 1 + (rnd() % 300);
        h.update(data.subarray(i, i + n));
        i += n;
      }
      if (size === 0) h.update(Buffer.alloc(0));
      assert.equal(h.digestHex(), crypto.createHash(id).update(data).digest('hex'),
        id + ' size ' + size);
    }
  });

  test(id + ': HMAC (short, block-size and over-long keys) matches OpenSSL', () => {
    const data = crypto.randomBytes(5000);
    for (const keyLen of [1, 16, 64, 72, 128, 136, 144, 200]) {
      const key = crypto.randomBytes(keyLen);
      const mine = engine.createHmacHasher(id, key).update(data).digestHex();
      const ref = crypto.createHmac(id, key).update(data).digest('hex');
      assert.equal(mine, ref, id + ' keyLen ' + keyLen);
    }
  });

  test(id + ': finalized hasher refuses reuse', () => {
    const h = engine.createHasher(id);
    h.update(Buffer.from('abc'));
    h.digestHex();
    assert.throws(() => h.update(Buffer.from('x')));
    assert.throws(() => h.digestHex());
  });
}

test('native ids still route to crypto and match', () => {
  for (const id of ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512']) {
    const data = crypto.randomBytes(10000);
    assert.equal(engine.createHasher(id).update(data).digestHex(),
      crypto.createHash(id).update(data).digest('hex'), id);
  }
});
