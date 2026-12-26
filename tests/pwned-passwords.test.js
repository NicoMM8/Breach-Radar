const test = require('node:test');
const assert = require('node:assert/strict');
const { parseRangeResponse, fetchRangeByPrefix } = require('../src/feeds/pwned-passwords');

test('parseRangeResponse parsea líneas SUFFIX:COUNT válidas y descarta padding 0', () => {
    const suffixA = 'A'.repeat(35);
    const suffixB = 'B'.repeat(35);
    const parsed = parseRangeResponse(`${suffixA}:42\r\n${suffixB}:0\r\nINVALID:10`);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].suffix, suffixA);
    assert.equal(parsed[0].count, 42);
});

test('fetchRangeByPrefix rechaza cualquier entrada que no sea prefijo SHA-1 de 5 hex', async () => {
    await assert.rejects(() => fetchRangeByPrefix('password123'), /Prefijo SHA-1 inválido/);
    await assert.rejects(() => fetchRangeByPrefix('1234'), /Prefijo SHA-1 inválido/);
    await assert.rejects(() => fetchRangeByPrefix('ZZZZZ'), /Prefijo SHA-1 inválido/);
});
