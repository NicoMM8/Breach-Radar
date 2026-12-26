const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { escapeHtml, stripHtmlSafe, safePathJoin, sanitizeCsvCell, isValidSha1Prefix, isSafeHttpUrl } = require('../src/utils/security');

test('escapeHtml y stripHtmlSafe neutralizan etiquetas y scripts', () => {
    assert.equal(escapeHtml('<img src=x onerror="1">'), '&lt;img src=x onerror=&quot;1&quot;&gt;');
    assert.equal(stripHtmlSafe('<p>Hola <script>alert(1)</script><b>mundo</b></p>'), 'Hola mundo');
});

test('safePathJoin bloquea path traversal', () => {
    const base = path.resolve('public');
    assert.equal(safePathJoin(base, 'index.html'), path.join(base, 'index.html'));
    assert.throws(() => safePathJoin(base, '../package.json'), /Path traversal/);
});

test('sanitizeCsvCell protege contra formula injection', () => {
    assert.equal(sanitizeCsvCell('=1+1'), "'=1+1");
    assert.equal(sanitizeCsvCell('a, "b"'), '"a, ""b"""');
});

test('isValidSha1Prefix y isSafeHttpUrl validan estrictamente', () => {
    assert.equal(isValidSha1Prefix('5baa6'), true);
    assert.equal(isValidSha1Prefix('5baa61'), false);
    assert.equal(isSafeHttpUrl('https://example.com'), true);
    assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
});
