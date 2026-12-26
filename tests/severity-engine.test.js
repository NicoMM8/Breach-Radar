const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateBreachSeverity, classifyDataClass, SEVERITY_LEVELS } = require('../src/intel/severity-engine');

test('classifyDataClass traduce y clasifica correctamente los 4 niveles', () => {
    assert.equal(classifyDataClass('Passwords').level, SEVERITY_LEVELS.CRITICAL);
    assert.equal(classifyDataClass('Passwords').es, 'Contraseñas');
    assert.equal(classifyDataClass('Historical passwords').level, SEVERITY_LEVELS.CRITICAL);
    assert.equal(classifyDataClass('Historical passwords').es, 'Contraseñas históricas');
    assert.equal(classifyDataClass('Warranty claims').es, 'Reclamaciones de garantía');
    assert.equal(classifyDataClass('AI prompts').es, 'Consultas a IA');
    assert.equal(classifyDataClass('Financial transactions').level, SEVERITY_LEVELS.CRITICAL);
    assert.equal(classifyDataClass('Phone numbers').level, SEVERITY_LEVELS.HIGH);
    assert.equal(classifyDataClass('Email addresses').level, SEVERITY_LEVELS.MODERATE);
    assert.equal(classifyDataClass('Time zones').level, SEVERITY_LEVELS.LOW);
});

test('evaluateBreachSeverity marca CRITICAL y mustChangePassword ante contraseñas/tarjetas', () => {
    const res = evaluateBreachSeverity(['Passwords', 'Credit cards', 'Email addresses']);
    assert.equal(res.severity, SEVERITY_LEVELS.CRITICAL);
    assert.equal(res.mustChangePassword, true);
    assert.ok(res.score >= 70);
    assert.ok(res.recommendations.some(r => /contraseña/i.test(r)));
    assert.ok(res.recommendations.some(r => /tarjeta|bancarios/i.test(r)));
});

test('evaluateBreachSeverity marca HIGH sin cambio urgente si solo filtra teléfono/dirección', () => {
    const res = evaluateBreachSeverity(['Phone numbers', 'Physical addresses', 'Email addresses']);
    assert.equal(res.severity, SEVERITY_LEVELS.HIGH);
    assert.equal(res.mustChangePassword, false);
    assert.ok(res.recommendations.some(r => /SMS/i.test(r)));
});

test('evaluateBreachSeverity marca LOW en brechas menores', () => {
    const res = evaluateBreachSeverity(['Browser user agent details', 'Time zones']);
    assert.equal(res.severity, SEVERITY_LEVELS.LOW);
    assert.equal(res.mustChangePassword, false);
});
