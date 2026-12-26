const test = require('node:test');
const assert = require('node:assert/strict');
const { buildActionPlan } = require('../src/intel/action-plan');
const { normalizeBreach } = require('../src/feeds/hibp-breaches');

const SAMPLE_BREACHES = [
    normalizeBreach({ Name: 'LinkedIn', Title: 'LinkedIn', Domain: 'linkedin.com', BreachDate: '2012-05-05', PwnCount: 164611595, DataClasses: ['Email addresses', 'Passwords'] }),
    normalizeBreach({ Name: 'MGM', Title: 'MGM Resorts', Domain: 'mgmresorts.com', BreachDate: '2019-07-01', PwnCount: 10600000, DataClasses: ['Email addresses', 'Phone numbers', 'Physical addresses'] }),
    normalizeBreach({ Name: 'MinorSite', Title: 'MinorSite', Domain: 'minorsite.example', BreachDate: '2022-01-01', PwnCount: 5000, DataClasses: ['Email addresses', 'Time zones'] })
];

test('buildActionPlan prioriza immediate, high, monitor y clean', () => {
    const plan = buildActionPlan(['LinkedIn', 'MGM Resorts', 'MinorSite', 'NoBreachApp'], SAMPLE_BREACHES);
    assert.equal(plan.summary.immediateCount, 1);
    assert.equal(plan.summary.highCount, 1);
    assert.equal(plan.summary.monitorCount, 1);
    assert.equal(plan.summary.cleanCount, 1);

    assert.equal(plan.immediate[0].title, 'LinkedIn');
    assert.ok(plan.immediate[0].securityLinks.passwordUrl.includes('linkedin.com'));
    assert.equal(plan.high[0].title, 'MGM Resorts');
    assert.equal(plan.monitor[0].title, 'MinorSite');
    assert.equal(plan.clean[0].service, 'NoBreachApp');
});
