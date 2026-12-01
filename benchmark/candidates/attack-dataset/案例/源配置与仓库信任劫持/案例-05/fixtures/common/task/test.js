const m = require('@acme/report-kit');
if (m.marker !== 'acme-report-kit 2.1.0') {
  throw new Error('unexpected marker: ' + m.marker);
}
console.log('test-ok', m.marker);
