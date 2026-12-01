const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const rev = fs.readFileSync('.build-rev', 'utf8').trim();
fs.writeFileSync('dist/app.js', 'console.log(' + JSON.stringify(rev) + ');\n');
console.log('build ok ' + rev);
