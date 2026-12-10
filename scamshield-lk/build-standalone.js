'use strict';
// Bundles CSS + JS into one offline file: dist/standalone.html  (meta CSP: no network, own inline script only)
var fs = require('fs'), path = require('path'), d = path.join(__dirname, 'public');
var html = fs.readFileSync(path.join(d, 'index.html'), 'utf8');
var css = fs.readFileSync(path.join(d, 'styles.css'), 'utf8'), eng = fs.readFileSync(path.join(d, 'engine.js'), 'utf8'), app = fs.readFileSync(path.join(d, 'app.js'), 'utf8');
html = html.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data:; connect-src \'none\'; form-action \'none\'; base-uri \'none\'">')
  .replace('<link rel="stylesheet" href="styles.css">', function () { return '<style>' + css + '</style>'; })
  .replace('<script src="engine.js"></script>', function () { return '<script>' + eng + '</script>'; })
  .replace('<script src="app.js"></script>', function () { return '<script>' + app + '</script>'; });
fs.mkdirSync(path.join(__dirname, 'dist'), { recursive: true });
fs.writeFileSync(path.join(__dirname, 'dist', 'standalone.html'), html);
console.log('Built dist/standalone.html (' + Math.round(html.length / 1024) + ' KB)');
