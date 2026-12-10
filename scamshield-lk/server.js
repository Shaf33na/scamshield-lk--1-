'use strict';
// Zero-dependency static server that sends strict security headers (hosted mode).  Usage: node server.js [port]
var http = require('http'), fs = require('fs'), path = require('path');
var ROOT = path.join(__dirname, 'public'), PORT = +process.argv[2] || 8000;
var TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
http.createServer(function (req, res) {
  var p = decodeURIComponent((req.url || '/').split('?')[0]); if (p === '/') p = '/index.html';
  var f = path.normalize(path.join(ROOT, p));
  if (f.indexOf(ROOT) !== 0 || !TYPES[path.extname(f)]) { res.writeHead(404); return res.end('Not found'); }
  fs.readFile(f, function (e, d) {
    if (e) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(f)], 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" });
    res.end(d);
  });
}).listen(PORT, '127.0.0.1', function () { console.log('ScamShield LK running at http://localhost:' + PORT); });
