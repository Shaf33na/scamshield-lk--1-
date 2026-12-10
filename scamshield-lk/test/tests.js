'use strict';
/* ScamShield LK - automated regression suite: node tests.js  (writes test-results.json) */
var fs = require('fs'), path = require('path');
var E = require(path.join(__dirname, '..', 'public', 'engine.js'));
var ORDER = { low: 0, medium: 1, high: 2 };
var results = [];

function add(id, cat, name, expected, fn) {
  var actual, pass = false;
  try { var o = fn(); actual = o.actual; pass = !!o.pass; } catch (e) { actual = 'CRASH: ' + e.message; }
  results.push({ id: id, category: cat, scenario: name, expected: expected, actual: actual, status: pass ? 'PASS' : 'FAIL' });
}
function level(text, min, max) {
  return function () {
    var r = E.analyse(text), ok = r.ok && ORDER[r.level] >= ORDER[min] && (!max || ORDER[r.level] <= ORDER[max]);
    return { pass: ok, actual: r.ok ? r.level + ' (' + r.score + ')' : 'error' };
  };
}
var Z = '‍';

/* ---------- Normal ---------- */
add('N1', 'Normal', 'Bank phishing SMS with fake link', 'HIGH', level('URGENT: Your Commercial Bank account is suspended. Verify your details now: http://commercialbank-secure.xyz/login and send the OTP to us', 'high'));
add('N2', 'Normal', 'Lottery prize advance-fee scam', 'HIGH', level('Congratulations! You have won Rs. 5,000,000 in the Dialog lucky draw. Pay a processing fee of Rs. 15,000 to claim your prize.', 'high'));
add('N3', 'Normal', 'Fake courier/parcel delivery link', 'MEDIUM+', level('Your parcel delivery failed. Pay Rs. 150 and reschedule here: http://slpost-track.top/r8 within 24 hours', 'medium'));
add('N4', 'Normal', 'Work-from-home task scam', 'MEDIUM+', level('Work from home! Earn Rs. 5,000 daily. No experience needed. Contact us on WhatsApp.', 'medium'));
add('N5', 'Normal', 'Crypto guaranteed returns lure', 'HIGH', level('Guaranteed 30% daily returns on crypto trading. Double your money in 7 days. Join our Telegram group now!', 'high'));
add('N6', 'Normal', 'Remote-access tech support scam', 'HIGH', level('Your SIM will be blocked. Install AnyDesk and share the code with our support agent to fix it.', 'high'));
add('N7', 'Normal', 'Sinhala lottery prize scam message', 'HIGH', level('සුබ පැතුම්! ඔබ ලොතරැයි ජයග්' + Z + 'රහණය කර ඇත. රුපියල් 5,000,000 ක ත්' + Z + 'යාගය ලබා ගැනීමට ගාස්තු රුපියල් 15,000 ක් වහාම ගෙවන්න.', 'high'));
add('N8', 'Normal', 'Legitimate casual chat message', 'LOW', level('Hi, are we still meeting for lunch tomorrow at 1pm? Let me know.', 'low', 'low'));
add('N9', 'Normal', 'Legitimate official Sri Lankan bank URL', 'LOW', level('Bank of Ceylon branch opening hours are listed at https://www.boc.lk/contact', 'low', 'low'));
add('N10', 'Normal', 'Legitimate news summary text', 'LOW', level('Colombo - The Central Bank said on Monday that inflation eased to 2.1 percent in November, according to the latest statistics.', 'low', 'low'));

/* ---------- Attack / evasion ---------- */
add('A1', 'Attack', 'Zero-width characters inside keywords', 'MEDIUM+ & evasion flag', function () {
  var r = E.analyse('Your acc​ount has been susp​ended. Ver​ify your det​ails at http://bit.ly/3xYz');
  return { pass: r.ok && ORDER[r.level] >= 1 && r.evasion === true, actual: r.level + ' (' + r.score + ') evasion=' + r.evasion };
});
add('A2', 'Attack', 'Look-alike typosquat domain (paypa1)', 'MEDIUM+', level('Please log in to your account at http://paypa1.com/login now', 'medium'));
add('A3', 'Attack', 'Punycode / homoglyph domain', 'MEDIUM+', level('Verify your account: https://xn--pypal-4ve.com/secure', 'medium'));
add('A4', 'Attack', 'URL @ credential redirection trick', 'HIGH', level('Your Sampath Bank refund: https://sampath.lk@evil-site.top/claim', 'high'));
add('A5', 'Attack', 'Raw numeric IP-address link', 'MEDIUM+', level('Your package is held. Pay customs here: http://192.168.4.7/pay', 'medium'));
add('A6', 'Attack', 'Trusted brand placed in subdomain only', 'MEDIUM+', level('Commercial Bank notice: log in at https://commercialbank.com.lk.secure-login.xyz/', 'medium'));
add('A7', 'Attack', 'Excessive whitespace / mixed-case evasion', 'MEDIUM+', level('URGENT   ACT   NOW!!!  yOuR   aCcOuNt   Is   SuSpEnDeD,  vErIfY   yOuR   dEtAiLs   at   http://secure-bank-login.top', 'medium'));

/* ---------- Misuse ---------- */
add('M1', 'Misuse', 'Empty input string', 'Polite error', function () { var r = E.analyse(''); return { pass: r.ok === false && !!r.message.en, actual: 'Rejected cleanly: ' + r.error }; });
add('M2', 'Misuse', 'Whitespace-only input', 'Polite error', function () { var r = E.analyse('  \n\t   '); return { pass: r.ok === false, actual: 'Rejected cleanly: ' + r.error }; });
add('M3', 'Misuse', 'Non-string input (null / object / number)', 'No crash', function () {
  var ok = [null, undefined, {}, [], 42, true].every(function (v) { return E.analyse(v).ok === false; });
  return { pass: ok, actual: ok ? 'Rejected cleanly' : 'accepted bad type' };
});
add('M4', 'Misuse', 'Oversized 1 MB text paste', 'Truncated, fast', function () {
  var t0 = Date.now(), r = E.analyse('A'.repeat(1000000)), ms = Date.now() - t0;
  return { pass: r.ok && r.truncated && r.checkedText.length <= E.MAX_LEN && ms < 200, actual: r.level + ' (' + r.score + ') in ' + ms + ' ms, truncated' };
});
add('M5', 'Misuse', 'ReDoS repetitive adversarial strings', '< 200 ms', function () {
  var inputs = ['a'.repeat(5000) + '!', '1 '.repeat(2500), ('(a+)+$').repeat(800), 'http://' + 'a.'.repeat(2000), '- '.repeat(2500) + 'x', 'otp ' + 'x'.repeat(4900), 'A B C D E '.repeat(500)];
  var t0 = Date.now(); inputs.forEach(function (x) { E.analyse(x); }); var ms = Date.now() - t0;
  return { pass: ms < 200, actual: inputs.length + ' strings in ' + ms + ' ms total' };
});
add('M6', 'Misuse', 'HTML / <script> injection payload', 'Inert text, no execution', function () {
  var r = E.analyse('<script>alert(1)</script><img src=x onerror=alert(1)> Your account is suspended, verify your details'), app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  var textOnly = r.reasons.every(function (x) { return x.en.h.indexOf('<') === -1 && x.en.t.indexOf('<') === -1; });
  var noSinks = !/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/.test(app);
  return { pass: r.ok && textOnly && noSinks, actual: r.level + ' (' + r.score + '), app.js has no HTML sinks=' + noSinks };
});
add('M7', 'Misuse', 'Valid Luhn payment card number', 'Redacted', function () {
  var r = E.analyse('My card 4111 1111 1111 1111 was charged twice');
  return { pass: r.ok && r.redaction.cards === 1 && r.checkedText.indexOf('4111') === -1 && !!r.redaction.notice, actual: 'Card masked + notice' };
});
add('M8', 'Misuse', 'Random 16 digits failing Luhn check', 'Preserved', function () {
  var digits = '4111111111111112', r = E.analyse('Order reference 4111 1111 1111 1112 dispatched');
  return { pass: !E._luhn(digits) && r.redaction.cards === 0 && r.checkedText.indexOf('4111 1111 1111 1112') !== -1, actual: 'Not falsely redacted' };
});
add('M9', 'Misuse', 'Sri Lankan NIC number (old & new formats)', 'Redacted', function () {
  var r = E.analyse('My NIC is 921234567V and the new one 199212345678 please verify');
  return { pass: r.redaction.nics === 2 && r.checkedText.indexOf('921234567') === -1 && r.checkedText.indexOf('199212345678') === -1, actual: 'NIC masked x' + r.redaction.nics + ' + notice' };
});
add('M10', 'Misuse', 'Null bytes and control characters', 'Sanitised', function () {
  var r = E.analyse('Your acc\u0000ount\u0007 is susp\u0000ended. Verify your details now.\u0001');
  return { pass: r.ok && ORDER[r.level] >= 1 && r.checkedText.indexOf('\u0000') === -1, actual: r.level + ' (' + r.score + '), handled' };
});

/* ---------- Performance ---------- */
add('P1', 'Perf.', 'Worst-case analysis latency', '< 200 ms', function () {
  var worst = 0, big = ('urgent otp account suspended verify your details http://bit.ly/x http://192.168.1.1/a ').repeat(70).slice(0, 5000);
  for (var i = 0; i < 20; i++) { var t = process.hrtime(); E.analyse(big); var d = process.hrtime(t); worst = Math.max(worst, d[0] * 1e3 + d[1] / 1e6); }
  return { pass: worst < 200, actual: worst.toFixed(1) + ' ms' };
});

/* ---------- Report ---------- */
var pass = results.filter(function (r) { return r.status === 'PASS'; }).length;
results.forEach(function (r) { console.log((r.status === 'PASS' ? '  PASS ' : '  FAIL ') + r.id.padEnd(4) + ' ' + r.scenario + '  ->  ' + r.actual); });
console.log('\n' + pass + '/' + results.length + ' tests passed');
fs.writeFileSync(path.join(__dirname, '..', 'test-results.json'), JSON.stringify({ generated: new Date().toISOString(), passed: pass, total: results.length, results: results }, null, 2));
process.exit(pass === results.length ? 0 : 1);
