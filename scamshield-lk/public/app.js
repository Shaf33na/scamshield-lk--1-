/* ScamShield LK - Presentation layer. All output is built with textContent (no HTML sinks). */
(function () {
  'use strict';
  var UI = {
    en: { title: 'ScamShield LK', tag: 'Got a strange message? Paste it here and find out if it is a scam.', label: 'Paste the message or link here',
      privacy: 'Private: your message is checked on this phone only. Nothing is sent anywhere. Please do not paste full account statements.',
      check: 'Check this message', example: 'Try an example scam', clear: 'Clear', lang: 'සිංහල', whatToDo: 'What to do now', why: 'Why we say this',
      links: 'Links found', none: 'No warning signs were listed.', limit: 'ScamShield LK is a student prototype. It can miss new scams and can sometimes warn about genuine messages.',
      score: 'Risk score' },
    si: { title: 'ScamShield LK', tag: 'අමුතු පණිවිඩයක් ලැබුණාද? මෙහි අලවා එය වංචාවක්දැයි බලන්න.', label: 'පණිවිඩය හෝ සබැඳිය මෙහි අලවන්න',
      privacy: 'පෞද්ගලිකයි: ඔබේ පණිවිඩය පරීක්ෂා කරන්නේ මෙම දුරකථනයේම පමණි. කිසිවක් කොතැනකටවත් නොයැවේ. කරුණාකර සම්පූර්ණ ගිණුම් ප්‍රකාශන නොඅලවන්න.',
      check: 'පණිවිඩය පරීක්ෂා කරන්න', example: 'උදාහරණ වංචාවක් බලන්න', clear: 'මකන්න', lang: 'English', whatToDo: 'දැන් කළ යුතු දේ', why: 'අපි මෙසේ කියන්නේ ඇයි',
      links: 'හමු වූ සබැඳි', none: 'අනතුරු ඇඟවීම් කිසිවක් ලැයිස්තුගත කර නැත.', limit: 'ScamShield LK යනු ශිෂ්‍ය මූලාකෘතියකි. එයට නව වංචා මඟ හැරිය හැකි අතර සමහර විට සැබෑ පණිවිඩ ගැනද අවවාද කළ හැක.',
      score: 'අවදානම් ලකුණු' }
  };
  var EXAMPLE = 'URGENT: Your Commercial Bank account has been suspended. Verify your details within 24 hours to avoid closure: http://commercialbank-verify.xyz/login . Reply with the OTP you receive.';
  var lang = 'en', last = null;
  var $ = function (id) { return document.getElementById(id); };
  var msg = $('msg'), result = $('result');

  function el(tag, text, cls) { var e = document.createElement(tag); if (text) e.textContent = text; if (cls) e.className = cls; return e; }

  function applyLang() {
    var t = UI[lang];
    document.documentElement.lang = lang === 'si' ? 'si' : 'en';
    $('title').textContent = t.title; $('tagline').textContent = t.tag; $('inputLabel').textContent = t.label;
    $('privacy').textContent = t.privacy; $('checkBtn').textContent = t.check; $('exampleBtn').textContent = t.example;
    $('clearBtn').textContent = t.clear; $('langBtn').textContent = t.lang; $('limit').textContent = t.limit;
    render();
  }

  function render() {
    var t = UI[lang], r = last, box, ol, ul, i, li;
    while (result.firstChild) result.removeChild(result.firstChild);
    if (!r) { result.hidden = true; result.className = 'result'; return; }
    result.hidden = false;
    if (!r.ok) { result.className = 'result'; result.appendChild(el('p', r.message[lang], 'verdict')); return; }
    result.className = 'result ' + r.level;
    result.appendChild(el('p', r.verdict[lang], 'verdict'));
    result.appendChild(el('p', t.score + ': ' + r.score + ' / 100'));
    if (r.redaction.notice) result.appendChild(el('p', r.redaction.notice[lang], 'notice'));
    if (r.truncatedNotice) result.appendChild(el('p', r.truncatedNotice[lang], 'notice'));
    // answer first: what to do
    result.appendChild(el('h2', t.whatToDo));
    ol = document.createElement('ol');
    for (i = 0; i < r.advice.length; i++) ol.appendChild(el('li', r.advice[i][lang]));
    result.appendChild(ol);
    // then why
    result.appendChild(el('h2', t.why));
    if (!r.reasons.length) result.appendChild(el('p', t.none));
    ul = document.createElement('ul');
    for (i = 0; i < r.reasons.length; i++) {
      li = document.createElement('li');
      li.appendChild(el('strong', r.reasons[i][lang].h));
      li.appendChild(document.createElement('br'));
      li.appendChild(document.createTextNode(r.reasons[i][lang].t));
      if (r.reasons[i].detail) { li.appendChild(document.createTextNode(' ')); li.appendChild(el('span', '(' + r.reasons[i].detail + ')', 'host')); }
      ul.appendChild(li);
    }
    result.appendChild(ul);
    if (r.disclaimer) result.appendChild(el('p', r.disclaimer[lang], 'notice'));
  }

  $('checkBtn').addEventListener('click', function () { last = ScamEngine.analyse(msg.value); render(); result.scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  $('exampleBtn').addEventListener('click', function () { msg.value = EXAMPLE; last = ScamEngine.analyse(EXAMPLE); render(); });
  $('clearBtn').addEventListener('click', function () { msg.value = ''; last = null; render(); msg.focus(); });
  $('langBtn').addEventListener('click', function () { lang = lang === 'en' ? 'si' : 'en'; applyLang(); });  // text + result are kept
  applyLang();
})();
