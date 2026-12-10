/*!
 * ScamShield LK - Detection Engine (engine.js)
 * Shared, identical code for the browser and Node.js. No network, no storage.
 * Pipeline: sanitise -> redact PII -> text rules -> URL inspection -> score -> verdict.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) { module.exports = factory(); }
  else { root.ScamEngine = factory(); }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_LEN = 5000;
  var BANDS = { medium: 25, high: 55 };           // 0-24 low, 25-54 medium, 55-100 high
  var SYNERGY_LINK = 10, SYNERGY_MULTI = 12, EVASION_PENALTY = 15;

  /* ------------------------------------------------------------------ *
   * 1. DECLARATIVE TEXT RULES (NFR8 - add a scam pattern by adding a row)
   *    NOTE: Sinhala patterns are written WITHOUT zero-width-joiners; the
   *    engine removes ZWJ from the text it matches so both spellings work.
   *    All quantifiers are bounded / non-nested => linear, no ReDoS.
   * ------------------------------------------------------------------ */
  var RULES = [
    { id: 'urgency', weight: 12, high: false, link: true,
      patterns: [/\b(urgent(ly)?|immediately|right now|asap|act now|last (chance|warning|notice)|final (notice|warning)|today only|without delay|before midnight|expires? (today|soon|tonight)|within \d{1,2} ?(hours?|hrs?|minutes?|mins?))\b/,
                 /වහාම|ක්ෂණිකව|හදිසි/, /உடனடியாக|அவசர/],
      en: { h: 'It tries to rush you', t: 'Scammers set a short deadline so you act before you think. Real banks and companies rarely demand action within hours.' },
      si: { h: 'ඔබව ඉක්මන් කරවීමට උත්සාහ කරයි', t: 'ඔබ නොසිතා ක්‍රියා කරන ලෙස වංචකයින් කෙටි කාලසීමාවක් දෙයි. සැබෑ බැංකු සහ සමාගම් පැය කිහිපයක් ඇතුළත ක්‍රියා කරන ලෙස කලාතුරකින් ඉල්ලයි.' } },

    { id: 'otp', weight: 40, high: true, link: false,
      patterns: [/\b(otp|one[- ]time (pass(word|code)|pin)|verification code|security code|pin( number)?|cvv|password)\b.{0,40}\b(send|share|give|reply|provide|tell|forward|enter|confirm|read out)\b/,
                 /\b(send|share|give|reply|provide|tell|forward|enter|confirm|read out)\b.{0,40}\b(otp|one[- ]time|pin|cvv|password|verification code|security code)\b/,
                 /(otp|මුරපද|கடவுச்சொல்).{0,30}(එවන්න|දෙන්න|කියන්න|பகிர|அனுப்ப)/],
      unless: /\b(do not|don't|dont|never|not to) (share|disclose|give|tell|reveal)\b/,
      en: { h: 'It asks for a secret code or PIN', t: 'No real bank or company will ever ask you to send or read out an OTP, PIN or password.' },
      si: { h: 'රහස් කේතයක් හෝ PIN අංකයක් ඉල්ලයි', t: 'සැබෑ බැංකුවක් හෝ සමාගමක් OTP, PIN හෝ මුරපදයක් එවන ලෙස හෝ කියන ලෙස කිසිවිටෙක ඉල්ලන්නේ නැත.' } },

    { id: 'suspension', weight: 30, high: true, link: false,
      patterns: [/\b(account|card|sim|number|wallet|service|access|line)\b.{0,40}\b(suspend(ed)?|block(ed)?|clos(ed|ure)|deactivat(ed|ion)|terminat(ed|ion)|restrict(ed)?|lock(ed)?|expire[sd]?|disabled|frozen|freeze)\b/,
                 /\b(suspend|block|deactivat|terminat|lock|disabl|restrict)\w{0,6}\b.{0,30}\b(account|card|sim|wallet)\b/,
                 /අවහිර|අත්හිටු|වසා දමන|முடக்க|தடை/],
      en: { h: 'It threatens to block or close something', t: 'Scammers frighten you with a lost account, card or SIM so that you tap quickly without checking.' },
      si: { h: 'ගිණුමක් හෝ සේවාවක් අවහිර කරන බවට තර්ජනය කරයි', t: 'ගිණුම, කාඩ්පත හෝ SIM එක අහිමි වන බව කියා බිය ගන්වා, පරීක්ෂා නොකර ඉක්මනින් ක්ලික් කරවීමට වංචකයින් උත්සාහ කරයි.' } },

    { id: 'prize', weight: 30, high: true, link: false,
      patterns: [/\b(you (have )?(just )?(won|win)|winner|congratulations|lucky (draw|winner|customer|user)|lottery|jackpot|prize|gift (card|voucher)|free (gift|iphone|data|reload)|claim your (prize|reward|gift))\b/,
                 /ජයග්රහණ|ත්යාග|ලොතරැයි|වාසනාවන්ත/, /பரிசு|வெற்றி|லாட்டரி/],
      en: { h: 'It says you won something', t: 'If you did not enter a draw, you cannot win it. Prize messages are one of the most common tricks.' },
      si: { h: 'ඔබ ත්‍යාගයක් දිනා ඇති බව කියයි', t: 'ඔබ ඉදිරිපත් නොවූ දිනුම් ඇදීමක් ඔබට දිනිය නොහැක. ත්‍යාග පණිවිඩ වඩාත් සුලභ වංචා උපක්‍රමයකි.' } },

    { id: 'advance_fee', weight: 28, high: true, link: false,
      patterns: [/\b(processing|registration|clearance|customs|delivery|handling|admin(istration)?|release|insurance|tax|activation)\s+(fees?|charges?|payments?)\b/,
                 /\b(pay|deposit|transfer|send)\b.{0,40}\b(fees?|charges?|advance|deposit)\b/,
                 /\bfees?\b.{0,30}\bto (claim|receive|release|unlock)\b/,
                 /ගාස්තු|கட்டணம்/],
      en: { h: 'It asks you to pay money first', t: 'Real prizes, jobs and refunds never need you to pay a fee first. Once you pay, the money is gone.' },
      si: { h: 'මුලින් මුදල් ගෙවන ලෙස ඉල්ලයි', t: 'සැබෑ ත්‍යාග, රැකියා හෝ ආපසු ගෙවීම් සඳහා කිසිවිටෙක මුලින් ගාස්තුවක් ගෙවිය යුතු නැත. ගෙවූ පසු මුදල් නැති වේ.' } },

    { id: 'job_lure', weight: 22, high: false, link: false,
      patterns: [/\b(work from home|part[- ]time job|online (task|job)s?|data entry job|no experience (needed|required|necessary)|overseas (job|employment|vacanc(y|ies))|foreign employment|job (offer|vacanc(y|ies))|visa (sponsor\w*|guarantee\w*)|hiring (now|urgently)|easy (money|income))\b/,
                 /\bearn\b.{0,25}\b(daily|per day|a day|weekly|monthly)\b/,
                 /රැකියා|வேலை/],
      en: { h: 'It offers easy money or a job', t: 'High pay for very little work, or a job abroad that needs payment first, is very often a scam.' },
      si: { h: 'පහසුවෙන් මුදල් හෝ රැකියාවක් පොරොන්දු වේ', t: 'ඉතා සුළු වැඩකට ඉහළ ගෙවීමක්, හෝ මුලින් ගෙවිය යුතු විදේශ රැකියාවක් බොහෝවිට වංචාවකි.' } },

    { id: 'investment', weight: 34, high: true, link: false, cumulative: 8, cumulativeCap: 16,
      patterns: [/\b(guaranteed|assured|risk[- ]free|sure)\s+(returns?|profits?|income|payouts?|gains?)\b/,
                 /\bdouble your (money|investment)\b/,
                 /\b\d{1,3} ?% ?(daily|weekly|monthly|returns?|profit)\b/,
                 /\b(crypto|bitcoin|usdt|btc|forex|trading)\b.{0,50}\b(profits?|returns?|daily income|earn)\b/,
                 /\b(usdt|bitcoin)\b/],
      en: { h: 'It promises sure profits', t: 'No real investment can guarantee profit or double your money. Promises like this are a classic scam.' },
      si: { h: 'නියත ලාභයක් පොරොන්දු වේ', t: 'සැබෑ ආයෝජනයකට ලාභය සහතික කිරීමට හෝ ඔබේ මුදල් දෙගුණ කිරීමට නොහැක. මෙවැනි පොරොන්දු සුපුරුදු වංචා උපක්‍රමයකි.' } },

    { id: 'legal_threat', weight: 22, high: false, link: true,
      patterns: [/\b(legal action|court (case|order|notice|summons)|arrest(ed)?|warrant|lawsuit|prosecut\w{0,6}|criminal (case|charge)|summons|traffic fine|unpaid fine|fine (will|of)|penalty (will|of)|face (legal|court|arrest)|police (case|complaint|will)|cid)\b/,
                 /අධිකරණ|නීතිමය|අත්අඩංගුවට/, /நீதிமன்ற|கைது/],
      en: { h: 'It threatens police, court or fines', t: 'Scammers use fear of arrest or fines. Real authorities do not demand payment through a message link.' },
      si: { h: 'පොලිසිය, අධිකරණය හෝ දඩ ගැන තර්ජනය කරයි', t: 'වංචකයින් අත්අඩංගුවට ගැනීමේ හෝ දඩ පැනවීමේ බිය භාවිතා කරයි. සැබෑ බලධාරීන් පණිවිඩ සබැඳි හරහා මුදල් ඉල්ලන්නේ නැත.' } },

    { id: 'secrecy', weight: 15, high: false, link: false,
      patterns: [/\b(do not|don't|dont|never) (tell|inform|discuss|mention)\b/,
                 /\bkeep (this|it) (a )?(secret|confidential|private)\b/,
                 /\b(confidential|secret) (offer|deal|opportunity)\b/, /\bbetween us\b/, /රහසිගතව/],
      en: { h: 'It asks you to keep it secret', t: 'Scammers want you to stay silent so that nobody can warn you in time.' },
      si: { h: 'මෙය රහසක් ලෙස තබා ගන්නැයි ඉල්ලයි', t: 'කිසිවෙකු ඔබට කල් තබා අවවාද නොකරන පරිදි නිහඬව සිටින්නැයි වංචකයින් ඉල්ලයි.' } },

    { id: 'remote_access', weight: 45, high: true, link: false,
      patterns: [/\b(anydesk|team ?viewer|quick ?support|ultraviewer|ammyy|rustdesk|airdroid|remote (access|support|control|desktop)|screen[- ]?shar(e|ing)|install (the |this |our )?(app|apk|application|software))\b/,
                 /\.apk\b/],
      en: { h: 'It asks you to install an app or let someone control your phone', t: 'A stranger who can see or control your phone can empty your bank account within minutes.' },
      si: { h: 'යෙදුමක් ස්ථාපනය කරන ලෙස හෝ ඔබේ දුරකථනය පාලනය කිරීමට ඉඩ දෙන ලෙස ඉල්ලයි', t: 'ඔබේ දුරකථනය බැලීමට හෝ පාලනය කිරීමට හැකි ආගන්තුකයෙකුට විනාඩි කිහිපයකින් ඔබේ බැංකු ගිණුම හිස් කළ හැක.' } },

    { id: 'parcel', weight: 18, high: false, link: false,
      patterns: [/\b(parcel|package|courier|shipment|consignment|delivery|post(al)? (office|service)|customs|tracking)\b.{0,60}\b(failed|held|pending|undelivered|unable|could not|incomplete|address|reschedul\w{0,6}|redeliver\w{0,6}|confirm|update|clearance|detained|unpaid)\b/,
                 /\b(failed|missed|undelivered)\b.{0,20}\b(delivery|parcel|package)\b/, /පාර්සල/],
      en: { h: 'It talks about a parcel or delivery problem', t: 'Fake delivery notices are used to make you tap a link or pay a small fee.' },
      si: { h: 'පාර්සලයක් හෝ බෙදාහැරීමේ ගැටලුවක් ගැන කියයි', t: 'ඔබව සබැඳියක් ක්ලික් කරවීමට හෝ කුඩා ගාස්තුවක් ගෙවීමට සැලැස්වීම සඳහා ව්‍යාජ බෙදාහැරීමේ දැනුම්දීම් භාවිතා කරයි.' } },

    { id: 'refund', weight: 20, high: false, link: false,
      patterns: [/\b(refund|reimburse\w{0,6}|cash ?back|overpa(id|yment)|tax (refund|return)|compensation|unclaimed (funds|money)|rebate)\b/, /ආපසු ගෙවීම/],
      en: { h: 'It promises money back', t: 'Surprise refunds are often bait to get your bank or card details.' },
      si: { h: 'මුදල් ආපසු ලැබෙන බව පොරොන්දු වේ', t: 'හදිසි මුදල් ආපසු ගෙවීම් බොහෝවිට ඔබේ බැංකු හෝ කාඩ්පත් තොරතුරු ලබා ගැනීමේ බෙහෙතකි.' } },

    { id: 'kyc', weight: 28, high: true, link: true,
      patterns: [/\b(verify|update|confirm|re-?activate|validate|re-?validate|complete)\b.{0,40}\b(details|information|account|identity|nic|profile|bank|card|billing|data|kyc)\b/,
                 /\bkyc\b/, /\bidentity verification\b/],
      en: { h: 'It asks you to confirm or update your details', t: 'Banks and companies do not ask you to confirm personal or account details through a message link.' },
      si: { h: 'ඔබේ තොරතුරු තහවුරු කරන ලෙස හෝ යාවත්කාලීන කරන ලෙස ඉල්ලයි', t: 'බැංකු සහ සමාගම් පණිවිඩ සබැඳියක් හරහා පුද්ගලික හෝ ගිණුම් තොරතුරු තහවුරු කරන ලෙස ඉල්ලන්නේ නැත.' } },

    { id: 'platform_redirect', weight: 14, high: false, link: false,
      patterns: [/\b(whatsapp|telegram|signal|viber|imo)\b.{0,40}\b(contact|message|chat|join|group|number|link|click|add|text|dm)\b/,
                 /\b(contact|message|chat|join|text|add)\b.{0,30}\b(on|via|through|at)\s+(whatsapp|telegram|signal|viber|imo)\b/,
                 /\bwa\.me\//, /\bt\.me\//, /chat\.whatsapp\.com/, /\bjoin (our|the) (group|channel)\b/],
      en: { h: 'It pushes you to chat on another app', t: 'Scammers move you to WhatsApp or Telegram, where they are harder to trace.' },
      si: { h: 'වෙනත් යෙදුමක චැට් කරන ලෙස පොළඹවයි', t: 'සොයා ගැනීමට අපහසු WhatsApp හෝ Telegram වෙත ඔබව ගෙන යාමට වංචකයින් උත්සාහ කරයි.' } },

    { id: 'local_cues', weight: 20, high: false, link: false, min: 2,
      patterns: [/ජයග්රහණ|ත්යාග|ලොතරැයි|வெற்றி|பரிசு|லாட்டரி/,           // prize words
                 /ගිණුම|கணக்கு/,                                          // account
                 /අවහිර|අත්හිටු|முடக்க/,                                  // blocked
                 /වහාම|ක්ෂණිකව|உடனடியாக/,                               // immediately
                 /ක්ලික්|கிளிக்/,                                         // click
                 /මුරපද|கடவுச்சொல்/,                                      // password
                 /රුපියල්|ගාස්තු|ඩොලර්|ரூபாய்|கட்டணம்/,                  // money
                 /රැකියා|வேலை/,                                           // job
                 /ලින්ක්|සබැඳිය|இணைப்பு/],                                // link
      en: { h: 'It uses words common in Sinhala and Tamil scam messages', t: 'Words about prizes, accounts, urgent action and payments appear together, as in many local scam messages.' },
      si: { h: 'දේශීය වංචා පණිවිඩවල සුලභ වචන භාවිතා කරයි', t: 'ත්‍යාග, ගිණුම්, හදිසි ක්‍රියා සහ ගෙවීම් පිළිබඳ වචන එකට පෙනේ; බොහෝ දේශීය වංචා පණිවිඩවල මෙය දැකිය හැක.' } }
  ];

  /* ------------------------------------------------------------------ *
   * 2. SRI LANKAN BRAND / OFFICIAL DOMAIN ALLOWLIST (update periodically)
   * ------------------------------------------------------------------ */
  var BRANDS = [
    { key: 'Commercial Bank', re: /\b(commercial ?bank|combank)\b/, domains: ['commercialbank.com.lk', 'combank.lk', 'combank.net'] },
    { key: 'Bank of Ceylon', re: /\b(bank of ceylon|boc)\b/, domains: ['boc.lk'] },
    { key: "People's Bank", re: /\bpeople'?s bank\b/, domains: ['peoplesbank.lk'] },
    { key: 'Sampath Bank', re: /\bsampath\b/, domains: ['sampath.lk'] },
    { key: 'HNB', re: /\b(hnb|hatton national bank)\b/, domains: ['hnb.net', 'hnb.lk'] },
    { key: 'NSB', re: /\b(nsb|national savings bank)\b/, domains: ['nsb.lk'] },
    { key: 'Seylan Bank', re: /\bseylan\b/, domains: ['seylan.lk'] },
    { key: 'DFCC Bank', re: /\bdfcc\b/, domains: ['dfcc.lk'] },
    { key: 'NDB Bank', re: /\bndb\b/, domains: ['ndbbank.com'] },
    { key: 'Nations Trust Bank', re: /\bnations trust\b/, domains: ['nationstrust.com'] },
    { key: 'Pan Asia Bank', re: /\bpan asia\b/, domains: ['pabcbank.com'] },
    { key: 'Union Bank', re: /\bunion bank\b/, domains: ['unionb.com'] },
    { key: 'Dialog', re: /\bdialog\b/, domains: ['dialog.lk'] },
    { key: 'Mobitel', re: /\bmobitel\b/, domains: ['mobitel.lk', 'sltmobitel.lk'] },
    { key: 'SLT', re: /\bslt\b/, domains: ['slt.lk', 'sltmobitel.lk'] },
    { key: 'Hutch', re: /\bhutch\b/, domains: ['hutch.lk'] },
    { key: 'Airtel', re: /\bairtel\b/, domains: ['airtel.lk'] },
    { key: 'Sri Lanka Post', re: /\b(sri lanka post|slpost)\b/, domains: ['slpost.gov.lk', 'slpost.lk'] },
    { key: 'Pronto', re: /\bpronto\b/, domains: ['pronto.lk'] },
    { key: 'Domex', re: /\bdomex\b/, domains: ['domex.lk'] },
    { key: 'DHL', re: /\bdhl\b/, domains: ['dhl.com'] },
    { key: 'FedEx', re: /\bfedex\b/, domains: ['fedex.com'] },
    { key: 'Aramex', re: /\baramex\b/, domains: ['aramex.com'] },
    { key: 'GovPay / Government', re: /\b(govpay|department of motor traffic|inland revenue|sri lanka police)\b/, domains: ['gov.lk'] },
    { key: 'PayPal', re: /\bpaypal\b/, domains: ['paypal.com'] },
    { key: 'Google', re: /\bgoogle\b/, domains: ['google.com'] },
    { key: 'Facebook', re: /\bfacebook\b/, domains: ['facebook.com'] },
    { key: 'WhatsApp', re: /\bwhatsapp\b/, domains: ['whatsapp.com', 'wa.me'] },
    { key: 'Microsoft', re: /\bmicrosoft\b/, domains: ['microsoft.com'] },
    { key: 'Apple', re: /\bapple\b/, domains: ['apple.com'] },
    { key: 'Amazon', re: /\bamazon\b/, domains: ['amazon.com'] }
  ];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly', 'tiny.cc', 'buff.ly', 'rebrand.ly', 's.id', 'v.gd', 'tr.ee', 'lnkd.in', 'bl.ink', 'shorturl.asia', 'urlz.fr'];
  var ABUSE_TLDS = ['xyz', 'top', 'click', 'icu', 'buzz', 'live', 'vip', 'cfd', 'sbs', 'rest', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'loan', 'zip', 'mov', 'monster', 'cyou', 'fit', 'bond', 'help', 'link'];
  var SECOND_LEVEL = ['com', 'org', 'net', 'gov', 'edu', 'ac', 'co', 'sch', 'ltd'];
  var COMMON_TLDS = 'com|net|org|lk|info|biz|co|io|me|app|online|site|shop|store|live|link|click|top|xyz|icu|vip|buzz|cfd|sbs|rest|gq|tk|ml|cf|ga|work|support|loan|help|bond|fit|cyou|monster|us|uk|in|ly|gl|gd|cc|ws|to|tv|ru|cn|ng|pk';

  var URL_RES = [
    /\b(?:https?:\/\/|www\.)[^\s<>"'\]\)]{1,300}/gi,
    /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"'\]\)]{0,300})?/g,
    new RegExp('\\b(?:[a-z0-9-]{1,63}\\.){1,6}(?:' + COMMON_TLDS + ')(?::\\d{1,5})?(?:\\/[^\\s<>"\'\\]\\)]{0,300})?(?![a-z0-9.-])', 'gi')
  ];

  /* ------------------------------------------------------------------ *
   * 3. HELPERS
   * ------------------------------------------------------------------ */
  function luhn(digits) {
    var sum = 0, dbl = false, i, d;
    for (i = digits.length - 1; i >= 0; i--) {
      d = digits.charCodeAt(i) - 48;
      if (dbl) { d *= 2; if (d > 9) d -= 9; }
      sum += d; dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function validDay(n) { return (n >= 1 && n <= 366) || (n >= 501 && n <= 866); }

  function redact(text) {
    var cards = 0, nics = 0;
    text = text.replace(/\b(?:\d[ -]?){13,19}\b/g, function (m) {
      var digits = m.replace(/\D/g, '');
      if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) { cards++; return '[card number hidden]'; }
      return m;
    });
    text = text.replace(/\b\d{9}[vVxX]\b/g, function (m) {
      if (validDay(parseInt(m.substr(2, 3), 10))) { nics++; return '[NIC hidden]'; }
      return m;
    });
    text = text.replace(/\b(?:19|20)\d{10}\b/g, function (m) {
      if (validDay(parseInt(m.substr(4, 3), 10))) { nics++; return '[NIC hidden]'; }
      return m;
    });
    return { text: text, cards: cards, nics: nics };
  }

  function sanitise(input) {
    var evasion = false, truncated = false, s = input;
    if (s.length > MAX_LEN) { s = s.slice(0, MAX_LEN); truncated = true; }
    try { s = s.normalize('NFKC'); } catch (e) { /* very old engines */ }
    // control characters (keep \n and \t)
    s = s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '');
    // invisible evasion characters (ZWJ is legitimate in Sinhala, so only flag it next to Latin letters)
    if (/[​‌⁠﻿­]/.test(s) || /[A-Za-z]‍|‍[A-Za-z]/.test(s)) { evasion = true; }
    s = s.replace(/[​‌⁠﻿­]/g, '').replace(/([A-Za-z])‍/g, '$1').replace(/‍([A-Za-z])/g, '$1');
    return { text: s, evasion: evasion, truncated: truncated };
  }

  /** Text used for rule matching: lower-case, ZWJ removed, whitespace collapsed, spaced-out letters joined. */
  function matchView(s) {
    var base = s.replace(/‍/g, '').toLowerCase().replace(/\s+/g, ' ');
    var joined = base.replace(/\b(?:[a-z] ){3,}[a-z]\b/g, function (m) { return m.replace(/ /g, ''); });
    return joined === base ? base : base + ' \n ' + joined;
  }

  function lev(a, b) {
    var m = a.length, n = b.length, i, j, prev, cur, tmp;
    if (Math.abs(m - n) > 2) return 3;
    prev = []; for (j = 0; j <= n; j++) prev[j] = j;
    for (i = 1; i <= m; i++) {
      cur = [i];
      for (j = 1; j <= n; j++) {
        tmp = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + tmp);
      }
      prev = cur;
    }
    return prev[n];
  }

  function deLeet(s) {
    var base = s.replace(/0/g, 'o').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's');
    return [base.replace(/1/g, 'l'), base.replace(/1/g, 'i')];
  }

  function hostMatches(host, domain) { return host === domain || host.slice(-(domain.length + 1)) === '.' + domain; }

  function registrable(host) {
    var parts = host.split('.');
    if (parts.length <= 2) return host;
    if (SECOND_LEVEL.indexOf(parts[parts.length - 2]) !== -1 && parts[parts.length - 1].length === 2) return parts.slice(-3).join('.');
    return parts.slice(-2).join('.');
  }

  function parseUrl(raw) {
    var u = raw.replace(/[.,;:!?'")\]]+$/, ''), scheme = '', rest = u, m, cut, auth, hasAt = false, host, i;
    m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(u);
    if (m) { scheme = m[1].toLowerCase(); rest = u.slice(m[0].length); }
    cut = rest.search(/[\/?#]/);
    auth = cut === -1 ? rest : rest.slice(0, cut);
    i = auth.lastIndexOf('@');
    if (i !== -1) { hasAt = true; auth = auth.slice(i + 1); }
    host = auth.replace(/:\d{1,5}$/, '').toLowerCase().replace(/\.$/, '');
    if (!host || host.indexOf('.') === -1) return null;
    return { raw: u, scheme: scheme, host: host, hasAt: hasAt };
  }

  function extractUrls(text) {
    var seen = {}, out = [], r, m, p, k;
    for (r = 0; r < URL_RES.length; r++) {
      URL_RES[r].lastIndex = 0;
      while ((m = URL_RES[r].exec(text)) !== null && out.length < 20) {
        if (m[0].length === 0) { URL_RES[r].lastIndex++; continue; }
        // skip e-mail addresses (char before match is @)
        if (m.index > 0 && text.charAt(m.index - 1) === '@') continue;
        p = parseUrl(m[0]);
        if (!p) continue;
        k = p.host + '|' + p.scheme + '|' + p.hasAt;
        if (seen[k]) continue;
        seen[k] = true; out.push(p);
      }
    }
    return out;
  }

  function brandOfficial(host) {
    var i, j;
    for (i = 0; i < BRANDS.length; i++) for (j = 0; j < BRANDS[i].domains.length; j++) if (hostMatches(host, BRANDS[i].domains[j])) return true;
    return false;
  }

  function lookalikeBrand(host) {
    var reg = registrable(host), main = reg.split('.')[0], labels = host.split('.'), tokens = main.split('-'), i, j, k, d, L, t, variants, hit = null;
    for (j = 0; j < labels.length - 1; j++) if (labels[j] !== main) tokens.push(labels[j]);
    for (i = 0; i < BRANDS.length && !hit; i++) {
      for (j = 0; j < BRANDS[i].domains.length && !hit; j++) {
        d = BRANDS[i].domains[j];
        // official domain text sitting inside a different host (e.g. commercialbank.com.lk.verify-now.xyz)
        if (host.indexOf(d) !== -1 && !hostMatches(host, d)) { hit = BRANDS[i].key; break; }
        L = d.split('.')[0];
        for (k = 0; k < tokens.length; k++) {
          t = tokens[k]; if (!t) continue;
          if (t === L && L.length >= 3) { hit = BRANDS[i].key; break; }
          if (L.length >= 5) {
            variants = deLeet(t);
            if ((variants[0] === L || variants[1] === L) && t !== L) { hit = BRANDS[i].key; break; }
            if (lev(t, L) === 1) { hit = BRANDS[i].key; break; }
          }
        }
      }
    }
    return hit;
  }

  function inspectUrls(urls, text) {
    var flags = {}, i, u, h, labels, reg, subCount, tld, brandHits, b, anyOfficialFor, j;
    function add(id, u2) { if (!flags[id]) flags[id] = u2.host; }
    for (i = 0; i < urls.length; i++) {
      u = urls[i]; h = u.host; labels = h.split('.'); tld = labels[labels.length - 1];
      if (u.hasAt) add('url_at', u);
      if (u.scheme === 'http') add('url_http', u);
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(h)) { add('url_ip', u); continue; }
      if (h.indexOf('xn--') !== -1 || /[^\x00-\x7f]/.test(h)) add('url_punycode', u);
      if (brandOfficial(h)) continue;
      if (SHORTENERS.indexOf(registrable(h)) !== -1 || SHORTENERS.indexOf(h) !== -1) add('url_shortener', u);
      reg = registrable(h); subCount = labels.length - reg.split('.').length;
      if (subCount >= 3) add('url_subdomains', u);
      if (ABUSE_TLDS.indexOf(tld) !== -1) add('url_tld', u);
      if (lookalikeBrand(h)) add('url_lookalike', u);
    }
    // brand named in the text but no link goes to that brand's official domain
    brandHits = [];
    for (b = 0; b < BRANDS.length; b++) {
      if (!BRANDS[b].re.test(text) || !urls.length) continue;
      anyOfficialFor = false;
      for (i = 0; i < urls.length && !anyOfficialFor; i++) for (j = 0; j < BRANDS[b].domains.length; j++) if (hostMatches(urls[i].host, BRANDS[b].domains[j])) { anyOfficialFor = true; break; }
      if (!anyOfficialFor && !(BRANDS[b].key === 'WhatsApp')) brandHits.push(BRANDS[b].key);
    }
    if (brandHits.length) flags.brand_mismatch = brandHits[0];
    return flags;
  }

  var URL_RULES = {
    url_lookalike: { weight: 30, high: true, en: { h: 'A link pretends to be a well-known website', t: 'The web address looks like a real bank or company but it is not. Scammers copy real names to fool you.' }, si: { h: 'සබැඳියක් ප්‍රසිද්ධ වෙබ් අඩවියක් ලෙස පෙනී සිටී', t: 'වෙබ් ලිපිනය සැබෑ බැංකුවක් හෝ සමාගමක් මෙන් පෙනුණත් එය එසේ නොවේ. ඔබව රවටන්න වංචකයින් සැබෑ නම් අනුගමනය කරයි.' } },
    brand_mismatch: { weight: 30, high: true, en: { h: 'It names a bank or company, but the link goes somewhere else', t: 'The link is not that organisation\'s real website. Type the official address yourself instead of tapping the link.' }, si: { h: 'බැංකුවක් හෝ සමාගමක් නම් කරයි, නමුත් සබැඳිය වෙනත් තැනකට යයි', t: 'එම සබැඳිය ඒ ආයතනයේ සැබෑ වෙබ් අඩවිය නොවේ. සබැඳිය ස්පර්ශ කරනවා වෙනුවට නිල ලිපිනය ඔබම ටයිප් කරන්න.' } },
    url_at: { weight: 40, high: true, en: { h: 'A link has a trick that sends you to a different website', t: 'Everything before the @ sign is a decoy. The real website is the part after it.' }, si: { h: 'සබැඳියක ඔබව වෙනත් වෙබ් අඩවියකට යවන උපක්‍රමයක් ඇත', t: '@ ලකුණට පෙර ඇති සියල්ල රැවටීමකි. සැබෑ වෙබ් අඩවිය ඇත්තේ ඉන් පසුවය.' } },
    url_ip: { weight: 30, high: false, en: { h: 'A link uses numbers instead of a website name', t: 'Real banks and companies use their own website names, not a string of numbers.' }, si: { h: 'සබැඳියක වෙබ් අඩවි නමක් වෙනුවට ඉලක්කම් භාවිතා කරයි', t: 'සැබෑ බැංකු සහ සමාගම් ඉලක්කම් මාලාවක් නොව තමන්ගේම වෙබ් අඩවි නම් භාවිතා කරයි.' } },
    url_shortener: { weight: 20, high: false, en: { h: 'A link hides where it really goes', t: 'Short links hide the real website. You cannot tell if it is safe before you tap it.' }, si: { h: 'සබැඳියක් සැබවින්ම යන තැන සඟවයි', t: 'කෙටි සබැඳි සැබෑ වෙබ් අඩවිය සඟවයි. ස්පර්ශ කිරීමට පෙර එය ආරක්ෂිතදැයි ඔබට දැනගත නොහැක.' } },
    url_http: { weight: 10, high: false, en: { h: 'A link is not a secure connection', t: 'It does not use the safe padlock (HTTPS) connection that real banks always use.' }, si: { h: 'සබැඳියක් ආරක්ෂිත සම්බන්ධතාවයක් නොවේ', t: 'සැබෑ බැංකු සැමවිටම භාවිතා කරන ආරක්ෂිත අගුල් (HTTPS) සම්බන්ධතාවය මෙහි නැත.' } },
    url_subdomains: { weight: 15, high: false, en: { h: 'A link has a very long, confusing address', t: 'Long addresses with many dots are used to hide the real website name.' }, si: { h: 'සබැඳියක ඉතා දිගු, ව්‍යාකූල ලිපිනයක් ඇත', t: 'තිත් රාශියක් සහිත දිගු ලිපින සැබෑ වෙබ් අඩවි නාමය සැඟවීමට භාවිතා කරයි.' } },
    url_tld: { weight: 18, high: false, en: { h: 'A link ends in an address type often used by scammers', t: 'Endings such as .xyz or .top are very cheap and often used for fake websites.' }, si: { h: 'සබැඳියක් වංචකයින් බොහෝවිට භාවිතා කරන ලිපින වර්ගයකින් අවසන් වේ', t: '.xyz හෝ .top වැනි අවසානයන් ඉතා ලාභදායී අතර ව්‍යාජ වෙබ් අඩවි සඳහා බොහෝවිට භාවිතා වේ.' } },
    url_punycode: { weight: 25, high: false, en: { h: 'A link uses look-alike letters', t: 'Letters from other alphabets can look exactly like English letters, which is used to copy real websites.' }, si: { h: 'සබැඳියක සමාන පෙනුමැති අකුරු භාවිතා කරයි', t: 'වෙනත් හෝඩිවල අකුරු ඉංග්‍රීසි අකුරු මෙන්ම පෙනිය හැක; සැබෑ වෙබ් අඩවි අනුකරණය කිරීමට මෙය භාවිතා කරයි.' } },
    evasion: { weight: 0, high: false, en: { h: 'The message hides letters or spaces to avoid safety checks', t: 'Hidden characters or odd spacing are a sign that someone is trying to trick safety filters.' }, si: { h: 'ආරක්ෂක පරීක්ෂණ මග හැරීමට පණිවිඩය අකුරු හෝ හිස්තැන් සඟවයි', t: 'සැඟවුණු අකුරු හෝ අමුතු හිස්තැන් යනු කවුරුන් හෝ ආරක්ෂක පෙරහන් රැවටීමට උත්සාහ කරන බවට සලකුණකි.' } }
  };

  /* ------------------------------------------------------------------ *
   * 4. VERDICTS, ADVICE, MESSAGES (bilingual)
   * ------------------------------------------------------------------ */
  var VERDICTS = {
    high:   { en: 'Very likely a scam', si: 'මෙය වංචාවක් වීමට බොහෝ දුරට ඉඩ ඇත' },
    medium: { en: 'Be careful', si: 'ප්‍රවේශම් වන්න' },
    low:    { en: 'No clear warning signs', si: 'පැහැදිලි අනතුරු ඇඟවීම් නැත' }
  };

  var ADVICE = {
    high: [
      { en: 'Do not tap any link, open any file or install any app from this message.', si: 'මෙම පණිවිඩයේ ඇති කිසිදු සබැඳියක් ස්පර්ශ නොකරන්න, ගොනුවක් විවෘත නොකරන්න, යෙදුමක් ස්ථාපනය නොකරන්න.' },
      { en: 'Do not reply. Never tell anyone your OTP, PIN, password or card details.', si: 'පිළිතුරු නොදෙන්න. ඔබේ OTP, PIN, මුරපදය හෝ කාඩ්පත් තොරතුරු කිසිවෙකුට කිසිවිටෙක නොකියන්න.' },
      { en: 'If it says it is from your bank or provider, call the number printed on your card or on their official website.', si: 'එය ඔබේ බැංකුවෙන් හෝ සේවා සපයන්නාගෙන් යැයි කියන්නේ නම්, ඔබේ කාඩ්පතේ හෝ ඔවුන්ගේ නිල වෙබ් අඩවියේ සඳහන් අංකයට අමතන්න.' },
      { en: 'If you already shared details or paid money, call your bank straight away and ask them to block your card or account.', si: 'ඔබ දැනටමත් තොරතුරු දී හෝ මුදල් ගෙවා ඇත්නම්, වහාම ඔබේ බැංකුවට අමතා ඔබේ කාඩ්පත හෝ ගිණුම අවහිර කරන ලෙස ඉල්ලන්න.' },
      { en: 'Delete the message and report it to Sri Lanka CERT|CC (cert.gov.lk) or the police.', si: 'පණිවිඩය මකා දමා එය ශ්‍රී ලංකා CERT|CC (cert.gov.lk) වෙත හෝ පොලිසියට වාර්තා කරන්න.' }
    ],
    medium: [
      { en: 'Stop and do not tap any link or reply yet.', si: 'නතර වන්න. තවම කිසිදු සබැඳියක් ස්පර්ශ නොකරන්න, පිළිතුරු නොදෙන්න.' },
      { en: 'Check by calling the organisation on its official number (not a number from this message).', si: 'ආයතනයේ නිල අංකයට (මෙම පණිවිඩයේ අංකයට නොව) අමතා තහවුරු කරගන්න.' },
      { en: 'Never share an OTP, PIN or password with anyone.', si: 'OTP, PIN හෝ මුරපදයක් කිසිවෙකුට නොදෙන්න.' },
      { en: 'Ask a trusted family member or friend for a second opinion.', si: 'විශ්වාසවන්ත පවුලේ සාමාජිකයෙකුගෙන් හෝ මිතුරෙකුගෙන් දෙවන අදහසක් ලබා ගන්න.' },
      { en: 'If you are still unsure, treat it as a scam and delete it.', si: 'තවමත් සැකයක් ඇත්නම්, එය වංචාවක් ලෙස සලකා මකා දමන්න.' }
    ],
    low: [
      { en: 'We did not find clear warning signs, but this does not mean the message is safe.', si: 'පැහැදිලි අනතුරු ඇඟවීම් අපට හමු නොවූ නමුත්, එයින් පණිවිඩය ආරක්ෂිත බව අදහස් නොවේ.' },
      { en: 'Still, never share an OTP, PIN or password.', si: 'කෙසේ වෙතත්, OTP, PIN හෝ මුරපදයක් කිසිවිටෙක නොදෙන්න.' },
      { en: 'Open your bank or company app or website by typing the address yourself, not from a message link.', si: 'ඔබේ බැංකුව හෝ සමාගමේ යෙදුම/වෙබ් අඩවිය විවෘත කරන්නේ පණිවිඩ සබැඳියකින් නොව, ලිපිනය ඔබම ටයිප් කිරීමෙනි.' },
      { en: 'If something still feels wrong, ask someone you trust or call the organisation directly.', si: 'තවමත් යමක් වැරදි බව දැනේ නම්, ඔබ විශ්වාස කරන කෙනෙකුගෙන් විමසන්න හෝ ආයතනයට කෙලින්ම අමතන්න.' }
    ]
  };

  var DISCLAIMER = {
    en: 'This tool only checks wording and links, on your device. It can miss new scams. "No clear warning signs" never means "100% safe".',
    si: 'මෙම මෙවලම ඔබේ උපාංගයේම පණිවිඩයේ වචන සහ සබැඳි පමණක් පරීක්ෂා කරයි. එයට නව වංචා මඟ හැරිය හැක. "පැහැදිලි අනතුරු ඇඟවීම් නැත" යන්නෙන් "100% ආරක්ෂිතයි" යන්න කිසිවිටෙක අදහස් නොවේ.'
  };

  var MESSAGES = {
    empty: { en: 'Please paste a message or link first.', si: 'කරුණාකර මුලින්ම පණිවිඩයක් හෝ සබැඳියක් අලවන්න.' },
    type:  { en: 'That input cannot be checked. Please paste text.', si: 'එම ආදානය පරීක්ෂා කළ නොහැක. කරුණාකර පාඨයක් අලවන්න.' },
    redacted: { en: 'For your privacy, card numbers and ID numbers were hidden on this device before checking.', si: 'ඔබේ රහස්‍යතාව සඳහා, පරීක්ෂා කිරීමට පෙර කාඩ්පත් අංක සහ හැඳුනුම්පත් අංක මෙම උපාංගයේම සඟවන ලදී.' },
    truncated: { en: 'The message was very long, so only the first 5,000 characters were checked.', si: 'පණිවිඩය ඉතා දිගු බැවින් පළමු අක්ෂර 5,000 පමණක් පරීක්ෂා කරන ලදී.' }
  };

  /* ------------------------------------------------------------------ *
   * 5. MAIN ANALYSIS
   * ------------------------------------------------------------------ */
  function matchRule(rule, view) {
    var hits = 0, i;
    for (i = 0; i < rule.patterns.length; i++) if (rule.patterns[i].test(view)) hits++;
    if (!hits) return 0;
    if (rule.unless && rule.unless.test(view)) return 0;
    if (rule.min && hits < rule.min) return 0;
    return hits;
  }

  function analyse(input) {
    var s, red, view, reasons = [], total = 0, i, r, hits, w, urls, flags, id, ur, highCount = 0, linkCombo = false, evasion, lang;
    if (typeof input !== 'string') return { ok: false, error: 'type', message: MESSAGES.type };
    s = sanitise(input);
    if (!s.text.replace(/\s/g, '')) return { ok: false, error: 'empty', message: MESSAGES.empty };

    red = redact(s.text);
    view = matchView(red.text);
    evasion = s.evasion;

    // 5a. text rules
    for (i = 0; i < RULES.length; i++) {
      r = RULES[i];
      hits = matchRule(r, view);
      if (!hits) continue;
      w = r.weight;
      if (r.cumulative && hits > 1) w += Math.min(r.cumulativeCap, r.cumulative * (hits - 1));
      reasons.push({ id: r.id, weight: w, high: r.high, link: r.link, en: r.en, si: r.si });
    }

    // 5b. URL inspection
    urls = extractUrls(red.text);
    flags = inspectUrls(urls, view);
    for (id in flags) {
      if (!Object.prototype.hasOwnProperty.call(flags, id)) continue;
      ur = URL_RULES[id];
      if (id === 'url_punycode') evasion = true;
      reasons.push({ id: id, weight: ur.weight, high: ur.high, link: false, en: ur.en, si: ur.si, detail: String(flags[id]).slice(0, 60) });
    }

    // 5c. evasion note (penalty counted below)
    if (evasion) reasons.push({ id: 'evasion', weight: 0, high: false, link: false, en: URL_RULES.evasion.en, si: URL_RULES.evasion.si });

    // 5d. aggregate with synergy
    for (i = 0; i < reasons.length; i++) { total += reasons[i].weight; if (reasons[i].high) highCount++; if (reasons[i].link && urls.length) linkCombo = true; }
    if (linkCombo) { total += SYNERGY_LINK; reasons.push({ id: 'synergy_link', weight: 0, hidden: true }); }
    if (highCount >= 2) total += SYNERGY_MULTI;
    if (evasion) total += EVASION_PENALTY;
    total = Math.min(100, total);

    reasons = reasons.filter(function (x) { return !x.hidden; });
    reasons.sort(function (a, b) { return b.weight - a.weight; });

    lang = total >= BANDS.high ? 'high' : total >= BANDS.medium ? 'medium' : 'low';
    return {
      ok: true,
      score: total,
      level: lang,
      verdict: VERDICTS[lang],
      reasons: reasons.map(function (x) { return { id: x.id, weight: x.weight, en: x.en, si: x.si, detail: x.detail || null }; }),
      advice: ADVICE[lang],
      disclaimer: lang === 'low' ? DISCLAIMER : null,
      links: urls.map(function (u) { return u.host; }),
      redaction: { cards: red.cards, nics: red.nics, notice: (red.cards || red.nics) ? MESSAGES.redacted : null },
      evasion: evasion,
      truncated: s.truncated,
      truncatedNotice: s.truncated ? MESSAGES.truncated : null,
      checkedText: red.text
    };
  }

  return { analyse: analyse, MAX_LEN: MAX_LEN, RULES: RULES, BRANDS: BRANDS, VERDICTS: VERDICTS, DISCLAIMER: DISCLAIMER, MESSAGES: MESSAGES, _luhn: luhn };
});
