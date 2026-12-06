/*  ============================================================
    VEYLIX Chrome Extension — URL Threat Scanner
    popup.js — Full 18-rule analysis engine + UI logic
    ============================================================ */

/* ---------- known-threat databases ---------- */

const PHISHING_KEYWORDS = [
  'login','signin','sign-in','log-in','verify','verification',
  'secure','security','update','confirm','account','suspend',
  'suspended','locked','unlock','authenticate','credential',
  'password','passwd','billing','payment','invoice','wallet',
  'banking','paypal','apple-id','appleid','microsoft-login',
  'outlook-verify','netflix-update','amazon-security',
  'dropbox-login','facebook-alert','instagram-verify',
  'whatsapp-verify','telegram-auth','snapchat-login',
  'restore','recovery','helpdesk','support-ticket','urgent',
  'immediately','expire','expiry','expired','limited-time',
  'act-now','click-here','free-gift','winner','prize','reward',
  'bonus','offer','deal','promo','discount','coupon','voucher'
];

const SHORTENER_DOMAINS = [
  'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd',
  'buff.ly','adf.ly','bl.ink','shor.by','rebrand.ly','cutt.ly',
  'shorturl.at','rb.gy','lnkd.in','youtu.be','v.gd','qr.ae',
  'tiny.cc','clk.sh','short.io','shorte.st','bc.vc','ouo.io',
  'za.gl','linktr.ee','bit.do','mcaf.ee','su.pr','dlvr.it'
];

const SUSPICIOUS_TLDS = [
  'xyz','top','club','work','buzz','wang','loan','click',
  'gq','cf','tk','ml','ga','icu','monster','rest',
  'cam','surf','casa','cyou','sbs','autos','beauty','hair',
  'quest','cfd','lol','fun','online','site','store','tech',
  'space','pw','cc','ws','biz','info','pro','mobi'
];

const KNOWN_SAFE_DOMAINS = [
  'google.com','youtube.com','facebook.com','twitter.com',
  'x.com','instagram.com','linkedin.com','github.com',
  'microsoft.com','apple.com','amazon.com','netflix.com',
  'wikipedia.org','reddit.com','stackoverflow.com',
  'medium.com','whatsapp.com','telegram.org','zoom.us',
  'dropbox.com','drive.google.com','docs.google.com',
  'outlook.com','live.com','office.com','adobe.com',
  'spotify.com','discord.com','slack.com','notion.so',
  'figma.com','canva.com','paypal.com','stripe.com',
  'vercel.app','netlify.app','herokuapp.com',
  'cloudflare.com','aws.amazon.com','azure.microsoft.com'
];

const MALWARE_EXTENSIONS = [
  '.exe','.bat','.cmd','.msi','.scr','.pif','.com','.vbs',
  '.js','.jar','.ps1','.sh','.apk','.dmg','.iso','.img',
  '.dll','.sys','.cpl','.hta','.wsf','.wsc','.reg'
];

/* ---------- helper: Levenshtein distance ---------- */
function levenshtein(a, b) {
  var m = [], i, j;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  for (i = 0; i <= b.length; i++) m[i] = [i];
  for (j = 0; j <= a.length; j++) m[0][j] = j;
  for (i = 1; i <= b.length; i++) {
    for (j = 1; j <= a.length; j++) {
      m[i][j] = b.charAt(i - 1) === a.charAt(j - 1)
        ? m[i - 1][j - 1]
        : Math.min(m[i - 1][j - 1] + 1, m[i][j - 1] + 1, m[i - 1][j] + 1);
    }
  }
  return m[b.length][a.length];
}

/* ---------- helper: extract domain core ---------- */
function domainCore(host) {
  var parts = host.split('.');
  if (parts.length >= 2) {
    return parts[parts.length - 2] + '.' + parts[parts.length - 1];
  }
  return host;
}

/* ========================================================
   analyzeUrl(rawInput)
   Returns: { url, score, level, reasons[] }
   ======================================================== */

function analyzeUrl(rawInput) {
  var text = rawInput || '';

  // Extract URL from text
  var urlMatch = text.match(/https?:\/\/[^\s<>"{}|\\^`\[\]]+/i);
  var rawUrl = urlMatch ? urlMatch[0] : text.trim();

  // If no protocol, add https://
  if (!/^https?:\/\//i.test(rawUrl)) {
    rawUrl = 'https://' + rawUrl;
  }

  // Clean trailing punctuation
  rawUrl = rawUrl.replace(/[.,;:!?)]+$/, '');

  var reasons = [];
  var totalWeight = 0;

  // Parse URL
  var parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (e) {
    return {
      url: rawUrl, score: 85, level: 'RED',
      reasons: [{ rule: 'Invalid URL', weight: 85, description: 'The input is not a valid URL — this itself is suspicious.' }]
    };
  }

  var hostname = parsed.hostname.toLowerCase();
  var pathname = parsed.pathname.toLowerCase();
  var fullUrl = parsed.href.toLowerCase();
  var search = parsed.search.toLowerCase();
  var tld = hostname.split('.').pop();
  var core = domainCore(hostname);

  /* ---- Rule 1: Protocol check ---- */
  if (parsed.protocol === 'http:') {
    reasons.push({ rule: 'No SSL/HTTPS', weight: 25,
      description: 'This URL uses HTTP instead of HTTPS. Data sent to this site is NOT encrypted and can be intercepted.' });
    totalWeight += 25;
  }

  /* ---- Rule 2: IP address ---- */
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) {
    reasons.push({ rule: 'IP Address URL', weight: 35,
      description: 'Uses a raw IP address instead of a domain name. Phishing sites often hide behind IPs.' });
    totalWeight += 35;
  }

  /* ---- Rule 3: URL shortener ---- */
  if (SHORTENER_DOMAINS.some(function(d) { return hostname === d || hostname.endsWith('.' + d); })) {
    reasons.push({ rule: 'URL Shortener', weight: 20,
      description: 'Shortened URL — the real destination is hidden. Attackers use shorteners to disguise malicious links.' });
    totalWeight += 20;
  }

  /* ---- Rule 4: Phishing keywords ---- */
  var foundKeywords = [];
  PHISHING_KEYWORDS.forEach(function(kw) {
    if (fullUrl.indexOf(kw) !== -1 && foundKeywords.indexOf(kw) === -1) {
      foundKeywords.push(kw);
    }
  });
  if (foundKeywords.length > 0) {
    var kwWeight = Math.min(foundKeywords.length * 8, 40);
    reasons.push({ rule: 'Phishing Keywords', weight: kwWeight,
      description: 'Found ' + foundKeywords.length + ' suspicious keyword' + (foundKeywords.length > 1 ? 's' : '') + ': ' + foundKeywords.slice(0, 5).join(', ') + '.' });
    totalWeight += kwWeight;
  }

  /* ---- Rule 5: Suspicious TLD ---- */
  if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
    reasons.push({ rule: 'Suspicious Domain Extension', weight: 20,
      description: 'The .' + tld + ' extension is commonly used by spam and phishing sites.' });
    totalWeight += 20;
  }

  /* ---- Rule 6: Excessive subdomains ---- */
  var subdomainCount = hostname.split('.').length - 2;
  if (subdomainCount >= 3) {
    reasons.push({ rule: 'Excessive Subdomains', weight: 20,
      description: subdomainCount + ' subdomains detected. Attackers stack subdomains to mimic trusted sites.' });
    totalWeight += 20;
  }

  /* ---- Rule 7: Domain spoofing / typosquatting ---- */
  var spoofTargets = ['google','facebook','amazon','microsoft','apple','paypal','netflix','instagram','twitter','whatsapp','linkedin','dropbox','github','yahoo','outlook'];
  var hostClean = hostname.replace(/\./g, '').replace(/[0-9-]/g, '');
  spoofTargets.forEach(function(brand) {
    var dist = levenshtein(hostClean, brand);
    if (dist > 0 && dist <= 2 && core.indexOf(brand) === -1) {
      reasons.push({ rule: 'Domain Spoofing', weight: 40,
        description: 'Domain looks very similar to "' + brand + '" — likely a typosquatting attack.' });
      totalWeight += 40;
    }
  });

  /* ---- Rule 8: @ symbol ---- */
  if (rawUrl.indexOf('@') !== -1) {
    reasons.push({ rule: '@ Symbol in URL', weight: 30,
      description: 'Contains @ symbol which can redirect to a different site. The part before @ is ignored by browsers.' });
    totalWeight += 30;
  }

  /* ---- Rule 9: Encoded characters ---- */
  var encodedCount = (rawUrl.match(/%[0-9a-f]{2}/gi) || []).length;
  if (encodedCount > 3) {
    reasons.push({ rule: 'Encoded Characters', weight: 15,
      description: encodedCount + ' encoded characters found. Excessive encoding hides the real URL.' });
    totalWeight += 15;
  }

  /* ---- Rule 10: Long URL ---- */
  if (rawUrl.length > 120) {
    reasons.push({ rule: 'Unusually Long URL', weight: 10,
      description: rawUrl.length + ' characters long. Long URLs hide suspicious parts users won\'t notice.' });
    totalWeight += 10;
  }

  /* ---- Rule 11: Malware file extensions ---- */
  var dangerousFile = MALWARE_EXTENSIONS.find(function(ext) { return pathname.endsWith(ext); });
  if (dangerousFile) {
    reasons.push({ rule: 'Dangerous File Download', weight: 45,
      description: 'Points to a ' + dangerousFile + ' file. This can install malware on your device.' });
    totalWeight += 45;
  }

  /* ---- Rule 12: Redirect chain ---- */
  var redirectCount = (fullUrl.match(/https?:\/\//gi) || []).length;
  if (redirectCount > 1) {
    reasons.push({ rule: 'Redirect Chain', weight: 25,
      description: redirectCount + ' embedded URLs — a redirect chain through tracking/phishing pages.' });
    totalWeight += 25;
  }

  /* ---- Rule 13: Data URI / javascript: ---- */
  if (/^(data:|javascript:)/i.test(text.trim())) {
    reasons.push({ rule: 'Script Injection', weight: 50,
      description: 'Data: or javascript: URI that can execute code directly in your browser. Extremely dangerous.' });
    totalWeight += 50;
  }

  /* ---- Rule 14: Suspicious port ---- */
  if (parsed.port && !['80','443','8080','8443'].includes(parsed.port)) {
    reasons.push({ rule: 'Unusual Port', weight: 15,
      description: 'Uses port ' + parsed.port + '. Legitimate sites use standard ports (80/443).' });
    totalWeight += 15;
  }

  /* ---- Rule 15: Homograph attack ---- */
  if (/[^\x00-\x7F]/.test(hostname)) {
    reasons.push({ rule: 'Homograph Attack', weight: 35,
      description: 'Domain contains non-ASCII characters that may visually impersonate a legitimate domain.' });
    totalWeight += 35;
  }

  /* ---- Rule 16: Known safe domain bonus ---- */
  var isSafe = KNOWN_SAFE_DOMAINS.some(function(d) { return hostname === d || hostname.endsWith('.' + d); });
  if (isSafe && reasons.length <= 1) {
    totalWeight = Math.max(totalWeight - 20, 0);
  }

  /* ---- Rule 17: Suspicious query params ---- */
  if (/[?&](redirect|url|next|goto|return|continue|dest|target|link)=/i.test(search)) {
    reasons.push({ rule: 'Suspicious Redirect Parameter', weight: 15,
      description: 'Contains a redirect parameter that could send you to a malicious site.' });
    totalWeight += 15;
  }

  /* ---- Rule 18: Double extension ---- */
  if (/\.[a-z]{2,4}\.[a-z]{2,4}$/i.test(pathname) && !/\.(co|com|org|net)\.[a-z]{2}$/i.test(pathname)) {
    reasons.push({ rule: 'Double File Extension', weight: 25,
      description: 'Double file extension — a trick to disguise malicious file types.' });
    totalWeight += 25;
  }

  /* ---------- compute final score & level ---------- */
  var score = Math.min(Math.round(totalWeight), 100);

  if (score === 0 && !isSafe) {
    score = 5;
    reasons.push({ rule: 'Basic Scan Complete', weight: 5,
      description: 'No known threat patterns detected. The URL appears clean.' });
  }
  if (score === 0 && isSafe) {
    reasons.push({ rule: 'Trusted Domain', weight: 0,
      description: 'Well-known, trusted domain. No threats detected.' });
  }

  var level;
  if (score <= 30) level = 'GREEN';
  else if (score <= 60) level = 'YELLOW';
  else level = 'RED';

  return { url: rawUrl, score: score, level: level, reasons: reasons };
}


/* ========================================================
   UI LOGIC
   ======================================================== */

var urlInput = document.getElementById('urlInput');
var scanBtn = document.getElementById('scanBtn');
var scanArea = document.getElementById('scanArea');
var scanningAnim = document.getElementById('scanningAnim');
var resultCard = document.getElementById('resultCard');
var ctxBanner = document.getElementById('ctxBanner');

// SVG icons for verdicts
var VERDICT_SVGS = {
  GREEN: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M9 12l2 2 4-4" stroke="#fff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="10" stroke="#fff" stroke-width="2"/></svg>',
  YELLOW: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 9v4M12 17h.01" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" stroke="#fff" stroke-width="2"/></svg>',
  RED: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10" stroke="#fff" stroke-width="2"/><path d="M15 9l-6 6M9 9l6 6" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/></svg>'
};

var VERDICT_LABELS = {
  GREEN: { title: 'Safe', sub: 'No threats detected' },
  YELLOW: { title: 'Caution', sub: 'Some risks found — proceed carefully' },
  RED: { title: 'Dangerous', sub: 'High risk — do NOT visit this URL' }
};

function showResult(result) {
  scanningAnim.classList.remove('active');
  resultCard.classList.add('active');
  scanBtn.disabled = false;

  var level = result.level;
  var lc = level.toLowerCase();

  // Verdict icon
  var iconEl = document.getElementById('verdictIcon');
  iconEl.className = 'verdict-icon ' + lc;
  iconEl.innerHTML = VERDICT_SVGS[level];

  // Verdict text
  document.getElementById('verdictTitle').textContent = VERDICT_LABELS[level].title;
  document.getElementById('verdictSub').textContent = VERDICT_LABELS[level].sub;

  // Score bar
  document.getElementById('scoreVal').textContent = result.score + '/100';
  var fill = document.getElementById('scoreFill');
  fill.className = 'score-fill ' + lc;
  setTimeout(function() { fill.style.width = result.score + '%'; }, 50);

  // Reasons
  var wrap = document.getElementById('reasonsWrap');
  if (result.reasons.length > 0) {
    var html = '<div class="reasons-title">Threat Analysis</div>';
    result.reasons.forEach(function(r) {
      var cls = r.weight >= 25 ? 'red-reason' : (r.weight >= 10 ? 'yellow-reason' : 'green-reason');
      html += '<div class="reason-item ' + cls + '">';
      html += '<div class="reason-rule">' + escHtml(r.rule) + ' <span style="color:#8B9BB5;font-weight:400">(+' + r.weight + ')</span></div>';
      html += '<div class="reason-desc">' + escHtml(r.description) + '</div>';
      html += '</div>';
    });
    wrap.innerHTML = html;
  } else {
    wrap.innerHTML = '';
  }

  // URL display
  document.getElementById('urlDisplay').textContent = result.url;
}

function escHtml(s) {
  var d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

function runScan(url) {
  if (!url) return;

  resultCard.classList.remove('active');
  scanningAnim.classList.add('active');
  scanBtn.disabled = true;

  // Small delay so user sees the scanning animation
  setTimeout(function() {
    var result = analyzeUrl(url);
    showResult(result);
  }, 400 + Math.random() * 400);
}

// Scan button click
scanBtn.addEventListener('click', function() {
  var url = urlInput.value.trim();
  if (url) runScan(url);
});

// Enter key
urlInput.addEventListener('keydown', function(e) {
  if (e.key === 'Enter') {
    var url = urlInput.value.trim();
    if (url) runScan(url);
  }
});

// Check if opened from context menu (background.js sends the URL)
chrome.storage.local.get('pendingUrl', function(data) {
  if (data.pendingUrl) {
    urlInput.value = data.pendingUrl;
    ctxBanner.classList.add('active');
    ctxBanner.textContent = 'Scanning link from right-click menu...';
    // Clear it so it doesn't scan again on next open
    chrome.storage.local.remove('pendingUrl');
    // Auto-scan
    runScan(data.pendingUrl);
  }
});

// Listen for messages from background script
chrome.runtime.onMessage.addListener(function(msg) {
  if (msg.action === 'scanUrl' && msg.url) {
    urlInput.value = msg.url;
    ctxBanner.classList.add('active');
    ctxBanner.textContent = 'Scanning link from right-click menu...';
    runScan(msg.url);
  }
});
