/*  ============================================================
    VEYLIX — Intelligent URL Threat Detection & Risk Analysis
    Core Analysis Engine  (script.js)
    ============================================================
    This module provides the analyzeUrl() function used by the
    scan UI.  Every check runs client-side — no external API
    needed — so the tool works from any static host (Vercel,
    GitHub Pages, localhost).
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

const TRUSTED_TLDS = [
  'com','org','net','edu','gov','mil','int','co',
  'io','dev','app','me','us','uk','in','ca','au','de','fr','jp'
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
function levenshtein(a,b){
  var m=[],i,j;
  if(!a.length) return b.length;
  if(!b.length) return a.length;
  for(i=0;i<=b.length;i++) m[i]=[i];
  for(j=0;j<=a.length;j++) m[0][j]=j;
  for(i=1;i<=b.length;i++){
    for(j=1;j<=a.length;j++){
      m[i][j]=b.charAt(i-1)===a.charAt(j-1)
        ?m[i-1][j-1]
        :Math.min(m[i-1][j-1]+1,m[i][j-1]+1,m[i-1][j]+1);
    }
  }
  return m[b.length][a.length];
}

/* ---------- helper: extract domain core ---------- */
function domainCore(host){
  var parts=host.split('.');
  if(parts.length>=2){
    return parts[parts.length-2]+'.'+parts[parts.length-1];
  }
  return host;
}

/* ========================================================
   analyzeUrl(input)
   input : { message: "user text with URL" }
   returns: { url, score, level, reasons[] }
   ======================================================== */

async function analyzeUrl(input){
  var text=(input&&input.message)||'';

  // Extract URL from text
  var urlMatch=text.match(/https?:\/\/[^\s<>"{}|\\^`\[\]]+/i);
  var rawUrl=urlMatch?urlMatch[0]:text.trim();

  // If no protocol, add https:// for analysis
  if(!/^https?:\/\//i.test(rawUrl)){
    rawUrl='https://'+rawUrl;
  }

  // Clean trailing punctuation
  rawUrl=rawUrl.replace(/[.,;:!?)]+$/,'');

  var reasons=[];
  var totalWeight=0;

  // Parse URL
  var parsed;
  try{
    parsed=new URL(rawUrl);
  }catch(e){
    return {
      url:rawUrl,
      score:85,
      level:'RED',
      reasons:[{rule:'Invalid URL',weight:85,description:'The input is not a valid URL — this itself is suspicious.'}]
    };
  }

  var hostname=parsed.hostname.toLowerCase();
  var pathname=parsed.pathname.toLowerCase();
  var fullUrl=parsed.href.toLowerCase();
  var search=parsed.search.toLowerCase();
  var tld=hostname.split('.').pop();
  var core=domainCore(hostname);

  /* ---- Rule 1: Protocol check (HTTP vs HTTPS) ---- */
  if(parsed.protocol==='http:'){
    reasons.push({
      rule:'No SSL/HTTPS',
      weight:25,
      description:'This URL uses HTTP instead of HTTPS. Data sent to this site is NOT encrypted and can be intercepted.'
    });
    totalWeight+=25;
  }

  /* ---- Rule 2: IP address instead of domain ---- */
  if(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)){
    reasons.push({
      rule:'IP Address URL',
      weight:35,
      description:'This URL uses a raw IP address instead of a domain name. Legitimate sites use domain names — phishing sites often hide behind IPs.'
    });
    totalWeight+=35;
  }

  /* ---- Rule 3: URL shortener ---- */
  if(SHORTENER_DOMAINS.some(function(d){return hostname===d||hostname.endsWith('.'+d);})){
    reasons.push({
      rule:'URL Shortener',
      weight:20,
      description:'This is a shortened URL. The real destination is hidden — attackers use shorteners to disguise malicious links.'
    });
    totalWeight+=20;
  }

  /* ---- Rule 4: Phishing keywords in URL ---- */
  var foundKeywords=[];
  PHISHING_KEYWORDS.forEach(function(kw){
    if(fullUrl.indexOf(kw)!==-1&&foundKeywords.indexOf(kw)===-1){
      foundKeywords.push(kw);
    }
  });
  if(foundKeywords.length>0){
    var kwWeight=Math.min(foundKeywords.length*8,40);
    reasons.push({
      rule:'Phishing Keywords',
      weight:kwWeight,
      description:'Found '+foundKeywords.length+' suspicious keyword'+(foundKeywords.length>1?'s':'')+' in URL: '+foundKeywords.slice(0,5).join(', ')+'. Phishing sites use these to look legitimate.'
    });
    totalWeight+=kwWeight;
  }

  /* ---- Rule 5: Suspicious TLD ---- */
  if(SUSPICIOUS_TLDS.indexOf(tld)!==-1){
    reasons.push({
      rule:'Suspicious Domain Extension',
      weight:20,
      description:'The .'+tld+' domain extension is commonly used by spam and phishing sites due to cheap/free registration.'
    });
    totalWeight+=20;
  }

  /* ---- Rule 6: Too many subdomains ---- */
  var subdomainCount=hostname.split('.').length-2;
  if(subdomainCount>=3){
    reasons.push({
      rule:'Excessive Subdomains',
      weight:20,
      description:'This URL has '+subdomainCount+' subdomains. Attackers stack subdomains to make URLs look like trusted sites (e.g. google.com.evil.xyz).'
    });
    totalWeight+=20;
  }

  /* ---- Rule 7: Domain spoofing / typosquatting ---- */
  var spoofTargets=['google','facebook','amazon','microsoft','apple','paypal','netflix','instagram','twitter','whatsapp','linkedin','dropbox','github','yahoo','outlook'];
  var hostClean=hostname.replace(/\./g,'').replace(/[0-9-]/g,'');
  spoofTargets.forEach(function(brand){
    var dist=levenshtein(hostClean,brand);
    // Close but not exact match — likely typosquatting
    if(dist>0&&dist<=2&&core.indexOf(brand)===-1){
      reasons.push({
        rule:'Domain Spoofing',
        weight:40,
        description:'This domain looks very similar to "'+brand+'" — this is a common spoofing technique called typosquatting.'
      });
      totalWeight+=40;
    }
  });

  /* ---- Rule 8: @ symbol in URL ---- */
  if(rawUrl.indexOf('@')!==-1){
    reasons.push({
      rule:'@ Symbol in URL',
      weight:30,
      description:'The URL contains an @ symbol which can redirect to a completely different site. The part before @ is ignored by browsers.'
    });
    totalWeight+=30;
  }

  /* ---- Rule 9: Encoded/special characters ---- */
  var encodedCount=(rawUrl.match(/%[0-9a-f]{2}/gi)||[]).length;
  if(encodedCount>3){
    reasons.push({
      rule:'Encoded Characters',
      weight:15,
      description:'URL contains '+encodedCount+' encoded characters. Excessive encoding is used to hide the real URL content from users.'
    });
    totalWeight+=15;
  }

  /* ---- Rule 10: Extremely long URL ---- */
  if(rawUrl.length>120){
    reasons.push({
      rule:'Unusually Long URL',
      weight:10,
      description:'This URL is '+rawUrl.length+' characters long. Extremely long URLs are used to hide suspicious parts that users won\'t notice.'
    });
    totalWeight+=10;
  }

  /* ---- Rule 11: Malware file extensions ---- */
  var dangerousFile=MALWARE_EXTENSIONS.find(function(ext){
    return pathname.endsWith(ext);
  });
  if(dangerousFile){
    reasons.push({
      rule:'Dangerous File Download',
      weight:45,
      description:'This URL points to a '+dangerousFile+' file. Downloading and running this type of file can install malware on your device.'
    });
    totalWeight+=45;
  }

  /* ---- Rule 12: Multiple redirects in URL ---- */
  var redirectCount=(fullUrl.match(/https?:\/\//gi)||[]).length;
  if(redirectCount>1){
    reasons.push({
      rule:'Redirect Chain',
      weight:25,
      description:'This URL contains '+redirectCount+' embedded URLs — a redirect chain. This technique is used to bounce you through tracking/phishing pages.'
    });
    totalWeight+=25;
  }

  /* ---- Rule 13: Data URI / javascript: ---- */
  if(/^(data:|javascript:)/i.test(text.trim())){
    reasons.push({
      rule:'Script Injection',
      weight:50,
      description:'This is a data: or javascript: URI that can execute code directly in your browser. Extremely dangerous.'
    });
    totalWeight+=50;
  }

  /* ---- Rule 14: Suspicious port ---- */
  if(parsed.port&&!['80','443','8080','8443'].includes(parsed.port)){
    reasons.push({
      rule:'Unusual Port',
      weight:15,
      description:'This URL uses port '+parsed.port+' which is non-standard for websites. Legitimate sites use standard ports (80/443).'
    });
    totalWeight+=15;
  }

  /* ---- Rule 15: Homograph attack (mixed scripts) ---- */
  if(/[^\x00-\x7F]/.test(hostname)){
    reasons.push({
      rule:'Homograph Attack',
      weight:35,
      description:'This domain contains non-ASCII characters that may visually impersonate a legitimate domain (IDN homograph attack).'
    });
    totalWeight+=35;
  }

  /* ---- Rule 16: Known safe domain bonus ---- */
  var isSafe=KNOWN_SAFE_DOMAINS.some(function(d){
    return hostname===d||hostname.endsWith('.'+d);
  });
  if(isSafe&&reasons.length<=1){
    totalWeight=Math.max(totalWeight-20,0);
  }

  /* ---- Rule 17: Suspicious query parameters ---- */
  if(/[?&](redirect|url|next|goto|return|continue|dest|target|link)=/i.test(search)){
    reasons.push({
      rule:'Suspicious Redirect Parameter',
      weight:15,
      description:'The URL contains a redirect parameter that could send you to a different, potentially malicious website.'
    });
    totalWeight+=15;
  }

  /* ---- Rule 18: Double extension ---- */
  if(/\.[a-z]{2,4}\.[a-z]{2,4}$/i.test(pathname)&&!/\.(co|com|org|net)\.[a-z]{2}$/i.test(pathname)){
    reasons.push({
      rule:'Double File Extension',
      weight:25,
      description:'This URL has a double file extension which is a common trick to disguise malicious file types (e.g. document.pdf.exe).'
    });
    totalWeight+=25;
  }

  /* ---------- compute final score & level ---------- */
  var score=Math.min(Math.round(totalWeight),100);

  // If nothing found, give a small base score
  if(score===0&&!isSafe){
    score=5;
    reasons.push({
      rule:'Basic Scan Complete',
      weight:5,
      description:'No known threat patterns detected. The URL appears clean based on structural analysis.'
    });
  }
  if(score===0&&isSafe){
    reasons.push({
      rule:'Trusted Domain',
      weight:0,
      description:'This is a well-known, trusted domain. No threats detected.'
    });
  }

  var level;
  if(score<=30) level='GREEN';
  else if(score<=60) level='YELLOW';
  else level='RED';

  // Small delay so user sees the scanning animation
  await new Promise(function(resolve){
    setTimeout(resolve,250+Math.random()*250);
  });

  return {
    url:rawUrl,
    score:score,
    level:level,
    reasons:reasons
  };
}

/* ========================================================
   analyzeUrlViaAPI(input)
   Tries the server-side Python API first; if that fails
   (e.g. running locally without Vercel), falls back to
   the client-side engine above.
   ======================================================== */

var _originalAnalyzeUrl = analyzeUrl;

analyzeUrl = async function(input){
  // Try server-side API first
  try{
    var resp = await fetch('/api/analyze', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify(input)
    });
    if(resp.ok){
      var data = await resp.json();
      if(data && typeof data.score === 'number'){
        return data;
      }
    }
  }catch(e){
    // API not available — fall through to client-side
  }

  // Fallback: client-side analysis
  return _originalAnalyzeUrl(input);
};
