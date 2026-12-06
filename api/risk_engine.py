"""
VEYLIX — URL Risk Analysis Engine
==================================
Core risk scoring module. Evaluates URLs against multiple threat
detection rules and returns a weighted risk score (0–100).

Threat categories:
  - Phishing keyword detection
  - Domain spoofing / typosquatting
  - SSL/TLS verification
  - URL shortener detection
  - IP address URL detection
  - Homograph (IDN) attack detection
  - Suspicious TLD analysis
  - Redirect chain detection
  - Malware file extension detection
  - Query parameter analysis
"""

import re
from urllib.parse import urlparse, unquote

# ==================== THREAT DATABASES ====================

PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'log-in', 'verify', 'verification',
    'secure', 'security', 'update', 'confirm', 'account', 'suspend',
    'suspended', 'locked', 'unlock', 'authenticate', 'credential',
    'password', 'passwd', 'billing', 'payment', 'invoice', 'wallet',
    'banking', 'paypal', 'apple-id', 'appleid', 'microsoft-login',
    'outlook-verify', 'netflix-update', 'amazon-security',
    'dropbox-login', 'facebook-alert', 'instagram-verify',
    'whatsapp-verify', 'telegram-auth', 'restore', 'recovery',
    'helpdesk', 'support-ticket', 'urgent', 'immediately', 'expire',
    'expired', 'limited-time', 'act-now', 'click-here', 'free-gift',
    'winner', 'prize', 'reward', 'bonus', 'offer', 'deal'
]

SHORTENER_DOMAINS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'bl.ink', 'shor.by', 'rebrand.ly', 'cutt.ly',
    'shorturl.at', 'rb.gy', 'lnkd.in', 'youtu.be', 'v.gd', 'qr.ae',
    'tiny.cc', 'clk.sh', 'short.io', 'shorte.st', 'bc.vc', 'ouo.io',
    'za.gl', 'linktr.ee', 'bit.do', 'mcaf.ee', 'dlvr.it'
]

SUSPICIOUS_TLDS = [
    'xyz', 'top', 'club', 'work', 'buzz', 'wang', 'loan', 'click',
    'gq', 'cf', 'tk', 'ml', 'ga', 'icu', 'monster', 'rest',
    'cam', 'surf', 'casa', 'cyou', 'sbs', 'autos', 'beauty', 'hair',
    'quest', 'cfd', 'lol', 'fun', 'online', 'site', 'store', 'tech',
    'space', 'pw', 'cc', 'ws', 'biz', 'info', 'pro', 'mobi'
]

KNOWN_SAFE_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'twitter.com',
    'x.com', 'instagram.com', 'linkedin.com', 'github.com',
    'microsoft.com', 'apple.com', 'amazon.com', 'netflix.com',
    'wikipedia.org', 'reddit.com', 'stackoverflow.com',
    'medium.com', 'whatsapp.com', 'telegram.org', 'zoom.us',
    'dropbox.com', 'drive.google.com', 'docs.google.com',
    'outlook.com', 'live.com', 'office.com', 'adobe.com',
    'spotify.com', 'discord.com', 'slack.com', 'notion.so',
    'figma.com', 'canva.com', 'paypal.com', 'stripe.com',
    'vercel.app', 'netlify.app', 'herokuapp.com'
]

MALWARE_EXTENSIONS = [
    '.exe', '.bat', '.cmd', '.msi', '.scr', '.pif', '.com', '.vbs',
    '.jar', '.ps1', '.sh', '.apk', '.dmg', '.iso', '.img',
    '.dll', '.sys', '.cpl', '.hta', '.wsf', '.wsc', '.reg'
]

SPOOF_TARGETS = [
    'google', 'facebook', 'amazon', 'microsoft', 'apple',
    'paypal', 'netflix', 'instagram', 'twitter', 'whatsapp',
    'linkedin', 'dropbox', 'github', 'yahoo', 'outlook'
]


# ==================== HELPER FUNCTIONS ====================

def levenshtein(a: str, b: str) -> int:
    """Calculate Levenshtein distance between two strings."""
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)
    matrix = [[0] * (len(a) + 1) for _ in range(len(b) + 1)]
    for i in range(len(b) + 1):
        matrix[i][0] = i
    for j in range(len(a) + 1):
        matrix[0][j] = j
    for i in range(1, len(b) + 1):
        for j in range(1, len(a) + 1):
            if b[i - 1] == a[j - 1]:
                matrix[i][j] = matrix[i - 1][j - 1]
            else:
                matrix[i][j] = min(
                    matrix[i - 1][j - 1] + 1,
                    matrix[i][j - 1] + 1,
                    matrix[i - 1][j] + 1
                )
    return matrix[len(b)][len(a)]


def domain_core(hostname: str) -> str:
    """Extract the registrable domain (last two labels)."""
    parts = hostname.split('.')
    if len(parts) >= 2:
        return f"{parts[-2]}.{parts[-1]}"
    return hostname


# ==================== MAIN ANALYSIS ====================

def analyze(url_text: str) -> dict:
    """
    Analyze a URL for threats.

    Args:
        url_text: Raw URL string or text containing a URL

    Returns:
        dict with keys: url, score, level, reasons
    """
    # Extract URL from text
    match = re.search(r'https?://[^\s<>"{}|\\^`\[\]]+', url_text, re.IGNORECASE)
    raw_url = match.group(0) if match else url_text.strip()

    # Add protocol if missing
    if not re.match(r'^https?://', raw_url, re.IGNORECASE):
        raw_url = 'https://' + raw_url

    # Clean trailing punctuation
    raw_url = re.sub(r'[.,;:!?)]+$', '', raw_url)

    reasons = []
    total_weight = 0

    # Parse URL
    try:
        parsed = urlparse(raw_url)
        hostname = (parsed.hostname or '').lower()
        pathname = (parsed.path or '').lower()
        full_url = raw_url.lower()
        query = (parsed.query or '').lower()
        tld = hostname.split('.')[-1] if hostname else ''
        core = domain_core(hostname)
    except Exception:
        return {
            'url': raw_url,
            'score': 85,
            'level': 'RED',
            'reasons': [{
                'rule': 'Invalid URL',
                'weight': 85,
                'description': 'The input is not a valid URL — this itself is suspicious.'
            }]
        }

    # ---- Rule 1: Protocol check ----
    if parsed.scheme == 'http':
        reasons.append({
            'rule': 'No SSL/HTTPS',
            'weight': 25,
            'description': 'Uses HTTP instead of HTTPS. Data is NOT encrypted and can be intercepted.'
        })
        total_weight += 25

    # ---- Rule 2: IP address URL ----
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
        reasons.append({
            'rule': 'IP Address URL',
            'weight': 35,
            'description': 'Uses a raw IP address instead of a domain name. Phishing sites often hide behind IPs.'
        })
        total_weight += 35

    # ---- Rule 3: URL shortener ----
    if any(hostname == d or hostname.endswith('.' + d) for d in SHORTENER_DOMAINS):
        reasons.append({
            'rule': 'URL Shortener',
            'weight': 20,
            'description': 'Shortened URL — the real destination is hidden. Attackers use shorteners to disguise malicious links.'
        })
        total_weight += 20

    # ---- Rule 4: Phishing keywords ----
    found = [kw for kw in PHISHING_KEYWORDS if kw in full_url]
    found = list(set(found))  # deduplicate
    if found:
        kw_weight = min(len(found) * 8, 40)
        reasons.append({
            'rule': 'Phishing Keywords',
            'weight': kw_weight,
            'description': f'Found {len(found)} suspicious keyword{"s" if len(found) > 1 else ""}: {", ".join(found[:5])}.'
        })
        total_weight += kw_weight

    # ---- Rule 5: Suspicious TLD ----
    if tld in SUSPICIOUS_TLDS:
        reasons.append({
            'rule': 'Suspicious Domain Extension',
            'weight': 20,
            'description': f'The .{tld} extension is commonly used by spam and phishing sites.'
        })
        total_weight += 20

    # ---- Rule 6: Excessive subdomains ----
    subdomain_count = len(hostname.split('.')) - 2
    if subdomain_count >= 3:
        reasons.append({
            'rule': 'Excessive Subdomains',
            'weight': 20,
            'description': f'{subdomain_count} subdomains detected. Attackers stack subdomains to mimic trusted sites.'
        })
        total_weight += 20

    # ---- Rule 7: Typosquatting / domain spoofing ----
    host_clean = re.sub(r'[0-9.\-]', '', hostname)
    for brand in SPOOF_TARGETS:
        dist = levenshtein(host_clean, brand)
        if 0 < dist <= 2 and brand not in core:
            reasons.append({
                'rule': 'Domain Spoofing',
                'weight': 40,
                'description': f'Domain looks very similar to "{brand}" — likely a typosquatting attack.'
            })
            total_weight += 40
            break  # one is enough

    # ---- Rule 8: @ symbol ----
    if '@' in raw_url:
        reasons.append({
            'rule': '@ Symbol in URL',
            'weight': 30,
            'description': 'Contains @ symbol which can redirect to a different site. The part before @ is ignored.'
        })
        total_weight += 30

    # ---- Rule 9: Encoded characters ----
    encoded_count = len(re.findall(r'%[0-9a-fA-F]{2}', raw_url))
    if encoded_count > 3:
        reasons.append({
            'rule': 'Encoded Characters',
            'weight': 15,
            'description': f'{encoded_count} encoded characters. Excessive encoding hides real URL content.'
        })
        total_weight += 15

    # ---- Rule 10: Long URL ----
    if len(raw_url) > 120:
        reasons.append({
            'rule': 'Unusually Long URL',
            'weight': 10,
            'description': f'{len(raw_url)} characters long. Long URLs hide suspicious parts.'
        })
        total_weight += 10

    # ---- Rule 11: Malware extension ----
    for ext in MALWARE_EXTENSIONS:
        if pathname.endswith(ext):
            reasons.append({
                'rule': 'Dangerous File Download',
                'weight': 45,
                'description': f'Points to a {ext} file. This can install malware on your device.'
            })
            total_weight += 45
            break

    # ---- Rule 12: Redirect chain ----
    redirect_count = len(re.findall(r'https?://', full_url, re.IGNORECASE))
    if redirect_count > 1:
        reasons.append({
            'rule': 'Redirect Chain',
            'weight': 25,
            'description': f'{redirect_count} embedded URLs detected — a redirect chain through tracking/phishing pages.'
        })
        total_weight += 25

    # ---- Rule 13: Unusual port ----
    if parsed.port and str(parsed.port) not in ['80', '443', '8080', '8443']:
        reasons.append({
            'rule': 'Unusual Port',
            'weight': 15,
            'description': f'Uses port {parsed.port}. Legitimate sites use standard ports (80/443).'
        })
        total_weight += 15

    # ---- Rule 14: Homograph attack ----
    try:
        hostname.encode('ascii')
    except UnicodeEncodeError:
        reasons.append({
            'rule': 'Homograph Attack',
            'weight': 35,
            'description': 'Domain contains non-ASCII characters that may visually impersonate a legitimate domain.'
        })
        total_weight += 35

    # ---- Rule 15: Suspicious query params ----
    if re.search(r'[?&](redirect|url|next|goto|return|continue|dest|target|link)=', query):
        reasons.append({
            'rule': 'Suspicious Redirect Parameter',
            'weight': 15,
            'description': 'Contains a redirect parameter that could send you to a malicious site.'
        })
        total_weight += 15

    # ---- Rule 16: Double extension ----
    if re.search(r'\.[a-z]{2,4}\.[a-z]{2,4}$', pathname) and \
       not re.search(r'\.(co|com|org|net)\.[a-z]{2}$', pathname):
        reasons.append({
            'rule': 'Double File Extension',
            'weight': 25,
            'description': 'Double file extension — a trick to disguise malicious file types.'
        })
        total_weight += 25

    # ---- Bonus: Known safe domain ----
    is_safe = any(hostname == d or hostname.endswith('.' + d) for d in KNOWN_SAFE_DOMAINS)
    if is_safe and len(reasons) <= 1:
        total_weight = max(total_weight - 20, 0)

    # ---- Final score ----
    score = min(round(total_weight), 100)

    if score == 0 and not is_safe:
        score = 5
        reasons.append({
            'rule': 'Basic Scan Complete',
            'weight': 5,
            'description': 'No known threat patterns detected. URL appears clean.'
        })
    if score == 0 and is_safe:
        reasons.append({
            'rule': 'Trusted Domain',
            'weight': 0,
            'description': 'Well-known, trusted domain. No threats detected.'
        })

    if score <= 30:
        level = 'GREEN'
    elif score <= 60:
        level = 'YELLOW'
    else:
        level = 'RED'

    return {
        'url': raw_url,
        'score': score,
        'level': level,
        'reasons': reasons
    }
