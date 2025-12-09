import math
import re
from urllib.parse import urlparse
from collections import Counter
from url_analysis import get_url_metadata

# podejrzane słowa
SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'confirm', 'account', 'signin', 'secure', 'update', 'bank',
    'password', 'wp-admin', 'auth', 'webscr', 'ebayisapi'
]

# lista znanych marek (do rozszerzenia)
KNOWN_BRANDS = [
    'paypal', 'google', 'facebook', 'amazon', 'microsoft', 'apple', 'nike', 'zara'
]

IP_HOST_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
PUNY_RE = re.compile(r'xn--', re.IGNORECASE)
NON_ASCII_RE = re.compile(r'[^\x00-\x7F]')

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    # normalizacja
    return max(0.0, min(1.0, ent / 8.0))

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * lb
        for j, cb in enumerate(b, 1):
            add = prev[j] + 1
            delete = cur[j - 1] + 1
            change = prev[j - 1] + (0 if ca == cb else 1)
            cur[j] = min(add, delete, change)
        prev = cur
    return prev[lb]

def _min_levenshtein_to_brands(host: str):
    parts = host.split('.')
    min_d = None
    best_brand = None
    for part in parts:
        for brand in KNOWN_BRANDS:
            d = _levenshtein(part.lower(), brand.lower())
            if min_d is None or d < min_d:
                min_d = d
                best_brand = brand
    return (min_d if min_d is not None else 999), best_brand

def _safe_div(a, b):
    return a / b if b else 0.0

def analyze_url_heuristics(url: str):
    """
    Zwraca:
      {
        'score': 0..100,
        'score01': 0..1,
        'verdict': 'low'|'medium'|'high',
        'features': {...},
        'contributions': {...},
        'issues': [...]
      }
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return {'error': 'invalid url'}

    host = parsed.hostname or ''
    scheme = (parsed.scheme or '').lower()
    path = parsed.path or ''
    query = parsed.query or ''

    features = {}
    issues = []

    # podstawowe flagi
    features['has_https'] = 1.0 if scheme == 'https' else 0.0
    features['host_is_ip'] = 1.0 if IP_HOST_RE.match(host) else 0.0
    features['contains_at'] = 1.0 if '@' in url else 0.0
    features['punycode'] = 1.0 if PUNY_RE.search(host) else 0.0
    features['non_ascii'] = 1.0 if NON_ASCII_RE.search(url) else 0.0
    features['has_port'] = 1.0 if parsed.port else 0.0

    # długości / normalizacje
    features['url_len'] = min(len(url), 1000) / 1000.0
    features['host_len'] = min(len(host), 255) / 255.0
    features['path_depth'] = min(len([p for p in path.split('/') if p]), 10) / 10.0
    features['query_len'] = min(len(query), 500) / 500.0

    # entropia, cyfr ratio, dash count
    features['entropy'] = _shannon_entropy(url)
    digits = sum(c.isdigit() for c in url)
    features['digit_ratio'] = _safe_div(digits, len(url))
    features['dash_count'] = min(host.count('-'), 10) / 10.0

    # suspicious keywords
    low = url.lower()
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in low]
    features['suspicious_keywords_count'] = min(len(found_kw), 5) / 5.0

    # brand similarity (Levenshtein) - ale ignoruj jeśli marka to główna domena
    lev, brand = _min_levenshtein_to_brands(host)
    if lev <= 0:
        lev_norm = 1.0
    elif lev < 10:
        lev_norm = 1.0 - (lev / 10.0)
    else:
        lev_norm = 0.0

    # sprawdź główną domenę (bez subdomen)
    main_domain = ''
    try:
        parts = [p for p in host.split('.') if p]
        if len(parts) >= 2:
            main_domain = parts[-2]  # 'zara' z 'www.zara.com' lub 'zara' z 'zara.com'
    except Exception:
        main_domain = ''

    # jeśli brand odpowiada main_domain -> ignoruj brand_similarity
    if brand and main_domain and brand.lower() == main_domain.lower():
        features['brand_similarity'] = 0.0
        brand_penalty_note = False
    else:
        features['brand_similarity'] = lev_norm
        brand_penalty_note = lev_norm > 0

    features['brand_matched'] = brand

    # host label lengths / subdomain depth
    parts2 = host.split('.')
    long_part = max((len(p) for p in parts2), default=0)
    features['max_label_len'] = min(long_part, 63) / 63.0
    features['subdomain_depth'] = min(max(len(parts2) - 2, 0), 10) / 10.0

    # metadata z whois/dns/tls
    meta = get_url_metadata(url)
    # domain_age_days: jeśli None -> neutralne (0.5), inaczej normalizowane
    domain_age = None
    if meta and 'domain_age_days' in meta:
        domain_age = meta.get('domain_age_days')  # może być None albo int
    if domain_age is None:
        features['domain_age_days'] = 0.5  # neutralnie
    else:
        features['domain_age_days'] = min(domain_age / 3650.0, 1.0)

    # dns_resolves/tls_valid - jeśli meta nie zawiera -> neutralne 0.5
    if meta is None:
        features['dns_resolves'] = 0.5
        features['tls_valid'] = 0.5
    else:
        features['dns_resolves'] = 1.0 if meta.get('dns_resolves') else 0.0
        features['tls_valid'] = 1.0 if meta.get('tls_valid') else 0.0

    weights = {
        'has_https': -0.1,
        'host_is_ip': 1.4,
        'contains_at': 0.8,
        'punycode': 1.1,
        'non_ascii': 0.5,
        'has_port': 0.4,
        'url_len': 0.4,
        'host_len': 0.2,
        'path_depth': 0.3,
        'query_len': 0.2,
        'entropy': 1.0,
        'digit_ratio': 0.7,
        'dash_count': 0.3,
        'suspicious_keywords_count': 1.2,
        'brand_similarity': 0.5,   # mniejsza waga + wyjątek dla głównej domeny
        'max_label_len': 0.3,
        'subdomain_depth': 0.5,
        'domain_age_days': -0.8,
        'dns_resolves': -0.5,
        'tls_valid': -0.1
    }

    bias = -0.8
    raw = bias
    contributions = {}

    for k, v in features.items():
        if k in weights:
            contrib = weights[k] * v
            contributions[k] = round(contrib, 6)
            raw += contrib

    # sigmoid -> 0..1, potem skala 0..100
    sigmoid = lambda x: 1.0 / (1.0 + math.exp(-x))
    s01 = sigmoid(raw)
    score = round(s01 * 100.0, 2)

    if score < 20:
        verdict = 'low'
    elif score < 50:
        verdict = 'medium'
    else:
        verdict = 'high'

    issues.append({'check': 'https', 'ok': features['has_https'] == 1.0})
    # dns_resolves/tls_valid: jeśli neutralne (0.5) pokaż jako unknown
    dns_ok = None
    if features['dns_resolves'] == 1.0:
        dns_ok = True
    elif features['dns_resolves'] == 0.0:
        dns_ok = False
    issues.append({'check': 'dns_resolves', 'ok': dns_ok})
    tls_ok = None
    if features['tls_valid'] == 1.0:
        tls_ok = True
    elif features['tls_valid'] == 0.0:
        tls_ok = False
    issues.append({'check': 'tls_valid', 'ok': tls_ok})

    if found_kw:
        issues.append({'check': 'suspicious_keywords', 'ok': False, 'found': found_kw})
    if brand_penalty_note:
        issues.append({'check': 'brand_similarity', 'ok': False, 'note': f'{brand} ({features["brand_similarity"]:.2f})'})

    return {
        'score': score,
        'score01': s01,
        'verdict': verdict,
        'features': features,
        'contributions': contributions,
        'issues': issues,
        'raw_sum': raw
    }