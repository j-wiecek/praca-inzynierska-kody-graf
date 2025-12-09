import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

# whois może być zawodny; import łagodnie
try:
    import whois as whois_mod
except Exception:
    whois_mod = None

def _whois_domain_age_days(host: str):
    """
    Zwraca liczbę dni (int) od utworzenia domeny.
    Jeśli brak danych -> None (nie 0).
    """
    if not whois_mod:
        return None
    try:
        w = whois_mod.whois(host)
        creation = w.creation_date
        if not creation:
            return None
        # czasem jest lista
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(creation, str):
            for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d-%b-%Y", "%Y.%m.%d"):
                try:
                    creation = datetime.strptime(creation, fmt)
                    break
                except Exception:
                    continue
            if isinstance(creation, str):
                return None
        if not isinstance(creation, datetime):
            return None
        delta = datetime.utcnow() - creation
        return max(delta.days, 0)
    except Exception:
        return None

def _dns_resolves(host: str):
    try:
        socket.gethostbyname(host)
        return True
    except Exception:
        return False

def _tls_valid(host: str, timeout=3):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(timeout)
            s.connect((host, 443))
            cert = s.getpeercert()
            not_after = cert.get('notAfter')
            if not not_after:
                return None
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            except Exception:
                try:
                    expiry = datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    return None
            return expiry > datetime.utcnow()
    except Exception:
        # zwróć False jeśli nie można się połączyć na 443 (może brak TLS) - ale nie wyrzucaj wyjątku
        return False

def get_url_metadata(url: str):
    """
    Zwraca dict z możliwymi kluczami:
      'host', 'domain_age_days' (int or None), 'dns_resolves' (bool), 'tls_valid' (bool/None)
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return {}

    host = parsed.hostname
    if not host:
        return {}

    meta = {'host': host}

    # WHOIS -> age in days or None
    try:
        age = _whois_domain_age_days(host)
        meta['domain_age_days'] = age  # int or None
    except Exception:
        meta['domain_age_days'] = None

    # DNS
    try:
        meta['dns_resolves'] = _dns_resolves(host)
    except Exception:
        meta['dns_resolves'] = False

    # TLS
    try:
        meta['tls_valid'] = _tls_valid(host)
    except Exception:
        meta['tls_valid'] = False

    return meta