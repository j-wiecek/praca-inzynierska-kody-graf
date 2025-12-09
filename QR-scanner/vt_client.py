import requests
import time
import os
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv('VT_API_KEY')

HEADERS = {
    'x-apikey': API_KEY
}

VT_URL = 'https://www.virustotal.com/api/v3/urls'
VT_ANALYSES = 'https://www.virustotal.com/api/v3/analyses/'


def submit_url_for_analysis(url: str):
    resp = requests.post(VT_URL, headers=HEADERS, data={'url': url})
    if resp.status_code not in (200, 201):
        return {'error': resp.text, 'status_code': resp.status_code}
    data = resp.json()
    return data['data']['id']


def get_analysis_result(analysis_id: str, wait_seconds=1, max_retries=10):
    url = VT_ANALYSES + analysis_id
    for i in range(max_retries):
        resp = requests.get(url, headers=HEADERS)
        if resp.status_code == 200:
            data = resp.json()['data']
            attrs = data.get('attributes', {})
            return attrs
        if resp.status_code in (202, 204):
            time.sleep(wait_seconds)
            continue
        return {'error': resp.text, 'status_code': resp.status_code}
    return {'error': 'timeout waiting for analysis'}


def vt_score_from_attributes(attrs: dict):
    stats = attrs.get('stats') or {}
    malicious = stats.get('malicious', 0)
    suspicious = stats.get('suspicious', 0)
    harmless = stats.get('harmless', 0)
    undetected = stats.get('undetected', 0)
    total_checks = malicious + suspicious + harmless + undetected
    if total_checks == 0:
        return None
    positives = malicious + suspicious
    score = positives / total_checks
    return {
        'score': score,
        'malicious': malicious,
        'suspicious': suspicious,
        'harmless': harmless,
        'undetected': undetected,
        'total': total_checks
    }