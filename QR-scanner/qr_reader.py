from pyzbar.pyzbar import decode
from PIL import Image
import re

URL_REGEX = re.compile(r"https?://[\w\-\.\:/?=&%#~+]+", re.IGNORECASE)

def read_qr_from_image(path):
    img = Image.open(path)
    decoded = decode(img)
    if not decoded:
        return None
    return decoded[0].data.decode('utf-8')

def extract_url(text):
    if not text:
        return None
    m = URL_REGEX.search(text)
    return m.group(0) if m else None

def decode_qr(path, prefer_url=True):
    content = read_qr_from_image(path)
    if not content:
        return None

    if prefer_url:
        url = extract_url(content)
        return url if url else content

    return content

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Użycie: python3 qr_reader.py ścieżka_do_pliku")
    else:
        p = sys.argv[1]
        c = decode_qr(p)
        print("Decode result:", c)