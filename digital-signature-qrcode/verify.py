import base64
import binascii
import json
import qrcode
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError
from PIL import Image
from pyzbar.pyzbar import decode

def step_by_step_sign():
    print("=== GENEROWANIE PODPISANEGO KODU QR ===")
    choice = input("Czy chcesz wygenerować nową parę kluczy? (t/n): ").strip().lower()
    if choice == 't':
        sk = SigningKey.generate()
        vk = sk.verify_key
        priv_hex = sk.encode().hex()
        pub_hex = vk.encode().hex()
        print(f"Nowy klucz prywatny (hex): {priv_hex}")
        print(f"Nowy klucz publiczny (hex): {pub_hex}")
    else:
        priv_hex = input("Podaj klucz prywatny (hex, 64 znaki): ").strip()
        pub_hex = input("Podaj odpowiadający klucz publiczny (hex, 64 znaki): ").strip()
        sk = SigningKey(binascii.unhexlify(priv_hex))
        vk = VerifyKey(binascii.unhexlify(pub_hex))

    author_id = input("Podaj author_id (np. nazwę użytkownika): ").strip()
    payload = input("Podaj payload (np. URL): ").strip()

    print("\n--- Krok 1: Tworzenie wiadomości ---")
    message = (author_id + payload).encode()
    print("Wiadomość do podpisania (bytes):", message)

    print("\n--- Krok 2: Podpisywanie wiadomości ---")
    signature = sk.sign(message).signature
    print("Podpis (bytes):", signature)
    signature_b64 = base64.b64encode(signature).decode()
    print("Podpis (base64):", signature_b64)

    print("\n--- Krok 3: Przygotowanie danych do QR ---")
    data = {
        "author_id": author_id,
        "payload": payload,
        "signature": signature_b64
    }
    json_data = json.dumps(data)
    print("Dane JSON do zakodowania w QR:", json_data)

    print("\n--- Krok 4: Generowanie kodu QR ---")
    qr = qrcode.make(json_data)
    qr_filename = input("Podaj nazwę pliku do zapisania kodu QR (np. signed_qr.png): ").strip()
    qr.save(qr_filename)
    print(f"Kod QR zapisany jako '{qr_filename}'")
    print("\n=== Podpisywanie zakończone ===\n")
    print("PAMIĘTAJ! Zachowaj klucz prywatny w bezpiecznym miejscu.")

def step_by_step_verify():
    print("=== WERYFIKACJA PODPISU Z KODU QR ===")
    pub_hex = input("Podaj klucz publiczny (hex, 64 znaki): ").strip()
    public_bytes = binascii.unhexlify(pub_hex)
    qr_path = input("Podaj ścieżkę do pliku z kodem QR (np. signed_qr.png): ").strip()

    print("\n--- Krok 1: Odczyt kodu QR ---")
    img = Image.open(qr_path)
    decoded_objs = decode(img)
    if not decoded_objs:
        print("Nie znaleziono kodu QR.")
        return
    data = json.loads(decoded_objs[0].data.decode())
    print("Dane z QR:", data)

    author_id = data["author_id"]
    payload = data["payload"]
    signature_b64 = data["signature"]
    signature = base64.b64decode(signature_b64)

    print("\n--- Krok 2: Przygotowanie danych do weryfikacji ---")
    print("Klucz publiczny (bajty):", public_bytes)
    print("Wiadomość do weryfikacji (bytes):", (author_id + payload).encode())
    print("Podpis (bytes):", signature)

    print("\n--- Krok 3: Weryfikacja podpisu ---")
    vk = VerifyKey(public_bytes)
    try:
        vk.verify((author_id + payload).encode(), signature)
        print("Podpis jest POPRAWNY!")
    except BadSignatureError:
        print("Podpis jest NIEPRAWIDŁOWY!")
    except Exception as e:
        print("Błąd podczas weryfikacji:", e)
    print("=== Weryfikacja zakończona ===\n")

if __name__ == "__main__":
    print("=== PODPISYWANIE I WERYFIKACJA KODÓW QR Z EdDSA (Ed25519) ===")
    print("Co chcesz zrobić?")
    print("1. Wygenerować nowy podpisany kod QR")
    print("2. Zweryfikować podpis z istniejącego kodu QR")
    choice = input("Wybierz 1 lub 2: ").strip()
    if choice == "1":
        step_by_step_sign()
    elif choice == "2":
        step_by_step_verify()
    else:
        print("Nieprawidłowy wybór.")
