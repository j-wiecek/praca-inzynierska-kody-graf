import binascii
import tkinter as tk
from tkinter import messagebox, simpledialog, filedialog, Toplevel, scrolledtext
import base64
import json
import io
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError
import qrcode
from pyzbar.pyzbar import decode
from PIL import Image

from db_utils import init_db, create_user, list_users, get_user, get_public_key

def generate_signed_qr(username, payload):
    user = get_user(username)
    if not user:
        return None, "User not found"
    private_bytes = user[3]
    if hasattr(private_bytes, "tobytes"):
        private_bytes = private_bytes.tobytes()
    if len(private_bytes) != 32:
        return None, "Private key length is not 32 bytes"
    sk = SigningKey(private_bytes)
    author_id = username
    message = (author_id + payload).encode()
    signature = sk.sign(message).signature
    signature_b64 = base64.b64encode(signature).decode()
    data = {
        "author_id": author_id,
        "payload": payload,
        "signature": signature_b64
    }
    json_data = json.dumps(data)
    qr = qrcode.make(json_data)
    img_byte_arr = io.BytesIO()
    qr.save(img_byte_arr, format='PNG')
    img_byte_arr.seek(0)
    return img_byte_arr, None

def verify_qr_from_path(qr_path):
    img = Image.open(qr_path)
    decoded_objs = decode(img)
    if not decoded_objs:
        return False, "No QR code found"
    try:
        data = json.loads(decoded_objs[0].data.decode())
        author_id = data["author_id"]
        payload = data["payload"]
        signature = base64.b64decode(data["signature"])
        public_bytes = get_public_key(author_id)
        if not public_bytes:
            return False, "Author not found in database"
        if hasattr(public_bytes, "tobytes"):
            public_bytes = public_bytes.tobytes()
        if len(public_bytes) != 32:
            return False, "Public key length is not 32 bytes"
        vk = VerifyKey(public_bytes)
        vk.verify((author_id + payload).encode(), signature)
        return True, f"Podpis poprawny!\nAutor: {author_id}\nTreść: {payload}"
    except BadSignatureError:
        return False, "Nieprawidłowy podpis!"
    except Exception as e:
        return False, f"Błąd podczas weryfikacji: {e}"

def show_users():
	users = list_users()
	if not users:
		messagebox.showinfo("Baza użytkowników", "Brak użytkowników w bazie.")
		return
	win = Toplevel()
	win.title("Baza użytkowników i kluczy")
	text = scrolledtext.ScrolledText(win, width=90, height=20)
	text.pack(padx=10, pady=10)
	text.insert(tk.END, "ID | Nazwa użytkownika | Klucz publiczny (hex) | Klucz prywatny (hex) \n")
	text.insert(tk.END, "*"*100 + "\n")
	for uid, username in users:
		user = get_user(username) 
		pub = binascii.hexlify(user[2]).decode() if user[2] else "-"
		priv = binascii.hexlify(user[3]).decode() if user[3] else "-"
		text.insert(tk.END, f"{uid} | {username} | {pub} | {priv}\n")
	text.config(state=tk.DISABLED)

class QRApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("QR Code EdDSA App")
        self.geometry("400x300")
        init_db()
        self.create_widgets()

    def create_widgets(self):
        self.btn_create_user = tk.Button(self, text="Stwórz nowego użytkownika", command=self.create_user)
        self.btn_create_user.pack(pady=10)
        self.btn_generate_qr = tk.Button(self, text="Wygeneruj podpisany kod QR", command=self.generate_qr)
        self.btn_generate_qr.pack(pady=10)
        self.btn_verify_qr = tk.Button(self, text="Odczytaj i zweryfikuj kod QR", command=self.verify_qr)
        self.btn_verify_qr.pack(pady=10)
        self.btn_show_users = tk.Button(self, text="Wyświetl bazę użytkowników i kluczy", command=show_users)
        self.btn_show_users.pack(pady=10)

    def create_user(self):
        username = simpledialog.askstring("Nowy użytkownik", "Podaj nazwę użytkownika:")
        if username:
            try:
                create_user(username)
                messagebox.showinfo("Sukces", f"Użytkownik '{username}' został utworzony.")
            except Exception as e:
                messagebox.showerror("Błąd", f"Nie udało się utworzyć użytkownika: {e}")

    def generate_qr(self):
        users = list_users()
        if not users:
            messagebox.showerror("Błąd", "Brak użytkowników. Najpierw utwórz użytkownika.")
            return
        user_names = [u[1] for u in users]
        username = simpledialog.askstring("Wybierz użytkownika", f"Dostępni użytkownicy:\n{', '.join(user_names)}\nPodaj nazwę użytkownika:")
        if username not in user_names:
            messagebox.showerror("Błąd", "Nie znaleziono użytkownika.")
            return
        payload = simpledialog.askstring("Dane do podpisania", "Podaj treść do podpisania (np. URL):")
        if not payload:
            messagebox.showerror("Błąd", "Treść nie może być pusta.")
            return
        img_byte_arr, err = generate_signed_qr(username, payload)
        if err:
            messagebox.showerror("Błąd", err)
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG files", "*.png")], title="Zapisz kod QR")
        if file_path:
            with open(file_path, "wb") as f:
                f.write(img_byte_arr.read())
            messagebox.showinfo("Sukces", f"Kod QR zapisany jako {file_path}")

    def verify_qr(self):
        file_path = filedialog.askopenfilename(filetypes=[("PNG files", "*.png")], title="Wybierz plik z kodem QR")
        if not file_path:
            return
        valid, msg = verify_qr_from_path(file_path)
        if valid:
            messagebox.showinfo("Weryfikacja podpisu", msg)
        else:
            messagebox.showerror("Weryfikacja podpisu", msg)

if __name__ == '__main__':
    app = QRApp()
    app.mainloop()
