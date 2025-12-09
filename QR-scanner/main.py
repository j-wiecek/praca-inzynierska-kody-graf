import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox
from qr_reader import decode_qr
from vt_client import submit_url_for_analysis, get_analysis_result, vt_score_from_attributes
from heuristics import analyze_url_heuristics

BG_COLOR = "#f0f0f0"
FG_COLOR = "#111111"
ACCENT = "#111111"

VT_WEIGHT = 0.9
HEUR_WEIGHT = 0.1


def worker_analyze(url, update_callback):
    """
    Worker uruchamiany w tle (wątek). Wykonuje:
      - analizę heurystyczną (może wywołać whois/tls)
      - wysyła URL do VirusTotal i czeka na wynik (poll)
    Po zakończeniu wywołuje update_callback(vt_result, heur_result).
    """
    heur = None
    vt = None

    # heurystyka (może korzystać z whois/tls) — robi to równolegle
    try:
        heur = analyze_url_heuristics(url)
    except Exception as e:
        heur = {'error': str(e)}

    # VirusTotal: próbuje wysłać i pobrać wynik (z timeoutem)
    try:
        analysis_id = submit_url_for_analysis(url)
        if isinstance(analysis_id, dict) and 'error' in analysis_id:
            vt = None
        else:
            # polling do max_wait sekund (np. 15s)
            max_wait = 15
            start = time.time()
            attrs = None
            while time.time() - start < max_wait:
                attrs = get_analysis_result(analysis_id)
                if isinstance(attrs, dict) and attrs.get('stats'):
                    break
                # jeśli otrzymano error natychmiast przerwij
                if isinstance(attrs, dict) and attrs.get('error'):
                    attrs = None
                    break
                time.sleep(1)
            if attrs and isinstance(attrs, dict) and attrs.get('stats'):
                vt = vt_score_from_attributes(attrs)
            else:
                vt = None
    except Exception:
        vt = None

    update_callback(vt, heur)


class App:
    def __init__(self, root):
        self.root = root
        root.title("QR Threat Analyzer")
        root.configure(bg=BG_COLOR)
        root.geometry("760x620")

        frame = tk.Frame(root, bg=BG_COLOR)
        frame.pack(padx=20, pady=20, fill='both', expand=True)

        title = tk.Label(frame, text="QR Threat Analyzer", bg=BG_COLOR, fg=ACCENT, font=("Arial", 18, "bold"))
        title.pack(anchor='w')

        btn = tk.Button(frame, text="Wybierz plik z kodem QR", command=self.select_file, bg=ACCENT, fg="black",
                        font=("Arial", 12), width=28)
        btn.pack(anchor='w', pady=(10, 12))

        self.status_label = tk.Label(frame, text="Gotowy", bg=BG_COLOR, fg=FG_COLOR, font=("Arial", 10))
        self.status_label.pack(anchor='w')

        self.result_text = tk.Text(frame, width=90, height=24, bg="white", fg="black", font=("Consolas", 10))
        self.result_text.pack(pady=(12, 8), fill='both', expand=True)

        # pasek ryzyka
        bar_frame = tk.Frame(frame, bg=BG_COLOR)
        bar_frame.pack(fill='x', pady=(4, 0))
        self.trust_label = tk.Label(bar_frame, text="Trust Score: -", bg=BG_COLOR, fg=FG_COLOR, font=("Arial", 11, "bold"))
        self.trust_label.pack(side='left')
        self.bar_canvas = tk.Canvas(bar_frame, width=360, height=20, bg="#ddd", highlightthickness=0)
        self.bar_canvas.pack(side='left', padx=(10, 0))

    def select_file(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png;*.jpg;*.jpeg;*.bmp;*.gif")])
        if not path:
            return
        self.result_text.delete("1.0", tk.END)
        self.status_label.config(text="Odczytuję QR...")
        content = decode_qr(path)
        if not content:
            messagebox.showerror("Błąd", "Nie udało się odczytać kodu QR z pliku.")
            self.status_label.config(text="Gotowy")
            return

        self.result_text.insert(tk.END, f"Zawartość QR:\n{content}\n\n")
        # start background worker
        self.status_label.config(text="Analiza (heurystyka + VirusTotal)...")
        threading.Thread(target=worker_analyze, args=(content, self._on_analysis_done), daemon=True).start()

    def _on_analysis_done(self, vt_result, heur_result):
        self.root.after(0, lambda: self.show_results(vt_result, heur_result))

    def show_results(self, vt, heur):
        # vt: dict or None (vt['score'] in 0..1)
        # heur: dict with score in 0..100 (or error)
        self.result_text.insert(tk.END, "=== Heurystyka ===\n")
        if not heur or heur.get('error'):
            self.result_text.insert(tk.END, f"Brak/blad heurystyki: {heur.get('error') if heur else 'brak'}\n")
            heur_score = 0.0
        else:
            heur_score = heur.get('score', 0.0)
            self.result_text.insert(tk.END, f"Wynik heurystyki: {heur_score:.2f}/100  ({heur.get('verdict')})\n")
            # wypisz najważniejsze cechy i ich contribs (jeśli są)
            contributions = heur.get('contributions', {})
            if contributions:
                self.result_text.insert(tk.END, "Główne wkłady (feature: contrib):\n")
                # sortuj po absolute contrib malejąco
                items = sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)[:6]
                for k, v in items:
                    self.result_text.insert(tk.END, f"  - {k}: {v:+.3f}\n")

        self.result_text.insert(tk.END, "\n=== VirusTotal ===\n")
        # ADJUSTED VT SCORING 
        vt_score01 = None
        vt_positives = 0
        vt_total = 0
        vt_adj = None
        
        if vt:
            vt_score01 = vt.get('score', 0.0)  # oryginalny liniowy score
            vt_positives = int(vt.get('malicious', 0)) + int(vt.get('suspicious', 0))
            vt_total = int(vt.get('total', 0))
            # bezpieczny fallback
            if vt_total <= 0:
                # jeśli total nieznany, korzystamy z liniowego score jako proxy
                vt_total = vt_positives if vt_positives > 0 else 1
        
            # AGGRESSIVE ADJUSTMENT:
            # - brak wykryć -> 0
            # - >=1 wykrycie -> baza + mały dodatek proporcjonalny do pozycji
            if vt_positives == 0:
                vt_adj = 0.0
            else:
                fraction = vt_positives / vt_total
                base = 0.8               
                extra = 0.2 * fraction   
                vt_adj = min(0.99, base + extra)

            self.result_text.insert(tk.END, f"VT raw score: {vt_score01:.3f}, positives: {vt_positives}/{vt_total}\n")
            self.result_text.insert(tk.END, f"VT adjusted score: {vt_adj:.3f}\n")
        
        else:
            self.result_text.insert(tk.END, "Brak danych z VirusTotal.\n")
            vt_score01 = None
            vt_adj = None
        
        if vt_adj is not None:
            combined01 = VT_WEIGHT * vt_adj + HEUR_WEIGHT * (heur_score / 100.0)
        else:
            combined01 = (heur_score / 100.0)
        
        trust_score = round(combined01 * 100.0, 2)

        # update bar and label
        self._update_trust_ui(trust_score)

        self.status_label.config(text="Zakończono analizy")

    def _update_trust_ui(self, trust_score):
        # kolor: zielony <20, żółty <50, czerwony >=50
        self.trust_label.config(text=f"Trust Score: {trust_score}/100")
        self.bar_canvas.delete("all")
        w = 360
        fill = int((trust_score / 100.0) * w)
        if trust_score < 20:
            color = "#3cb371"
        elif trust_score < 50:
            color = "#ffa500"
        else:
            color = "#ff4444"
        self.bar_canvas.create_rectangle(0, 0, fill, 20, fill=color, width=0)
        # border
        self.bar_canvas.create_rectangle(0, 0, w, 20, outline="#bbbbbb", width=1)


if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    root.mainloop()