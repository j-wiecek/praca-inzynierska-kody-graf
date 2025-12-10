import keyboard
import string


ESCAPE_SEQUENCE = ['3','2','1']
ALLOWED_KEYS = list(string.ascii_lowercase + string.ascii_uppercase + string.digits + "!@#$%^&*()")


def handle_key(event):
    if event.event_type != "down":
        return
    print(event.name)


def apply_whitelist(allowed_keys):
    all_keys = keyboard.all_modifiers.union(
        {chr(i) for i in range(32, 127)}  # wszystkie ASCII
    )

    # Dodatkowo dodaj klawisze specjalne znane przez keyboard
    all_keys.update([
        "enter", "tab", "space", "esc", "shift", "ctrl", "alt", "backspace",
        "caps lock", "left", "right", "up", "down", "insert", "delete"
    ])

    for key in all_keys:
        if key not in allowed_keys:
            try:
                keyboard.block_key(key)
            except ValueError:
                pass


ESCAPE_SEQUENCE = list(input("Podaj klawisze których jednoczesne naciśnięcie opuści tryb blokujący:"))
print(f"Listening for barcode scans... (press {'+'.join(ESCAPE_SEQUENCE)} to quit)")
apply_whitelist(ALLOWED_KEYS)
keyboard.hook(handle_key)
keyboard.wait('+'.join(ESCAPE_SEQUENCE))