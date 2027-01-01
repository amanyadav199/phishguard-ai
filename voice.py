import os
import glob
from faster_whisper import WhisperModel

folders = [
    os.path.expanduser("~/Documents"),
    os.path.expanduser("~/Downloads"),
    os.path.expanduser("~/Music"),
]
extensions = ("*.m4a", "*.mp3", "*.wav", "*.ogg", "*.opus")

files = []
for folder in folders:
    for ext in extensions:
        files += glob.glob(os.path.join(folder, "**", ext), recursive=True)

if not files:
    print("No audio file found")
    raise SystemExit

path = max(files, key=os.path.getmtime)
print("File:", path)

model = WhisperModel("small", device="cpu", compute_type="int8")

segments, info = model.transcribe(
    path,
    beam_size=5,
    language="hi",
    task="translate",
    initial_prompt="OTP, KYC, bank account, UPI, PIN, CVV, verify, blocked, urgent",
)

text = " ".join(segment.text for segment in segments)

print("Language:", info.language)
print("Text:", text)

keywords = {
    "otp": 40,
    "account will be closed": 30,
    "bank": 10,
    "kyc": 30,
    "upi": 20,
    "pin": 30,
    "cvv": 30,
    "verify": 15,
    "blocked": 20,
    "urgent": 15,
}

text_lower = text.lower()
matched = [word for word in keywords if word in text_lower]
score = min(sum(keywords[word] for word in matched), 100)

print(f"Matched keywords: {matched}")
print(f"Risk score: {score}/100")
