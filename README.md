Here's a comprehensive README for your CyberSec Toolkit project. It covers all implemented features, the algorithms used, and how each component works.

---

# 🔐 CyberSec Toolkit

A web‑based cybersecurity toolkit built with Flask (Python) and modern frontend technologies.  
It includes six essential security tools: **Antivirus Scanner**, **Anti‑Keylogger Virtual Keyboard**, **Firewall Simulator**, **Password Strength Checker & Generator**, **Message Encryption/Decryption**, and **Two‑Factor Authentication (TOTP)**.

---

## ✨ Features Overview

| Feature | Description |
|---------|-------------|
| **Antivirus Scanner** | Upload any file; the scanner uses multiple detection methods (hash matching, magic bytes, extension risk, regex patterns, entropy analysis) to determine if it's malicious. |
| **Anti‑Keylogger Keyboard** | An on‑screen virtual keyboard that lets you type without physical keystrokes, defeating most keyloggers. |
| **Firewall Simulator** | Create custom rules (allow/block) based on IP, port, protocol, and direction; test packets and see live animation and traffic logs. |
| **Password Tools** | Real‑time password strength scoring and a cryptographically strong password generator. |
| **Encryption/Decryption** | AES‑256 (Fernet) with PBKDF2 key derivation – encrypt and decrypt messages with a password. |
| **Two‑Factor Authentication** | Generate TOTP secrets, display QR codes, and verify 6‑digit tokens (RFC 6238 compliant). |

---

## 🛠️ How Each Feature Works (Algorithms & Implementation)

### 1️⃣ Antivirus Scanner

The scanner uses a **multi‑layered approach** to detect malware. Each uploaded file is processed through the following steps:

#### a) Hash Matching
- Computes **SHA‑256** and **MD5** hashes of the entire file.
- Compares against a built‑in dictionary of known malware hashes (e.g., EICAR test file).  
  *Algorithm:* Secure hash functions (SHA‑256) – fast and collision‑resistant.

#### b) Magic Bytes (File Type Detection)
- Reads the first 16 bytes of the file and matches against a list of known magic numbers:
  - `MZ` → Windows PE executable
  - `\x7fELF` → Linux ELF executable
  - `\xFE\xED\xFA\xCE` → Mach‑O (macOS) executable
  - `\xD0\xCF\x11\xE0` → OLE2 (Office documents with macros)
- Detects **extension‑magic‑byte mismatches** (e.g., a `.jpg` that’s actually an executable).  
  *Algorithm:* Byte‑prefix matching.

#### c) Extension Risk
- Maintains a list of high‑risk extensions (`.exe`, `.bat`, `.ps1`, `.js`, `.scr`, etc.) and assigns severity (HIGH, MEDIUM).  
  *Algorithm:* Lookup in a dictionary.

#### d) Pattern Scanning (Regular Expressions)
- Scans the first 1 MB of the file with 15+ regex patterns for known malware indicators:
  - **EICAR test string** – for verification.
  - **CMD/PowerShell execution** – `cmd.exe /c`, `powershell -EncodedCommand`.
  - **Ransomware patterns** – `vssadmin delete shadows`, `bcdedit`.
  - **Backdoor keywords** – `reverse_shell`, `meterpreter`.
  - **JavaScript obfuscation** – `fromCharCode`, `eval` with base64.
- Each match returns the rule name, severity, and a short excerpt.  
  *Algorithm:* Regular expression matching (Python `re`).

#### e) Entropy Analysis
- Calculates the **Shannon entropy** of the first 1 MB.  
  - Formula: `H = -∑ p_i * log2(p_i)` where `p_i` is the frequency of byte value `i`.
- High entropy (>7.2) often indicates packed, encrypted, or compressed malware.  
  *Algorithm:* Byte frequency count + entropy formula.

#### f) Null Byte Detection
- Checks if a file with a “safe” extension (`.txt`, `.html`, `.js`, `.py`) contains any null bytes (`\x00`) – a common trick to hide malicious code.  
  *Algorithm:* Byte‑by‑byte scan.

**Verdict**:  
The highest severity among all findings determines the final status (CLEAN, LOW, MEDIUM, HIGH, CRITICAL). Results are returned as JSON and rendered in the UI with detailed findings.

---

### 2️⃣ Anti‑Keylogger (On‑Screen Keyboard)

- A virtual keyboard built with HTML/CSS/JavaScript.
- Each key is a `<button>` that, when clicked, appends its character to an input field.
- **No physical keyboard events** are generated, so most keyloggers (which hook into low‑level keyboard APIs) cannot capture the input.
- Includes **Shift** and **Caps Lock** toggles, and special keys for space, backspace, and clear.
- This approach is a practical demonstration of defeating hardware/software keyloggers.

---

### 3️⃣ Firewall Simulator

Models a simple **stateful packet filter** using a rule‑based system.

#### Rule Definition
Each rule has:
- **Name** (optional)
- **Action**: `allow` or `block`
- **Protocol**: `TCP`, `UDP`, `ICMP`, or `ANY`
- **Direction**: `INBOUND`, `OUTBOUND`, or `BOTH`
- **Source IP**: single IP, CIDR range (e.g., `192.168.1.0/24`), or `*`
- **Destination IP**: same as source
- **Destination Port**: single port, port range (e.g., `8000-9000`), or `*`

#### Packet Evaluation
When a test packet is submitted (with source IP, dest IP, dest port, protocol, direction), the firewall:
1. Iterates over **enabled rules** in order.
2. For each rule, checks:
   - Protocol match (if rule protocol is `ANY` or equals packet protocol).
   - Direction match (if rule direction is `BOTH` or equals packet direction).
   - IP matching using `ipaddress.ip_network` – the rule IP can be a single IP or a CIDR range.
   - Port matching: exact match or range check (split by `-`).
3. The **first matching rule** determines the action.
4. If no rule matches, default policy is `ALLOW`.

The UI shows an animated packet flow, the verdict, and which rule was applied. All tests are logged.

*Algorithms:* Linear rule evaluation; IP matching uses CIDR inclusion; port range uses integer comparison.

---

### 4️⃣ Password Strength Checker & Generator

#### Strength Checker
- **Scoring** based on:
  - Length ≥ 8 → +1 point
  - Length ≥ 14 → +1 point
  - Contains uppercase → +1
  - Contains lowercase → +1
  - Contains digit → +1
  - Contains special character → +1
- Score 0–2 = Very Weak, 3 = Weak, 4 = Fair, 5 = Good, 6 = Very Strong.
- Feedback messages suggest missing character types.
- **Entropy** is also calculated client‑side to provide an extra measure.

#### Generator
- Uses Python’s `secrets` module (cryptographically secure random) to pick characters from a set including letters, digits, and punctuation.
- Rejects passwords that don’t contain at least one of each required character type (uppercase, lowercase, digit, special) to ensure strength.
- Length adjustable from 12 to 64 characters.

---

### 5️⃣ Encryption / Decryption

- Uses **Fernet** (symmetric authenticated encryption) from the `cryptography` library.
- Key derivation: PBKDF2‑HMAC‑SHA‑256 with a random salt and 480,000 iterations (OWASP recommended).
- Encryption:
  1. Generate random 16‑byte salt.
  2. Derive a 32‑byte key using PBKDF2.
  3. Encrypt plaintext with Fernet, producing a token.
  4. Concatenate salt + token, then base64‑encode for safe transport.
- Decryption:
  1. Base64‑decode the payload, extract salt and token.
  2. Derive key again using the provided password and salt.
  3. Decrypt with Fernet; any mismatch raises an exception.
- All operations are done on the server to keep the encryption key secret.

---

### 6️⃣ Two‑Factor Authentication (TOTP)

Implements the **Time‑based One‑Time Password** (TOTP) algorithm per RFC 6238.

- **Secret generation**: `pyotp.random_base32()` produces a 160‑bit base32 secret.
- **Provisioning URI**: `otpauth://totp/CyberSec%20Toolkit:user@cybersec.app?secret=...&issuer=CyberSec%20Toolkit` – this is used to generate a QR code.
- **QR code**: Generated with the `qrcode` library and returned as base64 image.
- **Verification**:  
  - User enters the 6‑digit token from their authenticator app.
  - Server computes the current TOTP value using `pyotp.TOTP(secret).verify(token, valid_window=1)`. The `valid_window=1` allows a 30‑second drift.

The frontend includes a countdown timer (30‑second window) to help users.

---

## 🚀 Running the Project

### Prerequisites
- Python 3.9 or higher
- pip

### Setup

1. **Clone or download** the project files.
2. **Create a virtual environment** (recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate   # Linux/Mac
   venv\Scripts\activate      # Windows
   ```
3. **Install dependencies**:
   ```bash
   pip install flask cryptography pyotp qrcode[pil] pillow werkzeug
   ```
4. **Run the application**:
   ```bash
   python app.py
   ```
5. **Open your browser** to `http://127.0.0.1:5000`

---

## 📂 Project Structure

```
cyber_toolkit/
├── app.py                     # Flask backend with all API endpoints
├── templates/
│   └── index.html             # Main HTML template
├── static/
│   ├── css/
│   │   └── style.css          # Styling for the UI
│   └── js/
│       └── main.js            # Frontend JavaScript (tabs, interactions, API calls)
└── uploads/                   # Temporary folder for uploaded files (auto‑created)
```

---

## 🧪 Testing the Antivirus

- To test the scanner, create a text file containing the **EICAR test string**:
  ```
  X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
  ```
- Upload it – the scanner will flag it as **HIGH** risk with a match on the “EICAR Test String” rule.

---

## 🔒 Security Notes

- This project is **educational**. It is not intended for production use without further hardening.
- Passwords for encryption are transmitted in plaintext over the network (since the app is run locally). For real use, always use HTTPS.
- The firewall simulator does not actually block system traffic – it only simulates packet filtering logic.
- The antivirus’s hash database is minimal; for a real antivirus, you would need a much larger database and more advanced heuristics.

---

## 📄 License

This project is open source and available under the MIT License.

---

## 🙌 Acknowledgements

- Built with [Flask](https://flask.palletsprojects.com/)
- Cryptographic tools: [cryptography](https://cryptography.io/), [pyotp](https://github.com/pyauth/pyotp), [qrcode](https://github.com/lincolnloop/python-qrcode)
- Icons and design inspiration from modern cybersecurity dashboards

---

*Created as a learning project to demonstrate cybersecurity principles in a web application.*