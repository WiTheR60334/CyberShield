"""
CyberSec Toolkit - Flask web application with 6 cybersecurity tools.
Install: pip install flask cryptography pyotp qrcode[pil] pillow
"""

import os, io, re, ipaddress, base64, hashlib, secrets, string, math
import pyotp, qrcode
from flask import Flask, render_template, request, jsonify
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ── Error handlers so JS always gets JSON back ─────────────────
@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "File too large (max 32 MB)"}), 413

@app.errorhandler(400)
def bad_request(e):
    return jsonify({"error": "Bad request"}), 400

@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error"}), 500


# ══════════════════════════════════════════════════════════════
#  ANTIVIRUS ENGINE
# ══════════════════════════════════════════════════════════════

MALWARE_DB = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":
        ("EICAR.TestFile", "HIGH", "AV test string – confirms scanner works"),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855":
        ("EmptyFile.Suspicious", "LOW", "Zero-byte file"),
}

HIGH_RISK_EXT = {
    ".exe": ("Executable Binary",        "HIGH"),
    ".bat": ("Windows Batch Script",     "HIGH"),
    ".cmd": ("Windows Command Script",   "HIGH"),
    ".ps1": ("PowerShell Script",        "HIGH"),
    ".vbs": ("VBScript",                 "HIGH"),
    ".js":  ("JavaScript",               "MEDIUM"),
    ".jse": ("Encoded JavaScript",       "HIGH"),
    ".wsf": ("Windows Script File",      "HIGH"),
    ".hta": ("HTML Application",         "HIGH"),
    ".scr": ("Screen Saver Executable",  "HIGH"),
    ".pif": ("Program Information File", "HIGH"),
    ".com": ("DOS Executable",           "HIGH"),
    ".reg": ("Registry File",            "MEDIUM"),
    ".msi": ("Windows Installer",        "MEDIUM"),
    ".dll": ("Dynamic Link Library",     "MEDIUM"),
    ".sys": ("System Driver",            "HIGH"),
    ".lnk": ("Windows Shortcut",         "MEDIUM"),
    ".jar": ("Java Archive",             "MEDIUM"),
    ".apk": ("Android Package",          "MEDIUM"),
}

MAGIC_SIGNATURES = [
    (b"MZ",              "PE/Windows Executable",      "HIGH"),
    (b"\x7fELF",         "ELF/Linux Executable",       "HIGH"),
    (b"\xfe\xed\xfa\xce","Mach-O 32-bit Executable",   "HIGH"),
    (b"\xfe\xed\xfa\xcf","Mach-O 64-bit Executable",   "HIGH"),
    (b"\xca\xfe\xba\xbe","Mach-O Universal Binary",    "HIGH"),
    (b"\xd0\xcf\x11\xe0","MS OLE2 / Office Macro File","MEDIUM"),
    (b"#!/",             "Unix Shell Script",           "MEDIUM"),
    (b"#!",              "Script with Shebang",         "LOW"),
]

PATTERN_RULES = [
    (rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}",
     "EICAR Test String",     "HIGH",     "Standard AV test pattern"),
    (rb"(?:cmd\.exe|command\.com)\s*/[cCkK]",
     "CMD Execution",         "HIGH",     "Hidden command-line execution"),
    (rb"powershell(?:\.exe)?\s+(?:-[eE][nN][cC]|-[wW]\s*[hH]|-[nN][oO][pP])",
     "PowerShell Encoded",    "HIGH",     "Obfuscated PowerShell command"),
    (rb"(?:net\s+user|whoami|ipconfig|systeminfo)\s",
     "System Recon",          "MEDIUM",   "System reconnaissance commands"),
    (rb"eval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)",
     "PHP Obfuscation",       "HIGH",     "Obfuscated PHP code execution"),
    (rb"document\.write\s*\(\s*unescape\s*\(",
     "JS Drive-by",           "HIGH",     "JavaScript drive-by download pattern"),
    (rb"String\.fromCharCode\s*\([0-9,\s]{20,}\)",
     "JS Char Encoding",      "MEDIUM",   "JavaScript char-code obfuscation"),
    (rb"(?:CreateObject|GetObject)\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject)",
     "COM Object Abuse",      "HIGH",     "Dangerous COM object instantiation"),
    (rb"WScript\.(?:Shell|Network|CreateObject)",
     "WScript API",           "HIGH",     "Windows Script Host API abuse"),
    (rb"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
     "Registry Persistence",  "HIGH",     "AutoRun registry key modification"),
    (rb"(?:https?|ftp)://(?:[0-9]{1,3}\.){3}[0-9]{1,3}",
     "Raw IP URL",            "MEDIUM",   "URL using raw IP (bypasses DNS)"),
    (rb"(?:nc|ncat|netcat)\s+-[lLeEuvp]",
     "Netcat Usage",          "HIGH",     "Netcat reverse/bind shell"),
    (rb"(?:vssadmin|wbadmin|bcdedit\s+/set|shadow\s+cop)",
     "Shadow Copy Delete",    "HIGH",     "Ransomware backup-deletion pattern"),
    (rb"(?:reverse_shell|bind_shell|meterpreter|cobalt.?strike)",
     "RAT/Backdoor Keyword",  "CRITICAL", "Known backdoor/RAT keyword"),
    (rb"Auto(?:Open|Close|Exec|New)|Document_Open|Workbook_Open",
     "VBA Auto-Macro",        "HIGH",     "Office doc with auto-executing macro"),
]


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ln = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / ln
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def scan_file(file_storage) -> dict:
    filename   = file_storage.filename or "unknown"
    file_bytes = file_storage.read()
    size       = len(file_bytes)
    findings   = []
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

    sha256 = hashlib.sha256(file_bytes).hexdigest()
    md5    = hashlib.md5(file_bytes).hexdigest()

    # 1. Hash match
    if sha256 in MALWARE_DB:
        name, sev, desc = MALWARE_DB[sha256]
        findings.append({"rule": name, "severity": sev, "description": desc, "category": "Hash Match"})

    # 2. Magic bytes
    header    = file_bytes[:16]
    file_type = "Unknown"
    for magic, name, sev in MAGIC_SIGNATURES:
        if header.startswith(magic):
            file_type = name
            if severity_rank.get(sev, 0) >= 3:
                findings.append({"rule": name, "severity": sev,
                                  "description": f"File magic bytes match: {name}",
                                  "category": "File Type"})
            break

    # 3. Extension mismatch
    ext = os.path.splitext(secure_filename(filename))[1].lower()
    safe_exts = {".pdf",".jpg",".jpeg",".png",".gif",".bmp",".txt",".csv",".mp3",".mp4"}
    if ext in safe_exts and "Executable" in file_type:
        findings.append({"rule": "Extension Mismatch", "severity": "HIGH",
                          "description": f"Extension '{ext}' hides an executable. Classic malware disguise.",
                          "category": "Disguise"})

    # 4. Extension risk
    if ext in HIGH_RISK_EXT:
        ename, esev = HIGH_RISK_EXT[ext]
        findings.append({"rule": f"High-Risk Extension ({ext})", "severity": esev,
                          "description": f"'{ext}' ({ename}) can execute code.",
                          "category": "Extension"})

    # 5. Pattern scan (first 1 MB)
    chunk = file_bytes[:1_048_576]
    for pattern, label, sev, desc in PATTERN_RULES:
        m = re.search(pattern, chunk, re.IGNORECASE | re.DOTALL)
        if m:
            start   = max(0, m.start() - 15)
            excerpt = chunk[start: m.start() + 50]
            findings.append({"rule": label, "severity": sev, "description": desc,
                              "excerpt": repr(excerpt.decode("latin-1"))[:100],
                              "category": "Pattern"})

    # 6. Entropy check
    entropy = calc_entropy(chunk)
    if entropy > 7.2:
        findings.append({"rule": "High Entropy (Packed/Encrypted)", "severity": "MEDIUM",
                          "description": f"Entropy = {entropy}/8.0 — payload may be packed or encrypted.",
                          "category": "Entropy"})

    # 7. Null byte in text files
    if ext in {".php",".html",".htm",".txt",".js",".py"} and b"\x00" in chunk:
        findings.append({"rule": "Null Byte Injection", "severity": "HIGH",
                          "description": "Null bytes in a text file can bypass file-type validation.",
                          "category": "Obfuscation"})

    if not findings:
        overall = "CLEAN"
    else:
        overall = max(findings, key=lambda f: severity_rank.get(f["severity"], 0))["severity"]

    findings.sort(key=lambda f: severity_rank.get(f["severity"], 0), reverse=True)

    return {"filename": filename, "size": size, "size_kb": round(size / 1024, 2),
            "sha256": sha256, "md5": md5, "entropy": entropy, "file_type": file_type,
            "extension": ext or "(none)", "findings": findings,
            "status": overall, "threat_count": len(findings)}


# ══════════════════════════════════════════════════════════════
#  FIREWALL ENGINE v2
# ══════════════════════════════════════════════════════════════

def ip_in_range(ip_str, rule_ip):
    rule_ip = rule_ip.strip()
    if not rule_ip or rule_ip == "*":
        return True
    try:
        return ipaddress.ip_address(ip_str) in ipaddress.ip_network(rule_ip, strict=False)
    except ValueError:
        return rule_ip == ip_str


def port_in_range(port_str, rule_port):
    rule_port = rule_port.strip()
    if not rule_port or rule_port == "*":
        return True
    try:
        port = int(port_str)
        if "-" in rule_port:
            lo, hi = rule_port.split("-", 1)
            return int(lo) <= port <= int(hi)
        return port == int(rule_port)
    except ValueError:
        return rule_port == port_str


def apply_firewall_rules(rules, src_ip, dst_ip, dst_port, protocol, direction):
    for idx, rule in enumerate(rules):
        if not rule.get("enabled", True):
            continue
        rule_proto = rule.get("protocol", "ANY").upper()
        if rule_proto != "ANY" and rule_proto != protocol.upper():
            continue
        rule_dir = rule.get("direction", "BOTH").upper()
        if rule_dir != "BOTH" and rule_dir != direction.upper():
            continue
        if not ip_in_range(src_ip, rule.get("src_ip", "*")):
            continue
        if not ip_in_range(dst_ip, rule.get("dst_ip", "*")):
            continue
        if not port_in_range(dst_port, rule.get("dst_port", "*")):
            continue
        action = rule.get("action", "allow").upper()
        return action, idx, {"matched": True, "rule_id": idx + 1,
                              "rule_name": rule.get("name", f"Rule #{idx+1}"), "action": action}
    return "ALLOW", -1, {"matched": False, "action": "ALLOW", "rule_id": None,
                          "rule_name": "Default Policy (Allow All)"}


# ══════════════════════════════════════════════════════════════
#  ENCRYPTION
# ══════════════════════════════════════════════════════════════
def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def encrypt_message(plaintext, password):
    salt    = os.urandom(16)
    token   = Fernet(derive_key(password, salt)).encrypt(plaintext.encode())
    return base64.urlsafe_b64encode(salt + base64.urlsafe_b64decode(token)).decode()

def decrypt_message(payload, password):
    raw   = base64.urlsafe_b64decode(payload.encode())
    salt  = raw[:16]
    token = base64.urlsafe_b64encode(raw[16:])
    return Fernet(derive_key(password, salt)).decrypt(token).decode()


# ══════════════════════════════════════════════════════════════
#  PASSWORD
# ══════════════════════════════════════════════════════════════
def check_password_strength(password):
    score, feedback = 0, []
    checks = [
        (len(password) >= 8,  "Use at least 8 characters"),
        (len(password) >= 14, None),
        (bool(re.search(r"[A-Z]", password)), "Add uppercase letters"),
        (bool(re.search(r"[a-z]", password)), "Add lowercase letters"),
        (bool(re.search(r"\d",    password)), "Add numbers"),
        (bool(re.search(r"[^A-Za-z0-9]", password)), "Add special characters"),
    ]
    for passed, msg in checks:
        if passed:   score += 1
        elif msg:    feedback.append(msg)
    labels = ["Very Weak","Weak","Fair","Good","Strong","Very Strong"]
    return {"score": score, "max": 6, "label": labels[min(score,5)], "feedback": feedback}

def generate_strong_password(length=18):
    alpha = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}|;:,.<>?"
    while True:
        pwd = "".join(secrets.choice(alpha) for _ in range(length))
        if (re.search(r"[A-Z]",pwd) and re.search(r"[a-z]",pwd)
                and re.search(r"\d",pwd) and re.search(r"[^A-Za-z0-9]",pwd)):
            return pwd


# ══════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    try:
        if "file" not in request.files:
            return jsonify({"error": "No file part in request"}), 400
        f = request.files["file"]
        if not f or f.filename == "":
            return jsonify({"error": "No file selected"}), 400
        return jsonify(scan_file(f))
    except Exception as e:
        app.logger.exception("Scan error")
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500

@app.route("/api/firewall", methods=["POST"])
def api_firewall():
    data = request.get_json(force=True)
    action, rule_idx, log = apply_firewall_rules(
        data.get("rules", []),
        data.get("src_ip",   "0.0.0.0"),
        data.get("dst_ip",   "0.0.0.0"),
        data.get("dst_port", "80"),
        data.get("protocol", "TCP"),
        data.get("direction","INBOUND"),
    )
    return jsonify({"action": action, "rule_idx": rule_idx, "log": log})

@app.route("/api/password/check", methods=["POST"])
def api_password_check():
    data = request.get_json(force=True)
    return jsonify(check_password_strength(data.get("password","")))

@app.route("/api/password/generate")
def api_password_generate():
    length = max(12, min(64, int(request.args.get("length", 18))))
    return jsonify({"password": generate_strong_password(length)})

@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    data = request.get_json(force=True)
    plaintext, password = data.get("text",""), data.get("password","")
    if not plaintext or not password:
        return jsonify({"error": "Text and password are required"}), 400
    try:
        return jsonify({"result": encrypt_message(plaintext, password)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    data = request.get_json(force=True)
    payload, password = data.get("text",""), data.get("password","")
    if not payload or not password:
        return jsonify({"error": "Ciphertext and password are required"}), 400
    try:
        return jsonify({"result": decrypt_message(payload, password)})
    except Exception:
        return jsonify({"error": "Decryption failed – wrong password or corrupted data"}), 400

@app.route("/api/2fa/generate")
def api_2fa_generate():
    secret = pyotp.random_base32()
    uri    = pyotp.TOTP(secret).provisioning_uri(name="user@cybersec.app", issuer_name="CyberSec Toolkit")
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    return jsonify({"secret": secret, "qr": base64.b64encode(buf.getvalue()).decode()})

@app.route("/api/2fa/verify", methods=["POST"])
def api_2fa_verify():
    data   = request.get_json(force=True)
    secret = data.get("secret","")
    token  = data.get("token","")
    if not secret or not token:
        return jsonify({"error": "Secret and token required"}), 400
    return jsonify({"valid": pyotp.TOTP(secret).verify(token, valid_window=1)})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
