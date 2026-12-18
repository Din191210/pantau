#!/usr/bin/env python3
"""Pengumpan ringan ke Pantau (POST /api/security/ingest), pengganti Wazuh.

  pantau_feeder.py suricata   alert baru dari eve.json Suricata (severity 1-2)
  pantau_feeder.py files      skrip PHP di folder unggahan, pola webshell, authorized_keys

Wazuh sengaja dimatikan: setelah server mati mendadak ia membuat boot dan layanan
lambat. Pengumpan ini tidak punya database; state-nya satu file JSON kecil, jadi
mati mendadak paling banyak membuat satu putaran terkirim ulang (Pantau dedup).
"""
import glob
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.request

PANTAU_URL = os.environ.get("PANTAU_URL", "http://127.0.0.1:18090")
TOKEN_FILE = os.path.expanduser("~/.local/share/pantau/pantau.db.ingest-token")
STATE_DIR = os.environ.get("PANTAU_FEEDER_STATE", os.path.expanduser("~/.local/state/pantau-feeder"))
HOST = socket.gethostname()

EVE = os.environ.get("PANTAU_FEEDER_EVE", "/var/log/suricata/eve.json")
# shortcut: maks 256 MiB per putaran supaya putaran pertama atau backlog besar tidak
# menahan CPU lama; sisanya dibaca putaran berikutnya.
EVE_MAX_BYTES = 256 << 20
SURICATA_SEV = {1: "high", 2: "medium"}  # 3 = noise decoder (mis. "Ethertype unknown"), dilewati

PROJECTS = os.environ.get("PANTAU_FEEDER_PROJECTS", os.path.expanduser("~/projects"))
APPS = ["inlislite31", "inlislite32", "inlislitev33", "inlislitev34"]
# Folder yang ditulis aplikasi (unggahan, cache). Tidak pernah berisi skrip yang sah.
WRITABLE = ("uploaded_files", "uploads", "writable", "runtime")
SKIP_DIRS = {"vendor", "node_modules", ".git"}
SCRIPT_RE = re.compile(r"\.(php[0-9]?|phtml|pht|phar|phps|inc)$", re.I)
WEBSHELL_RE = re.compile(
    rb"\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode|\$_(GET|POST|REQUEST|COOKIE))"
    rb"|\b(system|exec|shell_exec|passthru|popen|proc_open|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)"
    rb"|preg_replace\s*\(\s*[\"'].{0,80}/[a-z]*e[a-z]*[\"']\s*,"
    rb"|create_function\s*\([^)]*\$_(GET|POST|REQUEST)",
    re.I,
)
AUTH_KEYS = os.environ.get("PANTAU_FEEDER_AUTHKEYS", os.path.expanduser("~/.ssh/authorized_keys"))


def log(msg):
    print(msg, flush=True)


def load_state(name):
    try:
        with open(os.path.join(STATE_DIR, name + ".json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(name, state):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    path = os.path.join(STATE_DIR, name + ".json")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def ingest(events):
    """Kirim per 500 (batas Pantau). Gagal = exception, sehingga state tidak maju."""
    if not events:
        return
    with open(TOKEN_FILE) as f:
        token = f.read().strip()
    for i in range(0, len(events), 500):
        body = json.dumps({"events": events[i:i + 500]}).encode()
        req = urllib.request.Request(
            PANTAU_URL + "/api/security/ingest", data=body,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            res = json.load(r)
        if res.get("rejected"):
            log(f"Pantau menolak sebagian event: {res['rejected'][:5]}")
        log(f"Pantau: {res.get('accepted', 0)} diterima, {res.get('alerts', 0)} popup")


# ---------------------------------------------------------------- suricata

def scan(path, offset, budget, agg):
    """Baca baris utuh mulai offset, satu per satu (memori tetap kecil).
    Kembalikan (offset_baru, jumlah_baris). Baris yang belum selesai ditulis ditunda."""
    n = 0
    with open(path, "rb") as f:
        f.seek(offset)
        while budget > 0:
            line = f.readline()
            if not line.endswith(b"\n"):
                break
            offset += len(line)
            budget -= len(line)
            n += 1
            suricata_event(line, agg)
    return offset, n


def rotated_file(inode):
    """File hasil rotasi yang masih memegang inode lama (eve.json-YYYYMMDD, belum .gz)."""
    for p in glob.glob(EVE + "-*"):
        try:
            if not p.endswith(".gz") and os.stat(p).st_ino == inode:
                return p
        except OSError:
            pass
    return None


def suricata_event(raw, agg):
    if b'"event_type":"alert"' not in raw:
        return
    try:
        ev = json.loads(raw)
    except ValueError:
        return
    a = ev.get("alert") or {}
    sev = SURICATA_SEV.get(a.get("severity"))
    sid = a.get("signature_id")
    if not sev or not sid:
        return
    src = ev.get("src_ip", "?")
    key = f"suricata:{sid}:{src}"
    if key in agg:
        agg[key]["_hits"] += 1
        return
    agg[key] = {
        "dedup_key": key, "source": "suricata", "category": "attack", "severity": sev,
        "title": a.get("signature", f"Suricata sid {sid}"),
        "host": HOST, "ref": f"sid {sid}", "_hits": 1,
        "_detail": (f"{ev.get('proto', '?')} {src}:{ev.get('src_port', '')} -> "
                    f"{ev.get('dest_ip', '?')}:{ev.get('dest_port', '')}\n"
                    f"Kategori: {a.get('category', '-')}\n"
                    f"Aksi: {a.get('action', '-')}  Pertama: {ev.get('timestamp', '')}"),
    }


def cmd_suricata():
    st = load_state("suricata")
    try:
        cur = os.stat(EVE)
    except PermissionError:
        sys.exit(f"Tidak bisa membaca {EVE}: beri ACL baca untuk user ini (setfacl).")
    agg, budget = {}, EVE_MAX_BYTES
    ino, off = st.get("inode"), st.get("offset", 0)

    # shortcut: bila file lama sudah di-gzip sebelum putaran ini, sisanya dilewati.
    if ino is not None and ino != cur.st_ino:  # rotasi: habiskan sisa file lama dulu
        old = rotated_file(ino)
        if old:
            end, _ = scan(old, off, budget, agg)
            budget -= end - off
        off = 0
    elif cur.st_size < off:  # dipotong (copytruncate)
        off = 0

    off, nlines = scan(EVE, off, budget, agg)

    events = []
    for e in agg.values():
        e["detail"] = e.pop("_detail") + f"\nKemunculan di putaran ini: {e.pop('_hits')}"
        events.append(e)
    ingest(events)
    save_state("suricata", {"inode": cur.st_ino, "offset": off, "at": int(time.time())})
    log(f"suricata: {nlines} baris dibaca, {len(events)} event dikirim, offset {off}")


# ------------------------------------------------------------------- files

def walk_php(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        writable = any(part in WRITABLE for part in os.path.relpath(d, PROJECTS).split(os.sep))
        for name in files:
            if SCRIPT_RE.search(name):
                yield os.path.join(d, name), writable


def file_event(kind, path, sev, title, detail, ref):
    return {"dedup_key": f"files:{kind}:{path}", "source": "pantau-files", "category": "integrity",
            "severity": sev, "title": title, "detail": detail, "host": HOST, "ref": ref}


def cmd_files():
    st = load_state("files")
    since = st.get("scanned_at", 0)  # 0 = putaran pertama: periksa semua berkas
    started = time.time()
    events, checked = [], 0

    for app in APPS:
        root = os.path.join(PROJECTS, app)
        if not os.path.isdir(root):
            continue
        for path, writable in walk_php(root):
            if writable:
                # Dikirim tiap putaran selama berkas masih ada; Pantau menaikkan hitungan saja.
                events.append(file_event(
                    "upload", path, "critical",
                    f"Skrip di folder unggahan/writable: {path}",
                    "Folder ini hanya untuk unggahan/cache, tidak pernah berisi skrip yang sah. "
                    "Kemungkinan webshell: periksa isi dan log akses sebelum menghapus.",
                    "php-upload"))
                continue
            try:
                if os.stat(path).st_mtime < since:
                    continue
                with open(path, "rb") as f:
                    m = WEBSHELL_RE.search(f.read(2 << 20))
            except OSError:
                continue
            checked += 1
            if m:
                events.append(file_event(
                    "webshell", path, "critical", f"Pola webshell di {path}",
                    f"Cocok: {m.group(0)[:200].decode(errors='replace')}", "php-webshell"))

    try:
        with open(AUTH_KEYS, "rb") as f:
            keys = f.read()
        digest = hashlib.sha256(keys).hexdigest()
        if st.get("authorized_keys") and st["authorized_keys"] != digest:
            comments = [l.split()[-1].decode(errors="replace") for l in keys.splitlines()
                        if l.strip() and not l.startswith(b"#")]
            events.append(file_event(
                "authkeys", digest, "critical", f"authorized_keys berubah: {AUTH_KEYS}",
                f"SHA256 baru {digest}\nKunci sekarang ({len(comments)}): {', '.join(comments)}",
                "authorized_keys"))
    except OSError:
        digest = st.get("authorized_keys")

    ingest(events)
    save_state("files", {"scanned_at": int(started), "authorized_keys": digest})
    log(f"files: {checked} berkas PHP diperiksa isinya, {len(events)} event dikirim")


if __name__ == "__main__":
    cmds = {"suricata": cmd_suricata, "files": cmd_files}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit("pemakaian: pantau_feeder.py suricata|files")
    cmds[sys.argv[1]]()
