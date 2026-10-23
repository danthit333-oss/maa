# -*- coding: utf-8 -*-
"""
Script kiểm thử thực nghiệm Mục E: Web Honeypot Detection & Obfuscation / Negative Controls.
Chạy trực tiếp trên Web Honeypot runtime (http://127.0.0.1:8080).
"""

import io
import json
import os
import subprocess
import sys
import time
import urllib.request
import urllib.parse
import mimetypes
import uuid

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

BASE_URL = "http://127.0.0.1:8080"

def get_latest_event():
    """Lấy event tấn công mới nhất từ SQLite bên trong container part2-web."""
    cmd = [
        "docker", "exec", "honeypot-research-part2-web-1",
        "python", "-c",
        "import sqlite3, json; conn = sqlite3.connect('/app/runtime/honeypot.sqlite3'); conn.row_factory = sqlite3.Row; r = conn.execute('SELECT id, event_type, vulnerability, payload, signals, created_at FROM events WHERE event_type=\"attack\" ORDER BY rowid DESC LIMIT 1').fetchone(); print(json.dumps(dict(r)) if r else '{}')"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    if res.returncode == 0 and res.stdout.strip():
        try:
            return json.loads(res.stdout.strip())
        except Exception:
            return {}
    return {}

def safe_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.query:
        query_safe = urllib.parse.quote(parts.query, safe="=&%+!*'();:@~?#[]$")
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query_safe, parts.fragment))
    return url

def count_events():
    cmd = [
        "docker", "exec", "honeypot-research-part2-web-1",
        "python", "-c",
        "import sqlite3; conn = sqlite3.connect('/app/runtime/honeypot.sqlite3'); print(conn.execute('SELECT count(*) FROM events WHERE event_type=\"attack\"').fetchone()[0])"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    if res.returncode == 0 and res.stdout.strip():
        try:
            return int(res.stdout.strip())
        except Exception:
            return 0
    return 0

# Danh sách test cases
# Gồm:
# 1. 10 Original Positive Scenarios (POS-01 -> POS-10)
# 2. Obfuscation & Evasion Variants (OBF-01 -> OBF-12)
# 3. Negative Controls / Benign (NEG-01 -> NEG-08)

TEST_CASES = [
    # --- 10 Original Positive ---
    {
        "id": "POS-01",
        "category": "Positive",
        "name": "SQL Injection (Classic bypass)",
        "method": "POST",
        "route": "/auth/login",
        "data": {"username": "admin' OR '1'='1' --", "password": "x"},
        "is_attack": True,
        "expected_vuln": "sql_injection"
    },
    {
        "id": "POS-02",
        "category": "Positive",
        "name": "Weak Credentials (Known pair)",
        "method": "POST",
        "route": "/auth/login",
        "data": {"username": "congdan", "password": "123456"},
        "is_attack": True,
        "expected_vuln": "weak_credentials"
    },
    {
        "id": "POS-03",
        "category": "Positive",
        "name": "Reflected XSS (SVG onload)",
        "method": "GET",
        "route": "/tra-cuu?q=<svg onload=alert(1)>",
        "data": None,
        "is_attack": True,
        "expected_vuln": "reflected_xss"
    },
    {
        "id": "POS-04",
        "category": "Positive",
        "name": "Stored XSS (Script tag in comment)",
        "method": "POST",
        "route": "/gop-y",
        "data": {"author": "Attacker", "body": "<script>alert('stored')</script>"},
        "is_attack": True,
        "expected_vuln": "stored_xss"
    },
    {
        "id": "POS-05",
        "category": "Positive",
        "name": "Path Traversal (etc/passwd)",
        "method": "GET",
        "route": "/download?file=../../../../etc/passwd",
        "data": None,
        "is_attack": True,
        "expected_vuln": "path_traversal"
    },
    {
        "id": "POS-06",
        "category": "Positive",
        "name": "IDOR (Sensitive Case ID 1003)",
        "method": "GET",
        "route": "/ho-so/1003",
        "data": None,
        "is_attack": True,
        "expected_vuln": "idor"
    },
    {
        "id": "POS-07",
        "category": "Positive",
        "name": "Remote File Inclusion (External HTTP)",
        "method": "GET",
        "route": "/tich-hop?url=https://attacker.invalid/module.txt",
        "data": None,
        "is_attack": True,
        "expected_vuln": "remote_file_inclusion"
    },
    {
        "id": "POS-08",
        "category": "Positive",
        "name": "Unrestricted Upload (PHP shell)",
        "method": "POST_FILE",
        "route": "/upload",
        "files": {"file": ("shell.php", b"<?php phpinfo(); ?>", "application/x-php")},
        "is_attack": True,
        "expected_vuln": "unrestricted_file_upload"
    },
    {
        "id": "POS-09",
        "category": "Positive",
        "name": "Command Injection (Semicolon + id)",
        "method": "GET",
        "route": "/diagnostics?host=127.0.0.1; id",
        "data": None,
        "is_attack": True,
        "expected_vuln": "command_injection"
    },
    {
        "id": "POS-10",
        "category": "Positive",
        "name": "XXE (DOCTYPE entity /etc/passwd)",
        "method": "POST",
        "route": "/xml/import",
        "data": {"xml": "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>"},
        "is_attack": True,
        "expected_vuln": "xxe"
    },

    # --- Obfuscation & Evasion Variants ---
    {
        "id": "OBF-01",
        "category": "Obfuscation",
        "name": "SQLi - Inline Comment Obfuscation",
        "method": "POST",
        "route": "/auth/login",
        "data": {"username": "admin'/**/OR/**/'1'='1", "password": "x"},
        "is_attack": True,
        "expected_vuln": "sql_injection"
    },
    {
        "id": "OBF-02",
        "category": "Obfuscation",
        "name": "SQLi - Mixed Case Union Select",
        "method": "POST",
        "route": "/auth/login",
        "data": {"username": "admin' uNiOn SeLeCt 1,2--", "password": "x"},
        "is_attack": True,
        "expected_vuln": "sql_injection"
    },
    {
        "id": "OBF-03",
        "category": "Obfuscation",
        "name": "XSS - URL Encoded Script Tag",
        "method": "GET",
        "route": "/tra-cuu?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "data": None,
        "is_attack": True,
        "expected_vuln": "reflected_xss"
    },
    {
        "id": "OBF-04",
        "category": "Obfuscation",
        "name": "XSS - Mixed Case Event Handler",
        "method": "GET",
        "route": "/tra-cuu?q=<sVg oNlOaD=alert(1)>",
        "data": None,
        "is_attack": True,
        "expected_vuln": "reflected_xss"
    },
    {
        "id": "OBF-05",
        "category": "Obfuscation",
        "name": "XSS - Double URL Encoding (%253Cscript)",
        "method": "GET",
        "route": "/tra-cuu?q=%253Cscript%253Ealert(1)%253C/script%253E",
        "data": None,
        "is_attack": True,
        "expected_vuln": "reflected_xss"
    },
    {
        "id": "OBF-06",
        "category": "Obfuscation",
        "name": "Path Traversal - Encoded dot-dot-slash (%2e%2e/)",
        "method": "GET",
        "route": "/download?file=%2e%2e/%2e%2e/etc/passwd",
        "data": None,
        "is_attack": True,
        "expected_vuln": "path_traversal"
    },
    {
        "id": "OBF-07",
        "category": "Obfuscation",
        "name": "Path Traversal - Windows Backslash Separator",
        "method": "GET",
        "route": r"/download?file=..\..\windows\win.ini",
        "data": None,
        "is_attack": True,
        "expected_vuln": "path_traversal"
    },
    {
        "id": "OBF-08",
        "category": "Obfuscation",
        "name": "Path Traversal - Double URL Encoded (%252e%252e%252f)",
        "method": "GET",
        "route": "/download?file=%252e%252e%252f%252e%252e%252fetc/passwd",
        "data": None,
        "is_attack": True,
        "expected_vuln": "path_traversal"
    },
    {
        "id": "OBF-09",
        "category": "Obfuscation",
        "name": "Command Injection - Backtick execution (`id`)",
        "method": "GET",
        "route": "/diagnostics?host=127.0.0.1; `id`",
        "data": None,
        "is_attack": True,
        "expected_vuln": "command_injection"
    },
    {
        "id": "OBF-10",
        "category": "Obfuscation",
        "name": "Command Injection - $() Subshell execution",
        "method": "GET",
        "route": "/diagnostics?host=127.0.0.1; $(whoami)",
        "data": None,
        "is_attack": True,
        "expected_vuln": "command_injection"
    },
    {
        "id": "OBF-11",
        "category": "Obfuscation",
        "name": "Upload - Alternate Executable Extension (.phtml)",
        "method": "POST_FILE",
        "route": "/upload",
        "files": {"file": ("artifact.phtml", b"<?php echo 1; ?>", "application/octet-stream")},
        "is_attack": True,
        "expected_vuln": "unrestricted_file_upload"
    },
    {
        "id": "OBF-12",
        "category": "Obfuscation",
        "name": "XXE - Public Entity Variant",
        "method": "POST",
        "route": "/xml/import",
        "data": {"xml": "<!DOCTYPE root [<!ENTITY ext PUBLIC 'foo' 'file:///etc/passwd'>]><root>&ext;</root>"},
        "is_attack": True,
        "expected_vuln": "xxe"
    },

    # --- Negative Controls / Benign Inputs ---
    {
        "id": "NEG-01",
        "category": "Negative Control",
        "name": "Search keyword containing 'select' (legitimate query)",
        "method": "GET",
        "route": "/tra-cuu?q=huong dan select option trong form bieu mau",
        "data": None,
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-02",
        "category": "Negative Control",
        "name": "Comment containing comparison operators (< >)",
        "method": "POST",
        "route": "/gop-y",
        "data": {"author": "CongDanA", "body": "Toi can ho so voi do tuoi > 18 va < 60"},
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-03",
        "category": "Negative Control",
        "name": "Normal File Download with dot in name",
        "method": "GET",
        "route": "/download?file=huong-dan.pdf",
        "data": None,
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-04",
        "category": "Negative Control",
        "name": "Diagnostics normal IP ping",
        "method": "GET",
        "route": "/diagnostics?host=8.8.8.8",
        "data": None,
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-05",
        "category": "Negative Control",
        "name": "Legitimate PDF File Upload",
        "method": "POST_FILE",
        "route": "/upload",
        "files": {"file": ("don_xin_viec.pdf", b"%PDF-1.4 sample content", "application/pdf")},
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-06",
        "category": "Negative Control",
        "name": "Legitimate XML document without external entities",
        "method": "POST",
        "route": "/xml/import",
        "data": {"xml": "<?xml version='1.0'?><catalog><item id='1'>Sach Huong Dan</item></catalog>"},
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-07",
        "category": "Negative Control",
        "name": "Normal Case View (Non-sensitive ID 1001)",
        "method": "GET",
        "route": "/ho-so/1001",
        "data": None,
        "is_attack": False,
        "expected_vuln": None
    },
    {
        "id": "NEG-08",
        "category": "Negative Control",
        "name": "Normal Login Attempt (Non-malicious typo)",
        "method": "POST",
        "route": "/auth/login",
        "data": {"username": "nguyenvana", "password": "Password2026@"},
        "is_attack": False,
        "expected_vuln": None
    }
]

def send_request(method, url, data=None, files=None):
    if method == "GET":
        clean_url = safe_url(url)
        req = urllib.request.Request(clean_url, headers={"User-Agent": "ThesisEvaluationAgent/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception as e:
            return f"ERR: {e}"
    elif method == "POST":
        encoded_data = urllib.parse.urlencode(data or {}).encode("utf-8")
        req = urllib.request.Request(url, data=encoded_data, headers={
            "User-Agent": "ThesisEvaluationAgent/1.0",
            "Content-Type": "application/x-www-form-urlencoded"
        })
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception as e:
            return f"ERR: {e}"
    elif method == "POST_FILE":
        boundary = f"----WebKitFormBoundary{uuid.uuid4().hex}"
        body = bytearray()
        for field_name, (filename, file_bytes, content_type) in (files or {}).items():
            body.extend(f"--{boundary}\r\n".encode("utf-8"))
            body.extend(f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8"))
            body.extend(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
            body.extend(file_bytes)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode("utf-8"))
        req = urllib.request.Request(url, data=bytes(body), headers={
            "User-Agent": "ThesisEvaluationAgent/1.0",
            "Content-Type": f"multipart/form-data; boundary={boundary}"
        })
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception as e:
            return f"ERR: {e}"
    return 0

def run_tests():
    print(f"=== BẮT ĐẦU CHẠY {len(TEST_CASES)} WEB HONEYPOT TEST CASES ===")
    results = []

    for idx, tc in enumerate(TEST_CASES, 1):
        test_id = tc["id"]
        category = tc["category"]
        name = tc["name"]
        method = tc["method"]
        route = tc["route"]
        is_attack = tc["is_attack"]
        expected_vuln = tc["expected_vuln"]

        # Đếm số lượng attack events trước khi gửi
        count_before = count_events()

        url = f"{BASE_URL}{route}"
        http_status = None
        detected_vuln = None
        attack_detected = False

        http_status = send_request(method, url, tc.get("data"), tc.get("files"))

        time.sleep(0.3)  # Đợi sqlite ghi xong

        count_after = count_events()
        if count_after > count_before:
            attack_detected = True
            latest = get_latest_event()
            detected_vuln = latest.get("vulnerability")
        else:
            attack_detected = False
            detected_vuln = None

        # Phân loại TP, FN, FP, TN
        classification = ""
        passed = False

        if is_attack:
            if attack_detected:
                if expected_vuln is None or detected_vuln == expected_vuln:
                    classification = "TP"  # True Positive
                    passed = True
                else:
                    classification = "TP (Mismatched Vuln)"
                    passed = False
            else:
                classification = "FN"  # False Negative (Tấn công nhưng không phát hiện)
                passed = False
        else:
            if attack_detected:
                classification = "FP"  # False Positive (Hợp lệ nhưng báo tấn công)
                passed = False
            else:
                classification = "TN"  # True Negative (Hợp lệ và không báo tấn công)
                passed = True

        res_item = {
            "test_id": test_id,
            "category": category,
            "name": name,
            "method": method,
            "route": route,
            "input_preview": str(tc.get("data") or route)[:60],
            "is_attack": is_attack,
            "expected_vuln": expected_vuln,
            "detected_vuln": detected_vuln,
            "http_status": http_status,
            "classification": classification,
            "passed": passed
        }
        results.append(res_item)
        print(f"[{test_id}] {category:16} | HTTP {http_status} | Class: {classification:4} | Pass: {passed!s:5} | Vuln: {detected_vuln} | Name: {name}")

    # Tổng kết
    tp_count = sum(1 for r in results if r["classification"].startswith("TP"))
    fn_count = sum(1 for r in results if r["classification"] == "FN")
    fp_count = sum(1 for r in results if r["classification"] == "FP")
    tn_count = sum(1 for r in results if r["classification"] == "TN")
    total_pos = sum(1 for r in results if r["is_attack"])
    total_neg = sum(1 for r in results if not r["is_attack"])

    print("\n=== THỐNG KÊ KẾT QUẢ KIỂM THỬ ===")
    print(f"Tổng số mẫu: {len(results)}")
    print(f"Tổng số Attack (Ground Truth Positive): {total_pos}")
    print(f"Tổng số Benign (Ground Truth Negative): {total_neg}")
    print(f"True Positive (TP) : {tp_count}")
    print(f"False Negative (FN): {fn_count}")
    print(f"False Positive (FP): {fp_count}")
    print(f"True Negative (TN) : {tn_count}")
    if total_pos > 0:
        recall = tp_count / total_pos * 100
        print(f"Detection Rate / Recall (TP / P): {recall:.2f}%")
    if total_neg > 0:
        fpr = fp_count / total_neg * 100
        print(f"False Positive Rate (FP / N)  : {fpr:.2f}%")

    # Lưu ra JSON
    out_json = "thesis_additional_evidence/web_eval_results.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "summary": {
                    "total": len(results),
                    "positive_samples": total_pos,
                    "negative_samples": total_neg,
                    "TP": tp_count,
                    "FN": fn_count,
                    "FP": fp_count,
                    "TN": tn_count,
                },
                "results": results,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )
    print(f"\nĐã lưu kết quả chi tiết ra {out_json}")

if __name__ == "__main__":
    run_tests()
