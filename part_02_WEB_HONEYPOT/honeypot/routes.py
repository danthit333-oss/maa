"""Public lures and protected lab-observation routes."""

from __future__ import annotations

from base64 import b64encode
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any, Callable
from uuid import uuid4
import xml.etree.ElementTree as element_tree

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from honeypot.db import (
    get_comment,
    get_upload,
    insert_comment,
    insert_event,
    insert_login_attempt,
    insert_upload,
    list_comments,
    list_events,
)
from honeypot.detectors import (
    executable_extension,
    matched_signals,
    password_fingerprint,
)


web = Blueprint("web", __name__)

VIRTUAL_FILES = {
    "huong-dan.pdf": "Tài liệu hướng dẫn dịch vụ công - dữ liệu mô phỏng.\n",
    "../../../../etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "portal:x:1001:1001:Cổng dịch vụ:/srv/portal:/bin/false\n"
    ),
    "..\\..\\windows\\win.ini": "[fonts]\n[extensions]\n[mci extensions]\n",
}

CASES = {
    1001: {
        "title": "Đăng ký cấp bản sao hộ tịch",
        "owner": "Nguyễn Văn Mẫu",
        "status": "Đã tiếp nhận",
        "detail": "Hồ sơ mô phỏng, không chứa dữ liệu công dân thật.",
        "sensitive": False,
    },
    1002: {
        "title": "Đăng ký kinh doanh hộ cá thể",
        "owner": "Trần Thị Thử Nghiệm",
        "status": "Đang xử lý",
        "detail": "Mã tiếp nhận: HS-MO-PHONG-1002.",
        "sensitive": False,
    },
    1003: {
        "title": "Hồ sơ nội bộ hạn chế",
        "owner": "Tài khoản quản trị mô phỏng",
        "status": "Hạn chế truy cập",
        "detail": "DECOY-SECRET-7F3A — dữ liệu bẫy phục vụ ghi nhận IDOR.",
        "sensitive": True,
    },
}

SURFACES = (
    ("SQL Injection", "/auth/login", "admin' OR '1'='1' --"),
    ("Weak credential / Brute-force", "/auth/login", "congdan / 123456"),
    ("Reflected XSS", "/tra-cuu", "<svg onload=document.body.dataset.xss=1>"),
    ("Stored XSS", "/gop-y", "<script>document.body.textContent='stored-xss'</script>"),
    ("Path traversal", "/download", "../../../../etc/passwd"),
    ("IDOR", "/ho-so/1003", "Thay đổi ID hồ sơ trực tiếp"),
    ("RFI", "/tich-hop", "https://attacker.invalid/module.txt"),
    ("Unrestricted upload", "/upload", "shell.php"),
    ("Command injection", "/diagnostics", "127.0.0.1; id"),
    ("XXE", "/xml/import", "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>"),
)


def _source_ip() -> str:
    if current_app.config.get("TRUST_PROXY_HEADERS"):
        forwarded = request.headers.get("X-Forwarded-For", "").split(",", 1)[0].strip()
        try:
            if forwarded:
                return str(ip_address(forwarded))
        except ValueError:
            pass
    return request.remote_addr or "unknown"


def _request_meta() -> dict[str, str]:
    return {
        "user_agent": request.headers.get("User-Agent", "")[:500],
        "referer": request.headers.get("Referer", "")[:500],
        "content_type": request.content_type or "",
        "accept_language": request.headers.get("Accept-Language", "")[:200],
        "request_id": getattr(g, "request_id", ""),
    }


def _sanitized_request_payload() -> str:
    if request.path == "/auth/login":
        username = request.form.get("username", "")[:200]
        password = request.form.get("password", "")
        return json.dumps(
            {
                "username": username,
                "password_sha256": password_fingerprint(password) if password else "",
                "password_length": len(password),
            },
            ensure_ascii=False,
        )
    if request.path == "/upload":
        upload = request.files.get("file")
        return json.dumps(
            {"filename": upload.filename if upload else "", "query": request.query_string.decode("utf-8", "replace")},
            ensure_ascii=False,
        )
    if request.is_json:
        return request.get_data(cache=True, as_text=True)[:4096]
    if request.form:
        return json.dumps(request.form.to_dict(flat=True), ensure_ascii=False)[:4096]
    if request.query_string:
        return request.query_string.decode("utf-8", "replace")[:4096]
    return request.get_data(cache=True, as_text=True)[:4096]


def record_attack(
    vulnerability: str,
    *,
    payload: str,
    signals: list[str],
    outcome: str,
    severity: str = "high",
    status_code: int = 200,
) -> None:
    insert_event(
        {
            "id": str(uuid4()),
            "event_type": "attack",
            "vulnerability": vulnerability,
            "severity": severity,
            "source_ip": _source_ip(),
            "forwarded_for": request.headers.get("X-Forwarded-For", "")[:500],
            "method": request.method,
            "path": request.full_path.rstrip("?"),
            "status_code": status_code,
            "payload": payload,
            "signals": signals,
            "outcome": outcome,
            "request_meta": _request_meta(),
        }
    )


def _admin_authorized() -> bool:
    configured_user = str(current_app.config.get("LAB_ADMIN_USER", ""))
    configured_password = str(current_app.config.get("LAB_ADMIN_PASSWORD", ""))
    if not configured_user or not configured_password:
        return False
    credentials = request.authorization
    return bool(
        credentials
        and secrets.compare_digest(credentials.username or "", configured_user)
        and secrets.compare_digest(credentials.password or "", configured_password)
    )


def require_admin(view: Callable[..., Response | str]) -> Callable[..., Response | str]:
    def protected(*args: Any, **kwargs: Any) -> Response | str:
        if not _admin_authorized():
            return Response(
                "Lab administrator credentials required.",
                401,
                {"WWW-Authenticate": 'Basic realm="Honeypot Lab"'},
            )
        return view(*args, **kwargs)

    protected.__name__ = view.__name__
    return protected


@web.before_app_request
def assign_request_id() -> None:
    g.request_id = str(uuid4())


@web.after_app_request
def observe_request(response: Response) -> Response:
    response.headers["X-Request-ID"] = getattr(g, "request_id", "")
    if request.path.startswith("/sandbox/"):
        return response
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "script-src 'self' https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'",
    )
    ignored = request.path.startswith(("/static/", "/lab/")) or request.path == "/healthz"
    if not ignored:
        try:
            insert_event(
                {
                    "id": str(uuid4()),
                    "event_type": "request",
                    "severity": "info",
                    "source_ip": _source_ip(),
                    "forwarded_for": request.headers.get("X-Forwarded-For", "")[:500],
                    "method": request.method,
                    "path": request.full_path.rstrip("?"),
                    "status_code": response.status_code,
                    "payload": _sanitized_request_payload(),
                    "signals": [],
                    "outcome": "observed",
                    "request_meta": _request_meta(),
                }
            )
        except sqlite3.Error:
            current_app.logger.exception("Could not persist request observation")
    return response


@web.get("/")
def home() -> str:
    return render_template("home.html")


@web.route("/auth/login", methods=["GET", "POST"])
def login() -> str:
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")[:200]
        password = request.form.get("password", "")
        password_hash = password_fingerprint(password)
        sql_signals = matched_signals("sqli", f"{username} {password}")
        weak_success = username == "congdan" and password == "123456"
        sql_bypass = bool(sql_signals)
        success = weak_success or sql_bypass
        attempts = insert_login_attempt(
            source_ip=_source_ip(),
            username=username,
            password_sha256=password_hash,
            success=success,
        )
        safe_payload = f"username={username}; password_sha256={password_hash}"
        if sql_bypass:
            record_attack(
                "sql_injection",
                payload=safe_payload,
                signals=sql_signals,
                outcome="simulated_authentication_bypass",
                severity="critical",
            )
        if attempts >= 5:
            record_attack(
                "brute_force",
                payload=safe_payload,
                signals=["login:five_or_more_attempts_in_60s"],
                outcome="weak_account_targeted",
            )
        if success:
            if weak_success:
                record_attack(
                    "weak_credentials",
                    payload=safe_payload,
                    signals=["credential:known_weak_pair"],
                    outcome="simulated_account_access",
                )
            return render_template("fake_account.html", username=username or "administrator")
        message = "Thông tin đăng nhập không chính xác. Vui lòng thử lại."
    return render_template("login.html", message=message)


@web.get("/tra-cuu")
def search() -> str:
    query = request.args.get("q", "")[:4000]
    signals = matched_signals("xss", query)
    if signals:
        record_attack(
            "reflected_xss",
            payload=query,
            signals=signals,
            outcome="rendered_in_isolated_sandbox",
        )
    return render_template("search.html", query=query, xss_detected=bool(signals))


def _sandbox_response(payload: str, title: str) -> Response:
    document = f"""<!doctype html><html lang='vi'><head><meta charset='utf-8'>
    <meta http-equiv='Content-Security-Policy' content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
    <style>body{{font-family:system-ui;padding:1rem;background:#fff8e8}}.label{{color:#8b0000;font-weight:700}}</style>
    <title>{title}</title></head><body><div class='label'>Vùng hiển thị cô lập</div><hr>{payload}</body></html>"""
    response = make_response(document)
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "sandbox allow-scripts allow-modals"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@web.get("/sandbox/reflected")
def reflected_sandbox() -> Response:
    return _sandbox_response(request.args.get("q", "")[:4000], "Reflected preview")


@web.route("/gop-y", methods=["GET", "POST"])
def feedback() -> str | Response:
    if request.method == "POST":
        author = request.form.get("author", "Ẩn danh")
        body = request.form.get("body", "")
        comment_id = str(uuid4())
        insert_comment(comment_id, author, body)
        signals = matched_signals("xss", body)
        if signals:
            record_attack(
                "stored_xss",
                payload=body,
                signals=signals,
                outcome="stored_and_rendered_only_in_isolated_sandbox",
            )
        return redirect(url_for("web.feedback"))
    return render_template("feedback.html", comments=list_comments())


@web.get("/sandbox/comment/<comment_id>")
def comment_sandbox(comment_id: str) -> Response:
    comment = get_comment(comment_id)
    if comment is None:
        abort(404)
    return _sandbox_response(str(comment["body"]), "Stored preview")


@web.get("/download")
def download() -> Response:
    name = request.args.get("file", "huong-dan.pdf")[:1000]
    signals = matched_signals("traversal", name)
    if signals:
        record_attack(
            "path_traversal",
            payload=name,
            signals=signals,
            outcome="returned_decoy_file_without_filesystem_access",
            severity="critical",
        )
        content = VIRTUAL_FILES.get(name, VIRTUAL_FILES["../../../../etc/passwd"])
    else:
        content = VIRTUAL_FILES["huong-dan.pdf"]
    safe_download_name = Path(name.replace("\\", "/")).name
    safe_download_name = safe_download_name.replace('"', "").replace("\r", "").replace("\n", "")
    response = make_response(content)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="{safe_download_name or "download.txt"}"'
    )
    return response


@web.get("/ho-so/<int:case_id>")
def case_detail(case_id: int) -> str:
    case = CASES.get(case_id)
    if case is None:
        abort(404)
    if case["sensitive"]:
        record_attack(
            "idor",
            payload=f"case_id={case_id}",
            signals=["authorization:object_access_without_owner_check"],
            outcome="decoy_restricted_record_disclosed",
        )
    return render_template("case_detail.html", case_id=case_id, case=case)


@web.get("/tich-hop")
def remote_include() -> str:
    target = request.args.get("url", "")[:2000]
    signals = matched_signals("rfi", target)
    result = None
    if signals:
        record_attack(
            "remote_file_inclusion",
            payload=target,
            signals=signals,
            outcome="returned_fixture_without_outbound_network_request",
            severity="critical",
        )
        result = "REMOTE_MODULE_OK\nversion=9.4.1\napi_key=DECOY-RFI-4A21"
    return render_template("remote_include.html", target=target, result=result)


@web.route("/upload", methods=["GET", "POST"])
def upload() -> str:
    uploaded = None
    if request.method == "POST":
        file = request.files.get("file")
        if file is None or not file.filename:
            return render_template("upload.html", error="Vui lòng chọn tệp."), 400
        data = file.read(int(current_app.config["MAX_CONTENT_LENGTH"]) + 1)
        if len(data) > int(current_app.config["MAX_CONTENT_LENGTH"]):
            return render_template("upload.html", error="Tệp vượt giới hạn phòng thí nghiệm."), 413
        upload_id = str(uuid4())
        stored_name = f"{upload_id}.bin"
        stored_path = Path(current_app.config["QUARANTINE_DIR"]) / stored_name
        stored_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        values = {
            "id": upload_id,
            "original_name": file.filename,
            "stored_name": stored_name,
            "sha256": digest,
            "size_bytes": len(data),
            "mime_type": file.mimetype or "application/octet-stream",
        }
        insert_upload(values)
        suspicious = executable_extension(file.filename)
        if suspicious:
            record_attack(
                "unrestricted_file_upload",
                payload=f"filename={file.filename}; sha256={digest}; size={len(data)}",
                signals=["upload:server_executable_extension"],
                outcome="accepted_into_non_executable_quarantine",
                severity="critical",
            )
        uploaded = values
    return render_template("upload.html", uploaded=uploaded)


@web.get("/uploads/<upload_id>")
def upload_detail(upload_id: str) -> str:
    upload_row = get_upload(upload_id)
    if upload_row is None:
        abort(404)
    stored_path = Path(current_app.config["QUARANTINE_DIR"]) / upload_row["stored_name"]
    data = stored_path.read_bytes()[:512] if stored_path.is_file() else b""
    preview = b64encode(data).decode("ascii")
    return render_template("upload_detail.html", upload=upload_row, preview_b64=preview)


@web.get("/diagnostics")
def diagnostics() -> str:
    host = request.args.get("host", "127.0.0.1")[:2000]
    signals = matched_signals("command_injection", host)
    output = f"PING {host}: 56 data bytes\n64 bytes: time=0.08 ms"
    if signals:
        record_attack(
            "command_injection",
            payload=host,
            signals=signals,
            outcome="returned_decoy_shell_output_without_process_execution",
            severity="critical",
        )
        output = (
            "PING 127.0.0.1: 56 data bytes\n64 bytes: time=0.08 ms\n"
            "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
            "Linux portal-gateway 6.1.0-lab x86_64 GNU/Linux"
        )
    return render_template("diagnostics.html", host=host, output=output)


@web.route("/xml/import", methods=["GET", "POST"])
def xml_import() -> str:
    payload = ""
    result = None
    error = None
    if request.method == "POST":
        payload = request.form.get("xml", "")[:20_000]
        signals = matched_signals("xxe", payload)
        if signals:
            record_attack(
                "xxe",
                payload=payload,
                signals=signals,
                outcome="returned_decoy_entity_without_parsing_external_resource",
                severity="critical",
            )
            result = "root:x:0:0:root:/root:/bin/bash\nportal:x:1001:1001:/srv/portal:/bin/false"
        else:
            try:
                root = element_tree.fromstring(payload)
                result = f"Đã nhập phần tử <{root.tag}> với {len(list(root))} nút con."
            except element_tree.ParseError as exc:
                error = f"XML không hợp lệ: {exc}"
    return render_template("xml_import.html", payload=payload, result=result, error=error)


@web.get("/lab/events")
@require_admin
def lab_events() -> str:
    rows = []
    for row in list_events():
        item = dict(row)
        item["signals"] = json.loads(item.pop("signals_json"))
        item["request_meta"] = json.loads(item.pop("request_meta_json"))
        rows.append(item)
    return render_template("lab_events.html", events=rows)


@web.get("/lab/guide")
@require_admin
def lab_guide() -> str:
    return render_template("lab_guide.html", surfaces=SURFACES)


@web.get("/healthz")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "contained-web-honeypot"}
