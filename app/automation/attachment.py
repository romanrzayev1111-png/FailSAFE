"""Static attachment inspection. Archive members are read in memory only."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import re
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlencode

from app.automation import sandbox
from app.automation.contract import Signal, not_analysed, not_checked

NAME = "attachment"
MAX_DEPTH = 3
MAX_MEMBERS = 100
MAX_EXPANDED = 8 * 1024 * 1024
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
RULES = Path(__file__).with_name("rules") / "attachment-v1.yar"
SIGNATURES = (
    (b"MZ", "PE", {"exe", "dll", "sys", "scr", "com"}),
    (b"\x7fELF", "ELF", {"elf", "so", "bin"}),
    (b"%PDF-", "PDF", {"pdf"}),
    (b"PK\x03\x04", "ZIP", {"zip", "jar", "docx", "docm", "xlsx", "xlsm", "pptx", "pptm", "odt", "ods", "apk"}),
    (b"PK\x05\x06", "ZIP", {"zip"}),
    (bytes.fromhex("d0cf11e0a1b11ae1"), "OLE", {"doc", "xls", "ppt", "msg", "msi", "bin"}),
    (b"\x89PNG\r\n\x1a\n", "PNG", {"png"}),
    (b"\xff\xd8\xff", "JPEG", {"jpg", "jpeg"}),
    (b"\x1f\x8b", "gzip", {"gz", "tgz"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", {"7z"}),
    (b"Rar!", "RAR", {"rar"}),
)
# File types that run code when opened (no reliable magic bytes, so the name decides) and types that can carry or
# hide other files. A plain .exe/.elf is found by its signature instead.
SCRIPT_EXTENSIONS = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "bat", "cmd", "lnk", "scr",
                     "com", "msi", "msix", "appx", "jar", "cpl", "reg", "url", "pif", "vb"}
RISKY_CONTAINER_EXTENSIONS = {"iso", "img", "vhd", "vhdx", "html", "htm", "svg", "one", "xll"}
_lock = threading.Lock()
_next_query = 0.0


def load_rules():
    """The versioned rule set as a function data -> [matching rule names], or None when no YARA engine is installed.
    yara-python is used when present; otherwise yara-x (VirusTotal's successor, which reads the same rules and has
    ready-made packages for newer Python versions). A one-second timeout applies per file with either engine."""
    try:
        import yara
    except ImportError:
        yara = None
    if yara is not None:
        compiled = yara.compile(filepath=str(RULES))
        return lambda data: [str(m.rule) for m in compiled.match(data=data, timeout=1)]
    try:
        import yara_x
    except ImportError:
        return None
    compiled_x = yara_x.compile(RULES.read_text(encoding="utf-8"))

    def scan(data):
        scanner = yara_x.Scanner(compiled_x)
        scanner.set_timeout(1)
        return [str(r.identifier) for r in scanner.scan(data).matching_rules]
    return scan


def finding(name, severity, points, evidence, explanation):
    return Signal(NAME, name, severity, points, 1.0, evidence, explanation)


def _query_hash(digest, key):
    connection = http.client.HTTPSConnection("mb-api.abuse.ch", timeout=3)
    try:
        connection.request("POST", "/api/v1/", urlencode({"query": "get_info", "hash": digest}),
                           {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("provider unavailable")
        return json.loads(response.read(256_001))
    finally:
        connection.close()


def _intel(digest, offline):
    global _next_query
    key = os.getenv("FAILSAFE_MALWAREBAZAAR_KEY")
    if offline or not key:
        return not_checked(NAME, "hash reputation is off")
    with _lock:
        if time.monotonic() < _next_query:
            return not_checked(NAME, "hash reputation rate limit reached")
        _next_query = time.monotonic() + 15
    try:
        result = _query_hash(digest, key)
        if result.get("query_status") == "hash_not_found":
            return finding("hash_unknown", "info", 0, digest, "The provider has no record of this hash.")
        if result.get("query_status") == "ok" and any(row.get("sha256_hash") == digest for row in result["data"]):
            return finding("known_bad_hash", "critical", 80, digest, "MalwareBazaar lists this exact file hash.")
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, AttributeError):
        pass
    return not_analysed(NAME, "hash reputation lookup failed")


def _office(name, data):
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return [not_analysed(NAME, "Office macro inspection requires oletools")]
    parser = VBA_Parser(name, data=data)
    try:
        if parser.detect_vba_macros():
            auto = any(kind == "AutoExec" for kind, _, _ in parser.analyze_macros())
            return [finding("macro_autoexec" if auto else "office_macro", "high" if auto else "medium",
                            25 if auto else 10, name, "Contains an auto-executing macro." if auto else "Contains a VBA macro.")]
        return []
    finally:
        parser.close()


@dataclass
class Budget:
    members: int = 0
    expanded: int = 0


class AttachmentAnalyzer:
    name = NAME
    timeout_seconds = 90

    def __init__(self):
        self.sandbox = sandbox.make_analyzer()
        self.allow_sandbox = True

    def analyze(self, msg, ctx):
        if not msg.attachments:
            return []
        out = []
        budget = Budget()
        rules = load_rules()
        if rules is None:
            out.append(not_analysed(NAME, "YARA inspection requires yara-python or yara-x"))
        for att in msg.attachments:
            try:
                self._inspect(att.filename, att.data, att.sha256, 0, budget, rules, out)
            except Exception as exc:
                out.append(not_analysed(NAME, f"{att.filename}: static inspection failed ({type(exc).__name__})"))
            out.append(_intel(att.sha256, ctx.offline))
        if self.allow_sandbox:
            out.extend(sandbox.analyse_attachments(msg.attachments, ctx, analyzer=self.sandbox))
        else:
            out.append(not_checked(NAME, "sandbox submission is disabled for this user"))
        return out

    def _inspect(self, name, data, digest, depth, budget, rules, out):
        suffixes = PurePosixPath(name).suffixes
        ext = suffixes[-1][1:].lower() if suffixes else ""
        kind, extensions = next(((k, exts) for magic, k, exts in SIGNATURES if data.startswith(magic)), ("unknown", set()))
        out.append(finding("file_hash", "info", 0, digest, f"{name}: {kind} signature, {len(data)} bytes."))
        if not data:
            out.append(not_analysed(NAME, f"{name}: empty file"))
            return
        if digest == EICAR:
            out.append(finding("eicar", "critical", 80, digest, "Matches the EICAR antivirus test file."))
        if extensions and ext and ext not in extensions:
            out.append(finding("extension_mismatch", "high", 25, name, f"The file signature indicates {kind}."))
        if len(suffixes) >= 2 and suffixes[-2][1:].lower() in {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "txt", "jpg", "png", "zip"}:
            executable = ext in {"exe", "scr", "com", "js", "vbs", "cmd", "bat", "ps1", "lnk", "dll"}
            out.append(finding("double_extension", "high" if executable else "medium", 20 if executable else 5,
                               name, "The name contains a document or archive extension before the final extension."))
        if depth and kind in {"PE", "ELF"}:
            out.append(finding("archived_executable", "high", 25, name, "An archive member has an executable signature."))
        elif kind in {"PE", "ELF"}:
            out.append(finding("executable_attachment", "high", 25, name,
                               f"The attachment is a {kind} program. Programs are rarely sent by e-mail; opening one runs it."))
        elif ext in SCRIPT_EXTENSIONS:
            out.append(finding("script_attachment", "high", 25, name,
                               f"A .{ext} file runs code when it is opened. Such files are rarely sent by e-mail."))
        elif ext in RISKY_CONTAINER_EXTENSIONS:
            out.append(finding("risky_file_type", "medium", 10, name,
                               f"A .{ext} file can hide or deliver other files; open it only if you expected it."))
        if rules:
            for rule_name in rules(data):
                out.append(finding("yara_match", "critical", 80, rule_name, "Matched a high-confidence attachment rule."))
        if kind == "PE":
            try:
                import pefile
            except ImportError:
                out.append(not_analysed(NAME, "PE import hashing requires pefile"))
            else:
                with pefile.PE(data=data, fast_load=True) as image:
                    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                    imphash = image.get_imphash()
                    if imphash:
                        out.append(finding("imphash", "info", 0, imphash, "Hash of the executable import table."))
        if kind == "PDF":
            decoded = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), data)
            if re.search(rb"/(?:JavaScript|JS|Launch)\b", decoded):
                out.append(finding("pdf_active_action", "high", 25, name, "The PDF contains a JavaScript or launch action."))
        if kind == "OLE":
            out.extend(_office(name, data))
        if kind in {"7-Zip", "RAR", "gzip"}:
            out.append(not_analysed(NAME, f"{name}: unsupported archive format {kind}"))
        if kind == "ZIP":
            self._archive(name, data, depth, budget, rules, out)

    def _archive(self, name, data, depth, budget, rules, out):
        if depth >= MAX_DEPTH:
            out.append(not_analysed(NAME, f"{name}: archive nesting limit reached"))
            return
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            budget.members += len(members)
            if budget.members > MAX_MEMBERS:
                out.append(not_analysed(NAME, f"{name}: archive member limit reached"))
                return
            for entry in members:
                if entry.is_dir():
                    continue
                if entry.flag_bits & 1:
                    out.append(finding("encrypted_archive", "medium", 3, name, "A password protects an archive member."))
                    continue
                remaining = MAX_EXPANDED - budget.expanded
                if entry.file_size > remaining:
                    out.append(not_analysed(NAME, f"{name}: archive expansion limit reached"))
                    return
                with archive.open(entry) as stream:
                    content = stream.read(min(entry.file_size, remaining) + 1)
                budget.expanded += len(content)
                if len(content) != entry.file_size:
                    out.append(not_analysed(NAME, f"{name}: inconsistent archive member size"))
                    return
                self._inspect(entry.filename, content, hashlib.sha256(content).hexdigest(), depth + 1, budget, rules, out)


def make_analyzer():
    return AttachmentAnalyzer()
