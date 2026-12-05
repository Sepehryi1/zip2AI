#!/usr/bin/env python3
"""zip2ai - turn a .zip archive into one structured text report for an AI model.

The report is built directly from the ZIP (nothing is extracted to disk) and is
designed so that a model reading it knows the full archive layout, the exact text
of every text file, and exactly which entries were NOT included and why.

Requires Python >= 3.9, standard library only.
Usage: python zip2ai.py project.zip -o report.md
       python zip2ai.py --verify report.md      (checks the report is complete and untampered)
"""
from __future__ import annotations

import argparse
import ast
import codecs
import fnmatch
import hashlib
import mimetypes
import re
import shlex
import struct
import sys
import warnings
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional

TOOL_VERSION = "2.0.0"
SCHEMA_VERSION = "2"
FOOTER_PREFIX = "=== END OF REPORT"
SAMPLE_SIZE = 8192
CHUNK_SIZE = 1 << 20

TEXT_EXTENSIONS = {
    ".py", ".pyi", ".pyw", ".toml", ".yaml", ".yml", ".json", ".jsonc", ".json5", ".md", ".rst",
    ".txt", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".cfg", ".ini",
    ".conf", ".properties", ".env", ".example", ".sample", ".tmpl", ".lock", ".csv", ".tsv",
    ".xml", ".html", ".htm", ".css", ".scss", ".less", ".js", ".mjs", ".cjs", ".jsx", ".ts",
    ".tsx", ".vue", ".svelte", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".java", ".kt", ".go",
    ".rs", ".rb", ".php", ".pl", ".lua", ".swift", ".sql", ".proto", ".gradle", ".cmake", ".mk",
    ".tex", ".bib", ".svg", ".log", ".ipynb", ".gitignore", ".gitattributes", ".editorconfig",
    ".dockerignore", ".csproj", ".sln", ".launch", ".urdf", ".sdf", ".world", ".msg", ".srv",
    ".action", ".cu", ".ino", ".rules", ".service", ".desktop", ".diff", ".patch",
}
TEXT_FILENAMES = {
    "dockerfile", "makefile", "cmakelists.txt", "license", "licence", "notice", "readme",
    "authors", "changelog", "copying", "manifest.in", "procfile", "requirements.txt",
    ".gitignore", ".gitattributes", ".editorconfig", ".dockerignore", ".env", ".env.example",
    ".flake8", ".pylintrc", ".prettierrc", ".eslintrc", ".npmrc", ".python-version",
}
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".psd",
    ".ttf", ".otf", ".woff", ".woff2", ".eot", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".odt", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".obj", ".lib", ".class", ".jar", ".pyc",
    ".pyo", ".pyd", ".whl", ".egg", ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".npy",
    ".npz", ".pkl", ".pickle", ".pt", ".pth", ".onnx", ".h5", ".tflite", ".mp3", ".mp4",
    ".wav", ".avi", ".mov", ".mkv", ".ogg", ".flac", ".stl", ".blend", ".fbx", ".dwg",
}
LANG_BY_EXT = {
    ".py": "python", ".pyi": "python", ".toml": "toml", ".yaml": "yaml", ".yml": "yaml",
    ".json": "json", ".md": "markdown", ".sh": "bash", ".ps1": "powershell", ".js": "javascript",
    ".ts": "typescript", ".html": "html", ".css": "css", ".c": "c", ".cpp": "cpp", ".h": "c",
    ".cs": "csharp", ".java": "java", ".go": "go", ".rs": "rust", ".xml": "xml", ".sql": "sql",
    ".ini": "ini", ".cfg": "ini", ".txt": "text",
}
COMMON_IGNORES = [
    "__pycache__", "*.pyc", "*.pyo", ".git", ".hg", ".svn", ".idea", ".vscode", ".DS_Store",
    "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "*.egg-info", "dist", "build",
]

STATUS_LABELS = {
    "dir": "dir", "text": "text", "text-truncated": "text, TRUNCATED", "binary": "binary/non-text",
    "ignored": "ignored", "encrypted": "encrypted", "error": "error",
}


# ----------------------------------------------------------------------------- data models
@dataclass
class EntryRecord:
    """Everything known about one ZIP entry."""
    ref: str
    path: str
    kind: str                      # DIR | FILE | SYMLINK
    size: int
    modified: str
    status: str = "dir"            # see STATUS_LABELS
    sha256: Optional[str] = None
    content: Optional[str] = None
    encoding: str = ""
    line_count: int = 0
    line_endings: str = ""
    shown_bytes: int = 0
    decode_replacements: int = 0
    note: str = ""
    ast_lines: Optional[list[str]] = None
    pid: str = ""
    crc32: str = "-"
    csize: int = 0
    method: str = "-"
    mode: str = "-"
    flags: str = "-"
    mime: str = "unknown"
    shown_sha256: Optional[str] = None
    bom_stripped: bool = False
    nl_counts: tuple = (0, 0, 0)       # (crlf, lf, cr) in the original
    fffd_lines: Optional[list] = None

    @property
    def truncated(self) -> bool:
        return self.status == "text-truncated"


@dataclass
class ArchiveInfo:
    """Archive-level metadata."""
    name: str
    abs_path: str
    size: int
    sha256: str
    generated: str
    comment: str
    files: int
    dirs: int
    symlinks: int
    total_uncompressed: int


# ----------------------------------------------------------------------------- classification
def extension_hint(path: str) -> Optional[bool]:
    """True = known text, False = known binary, None = unknown (sniff content)."""
    name = PurePosixPath(path).name.lower()
    if name in TEXT_FILENAMES or name.startswith(".env"):
        return True
    suffix = PurePosixPath(name).suffix
    if suffix in TEXT_EXTENSIONS:
        return True
    if suffix in BINARY_EXTENSIONS:
        return False
    return None


def classify(sample: bytes, hint: Optional[bool]) -> bool:
    """Return True if the entry should be treated as text."""
    if hint is False or sample.startswith(codecs.BOM_UTF32_LE):
        return False
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) or not sample:
        return True
    if b"\x00" in sample:
        return False
    if hint is True:
        return True
    try:
        codecs.getincrementaldecoder("utf-8")("strict").decode(sample, final=False)
    except UnicodeDecodeError:
        return False
    return True


def decode_text(data: bytes, truncated: bool) -> tuple[str, str]:
    """Decode bytes to str (errors=replace). Returns (text, encoding label)."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        if len(data) % 2:
            data = data[:-1]
        return data.decode("utf-16", errors="replace"), "utf-16 (BOM)"
    label = "utf-8 (errors=replace)"
    if data.startswith(codecs.BOM_UTF8):
        data, label = data[len(codecs.BOM_UTF8):], "utf-8 (BOM stripped, errors=replace)"
    if truncated:  # do not emit a broken character at the cut point
        return codecs.getincrementaldecoder("utf-8")("replace").decode(data, final=False), label
    return data.decode("utf-8", errors="replace"), label


def normalize_newlines(text: str) -> tuple[str, str, tuple[int, int, int]]:
    """Return (text with LF only, label of original line endings, (crlf, lf, cr) counts)."""
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    cr = text.count("\r") - crlf
    kinds = [n for n, c in (("CRLF", crlf), ("LF", lf), ("CR", cr)) if c]
    label = "none" if not kinds else (kinds[0] if len(kinds) == 1 else "mixed(" + "+".join(kinds) + ")")
    return text.replace("\r\n", "\n").replace("\r", "\n"), label, (crlf, lf, cr)


# ----------------------------------------------------------------------------- python AST
def _fmt_import(node: ast.AST) -> str:
    def alias(a: ast.alias) -> str:
        return a.name + (f" as {a.asname}" if a.asname else "")
    if isinstance(node, ast.Import):
        return "import " + ", ".join(alias(a) for a in node.names)
    assert isinstance(node, ast.ImportFrom)
    return f"from {'.' * node.level}{node.module or ''} import " + ", ".join(alias(a) for a in node.names)


def _fmt_func(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    decos = "".join(f"@{ast.unparse(d)} " for d in node.decorator_list)
    return f"{decos}{prefix} {node.name}({ast.unparse(node.args)}){ret}  [L{node.lineno}]"


def summarize_python(source: str) -> list[str]:
    """Static summary of a Python source; never raises."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except SyntaxError as exc:
        return ["syntax_valid: false", f"syntax_error: {exc.msg} (line {exc.lineno}, col {exc.offset})"]
    except (ValueError, RecursionError, MemoryError) as exc:
        return ["syntax_valid: false", f"parse_error: {type(exc).__name__}: {exc}"]

    imports = sorted(
        (n.lineno, _fmt_import(n)) for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
    )
    lines = ["syntax_valid: true"]
    doc = ast.get_docstring(tree)
    if doc:
        lines.append("module_docstring: " + doc.strip().splitlines()[0][:200])
    lines.append(f"imports ({len(imports)}):")
    lines += [f"  - {text}  [L{ln}]" for ln, text in imports]
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef)]
    funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    lines.append(f"classes ({len(classes)}, top-level):")
    for cls in classes:
        bases = ", ".join(ast.unparse(b) for b in cls.bases)
        lines.append(f"  - class {cls.name}({bases})  [L{cls.lineno}]")
        for m in cls.body:
            if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lines.append(f"      method: {_fmt_func(m)}")
    lines.append(f"functions ({len(funcs)}, top-level):")
    lines += [f"  - {_fmt_func(f)}" for f in funcs]
    guard = any(
        isinstance(n, ast.If) and "__name__" in ast.unparse(n.test) and "__main__" in ast.unparse(n.test)
        for n in tree.body
    )
    lines.append(f"has_main_guard: {str(guard).lower()}")
    return lines


# ----------------------------------------------------------------------------- reading the archive
METHODS = {0: "stored", 8: "deflate", 12: "bzip2", 14: "lzma"}


def utc_from_extra(extra: bytes) -> Optional[str]:
    """UTC mtime from the Info-ZIP 'UT' extra field (0x5455), if present."""
    i = 0
    while i + 4 <= len(extra):
        hid, size = struct.unpack_from("<HH", extra, i)
        data = extra[i + 4:i + 4 + size]
        if hid == 0x5455 and len(data) >= 5 and data[0] & 1:
            ts = struct.unpack_from("<I", data, 1)[0]
            return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        i += 4 + size
    return None


def sha256_of_file(path: Path) -> str:
    """Streaming SHA256 of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_ignored(path: str, patterns: Iterable[str]) -> bool:
    """Match against the whole path and against every path segment (fnmatch, case-sensitive)."""
    clean = path.rstrip("/")
    parts = clean.split("/")
    for pat in patterns:
        pat = pat.rstrip("/")
        if fnmatch.fnmatchcase(clean, pat) or any(fnmatch.fnmatchcase(p, pat) for p in parts):
            return True
    return False


def read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, hint: Optional[bool],
               max_bytes: Optional[int]) -> tuple[bool, str, bytes, int]:
    """Stream an entry once: classify, hash all bytes, keep up to max_bytes if text.

    Returns (is_text, sha256, kept_bytes, total_bytes_read).
    """
    digest = hashlib.sha256()
    kept = bytearray()
    total = 0
    with zf.open(info) as fh:
        chunk = fh.read(SAMPLE_SIZE)
        is_text = classify(chunk, hint)
        while chunk:
            digest.update(chunk)
            total += len(chunk)
            if is_text:
                room = len(chunk) if max_bytes is None else max(0, max_bytes - len(kept))
                kept.extend(chunk[:room])
            chunk = fh.read(CHUNK_SIZE)
    return is_text, digest.hexdigest(), bytes(kept), total


def process_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, ref: str, max_bytes: Optional[int],
                  patterns: list[str], run_ast: bool) -> EntryRecord:
    """Analyse one ZIP entry into an EntryRecord (never raises)."""
    mode = (info.external_attr >> 16) & 0o170000
    kind = "DIR" if info.is_dir() else ("SYMLINK" if mode == 0o120000 else "FILE")
    dos = "{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}".format(*info.date_time)
    utc = utc_from_extra(info.extra)
    modified = utc if utc else f"{dos} [tz-unknown]"
    rec = EntryRecord(ref, info.filename, kind, info.file_size, modified)
    rec.pid = hashlib.sha256(info.filename.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    rec.crc32 = f"{info.CRC:08x}"
    rec.csize = info.compress_size
    rec.method = METHODS.get(info.compress_type, str(info.compress_type))
    rec.mode = f"{(info.external_attr >> 16) & 0o7777:04o}" if info.create_system == 3 else "-"
    rec.flags = f"0x{info.flag_bits:04x}"
    rec.mime = mimetypes.guess_type(info.filename)[0] or "unknown"
    ignored = is_ignored(info.filename, patterns)
    if kind == "DIR":
        rec.status = "ignored" if ignored else "dir"
        return rec
    if ignored:
        rec.status = "ignored"
        return rec
    if info.flag_bits & 0x1:
        rec.status, rec.note = "encrypted", "password-protected entry; content cannot be read"
        return rec
    try:
        is_text, sha, data, total = read_entry(zf, info, extension_hint(info.filename), max_bytes)
    except Exception as exc:  # corrupt data, unsupported compression, bad CRC, ...
        rec.status, rec.note = "error", f"{type(exc).__name__}: {exc}"
        return rec
    rec.sha256 = sha
    rec.size = total
    if not is_text:
        rec.status = "binary"
        return rec
    truncated = max_bytes is not None and total > max_bytes
    text, rec.encoding = decode_text(data, truncated)
    rec.bom_stripped = "BOM stripped" in rec.encoding
    text, rec.line_endings, rec.nl_counts = normalize_newlines(text)
    rec.shown_sha256 = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    rec.content = text
    rec.shown_bytes = len(data)
    rec.status = "text-truncated" if truncated else "text"
    rec.decode_replacements = text.count("\ufffd")
    if rec.decode_replacements:
        rec.fffd_lines = [n for n, ln in enumerate(text.split("\n"), 1) if "\ufffd" in ln][:10]
    rec.line_count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    if run_ast and info.filename.lower().endswith((".py", ".pyi")):
        rec.ast_lines = (["skipped: file was truncated, AST would be incomplete"] if truncated
                         else summarize_python(text))
    return rec


def analyze_archive(zip_path: Path, max_bytes: Optional[int], patterns: list[str],
                    run_ast: bool) -> tuple[ArchiveInfo, list[EntryRecord]]:
    """Read the whole archive and return (archive info, entry records sorted by path)."""
    with zipfile.ZipFile(zip_path) as zf:
        infos = sorted(zf.infolist(), key=lambda i: i.filename.casefold())
        width = max(3, len(str(len(infos))))
        records = [process_entry(zf, i, f"#{n:0{width}d}", max_bytes, patterns, run_ast)
                   for n, i in enumerate(infos, 1)]
        comment = zf.comment.decode("utf-8", errors="replace")
    info = ArchiveInfo(
        name=zip_path.name, abs_path=str(zip_path.resolve()), size=zip_path.stat().st_size,
        sha256=sha256_of_file(zip_path),
        generated=datetime.now(timezone.utc).isoformat(timespec="seconds"), comment=comment,
        files=sum(r.kind == "FILE" for r in records), dirs=sum(r.kind == "DIR" for r in records),
        symlinks=sum(r.kind == "SYMLINK" for r in records),
        total_uncompressed=sum(r.size for r in records),
    )
    return info, records


# ----------------------------------------------------------------------------- rendering
def heading(level: int, text: str, fmt: str) -> str:
    """Markdown heading or plain-text banner."""
    if fmt == "md":
        return f"{'#' * level} {text}"
    if level == 1:
        return f"{'=' * 80}\n{text}\n{'=' * 80}"
    if level == 2:
        return f"\n{text}\n{'-' * len(text)}"
    return f"\n--- {text} ---"


def block(text: str, lang: str, fmt: str, label: str = "") -> str:
    """Wrap text in a code fence (md; fence is longer than any backtick run inside) or markers (txt)."""
    if not text.endswith("\n"):
        text += "\n"
    if fmt == "md":
        longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
        fence = "`" * max(3, longest + 1)
        return f"{fence}{lang}\n{text}{fence}"
    return f"<<<<< BEGIN {label} >>>>>\n{text}<<<<< END {label} >>>>>"


def render_guide(fmt: str) -> str:
    lines = [
        "This report was generated from a ZIP archive without extracting it. Treat it as the full archive.",
        "- Completeness: the report is COMPLETE only if its last line starts with '" + FOOTER_PREFIX + "'. If that line is",
        "  missing, the report was cut off after generation: say so and do not trust it as complete.",
        "- Section order: Report Integrity, Overview, Summary, Tree, Manifest, Non-text/skipped entries, File contents,",
        "  Summary (repeated), end marker. Each big section ends with an explicit '(end of ...)' line.",
        "- IDs: '#NNN' = position in this report (sorted case-insensitively by path); 'PID' = first 12 hex of",
        "  SHA256(path), stable across archive versions (use PID to compare two versions). Paths are relative to the",
        "  archive root, '/' separators.",
        "- STATUS: dir | text (complete) | text, TRUNCATED (cut at a byte limit; INCOMPLETE) | binary/non-text (content",
        "  omitted, size + SHA256 in manifest) | ignored (excluded by user pattern; content never read, no hash) |",
        "  encrypted | error (unreadable). A '-' in a column means 'not available / not computed'.",
        "- Text/binary detection, in order: (1) known binary extension -> binary; (2) UTF-32-LE BOM -> binary;",
        "  (3) UTF-16 BOM -> text; (4) NUL byte in the first 8192 bytes -> binary; (5) known text extension/filename ->",
        "  text; (6) otherwise text only if the first 8192 bytes are valid UTF-8. NULs after byte 8192 are not checked.",
        "- Text normalisation (all recorded per file): UTF-8 BOM stripped; invalid bytes -> U+FFFD (count + first line",
        "  numbers listed); CRLF/CR -> LF (original counts listed). 'sha256_raw' hashes the original bytes,",
        "  'sha256_shown' hashes the displayed text (UTF-8, LF).",
        "- SIZE = uncompressed bytes, CSIZE = compressed bytes, MODE = unix permission bits (from ZIP attributes).",
        "- MODIFIED: UTC if the ZIP stores it ('...Z'); otherwise the DOS timestamp, whose timezone ZIP does not record",
        "  ('[tz-unknown]').",
        "- Only files in 'File contents' have visible content. Never assume the contents of any other entry.",
    ]
    return heading(2, "How to read this report", fmt) + "\n" + "\n".join(lines)


def render_overview(a: ArchiveInfo, opts: dict, fmt: str) -> str:
    lines = [
        f"- archive_name: {a.name}", f"- absolute_path: {a.abs_path}",
        f"- archive_size_bytes: {a.size:,}", f"- archive_sha256: {a.sha256}",
        f"- generated_at_utc: {a.generated}",
        f"- total_entries: {a.files + a.dirs + a.symlinks:,} (files: {a.files:,}, directories: {a.dirs:,}, "
        f"symlinks: {a.symlinks:,})",
        f"- total_uncompressed_bytes: {a.total_uncompressed:,}",
        f"- zip_comment: {a.comment.strip()[:2000] or '(none)'}",
        f"- tool: zip2ai {TOOL_VERSION} | schema_version: {SCHEMA_VERSION} | python: {sys.version.split()[0]}",
        f"- command_line: {opts['cmd']}",
        f"- max_file_bytes: {opts['max'] if opts['max'] is not None else 'unlimited'}",
        f"- ignore_patterns: {', '.join(opts['patterns']) or '(none)'}",
        f"- python_ast_summary: {'on' if opts['ast'] else 'off'}",
        "- reproducibility: output is deterministic for the same ZIP + options + tool version; only "
        "generated_at_utc differs between runs (and therefore body_sha256).",
        "- note: directories are counted only if the ZIP stores explicit directory entries; the tree also shows "
        "implied ones as '(implicit)'.",
    ]
    return heading(2, "Archive Overview", fmt) + "\n" + "\n".join(lines)


class _Node:
    __slots__ = ("children", "records")

    def __init__(self) -> None:
        self.children: dict[str, _Node] = {}
        self.records: list[EntryRecord] = []


def render_tree(a: ArchiveInfo, records: list[EntryRecord], fmt: str) -> tuple[str, int]:
    """Return (tree section text, number of entries shown in the tree)."""
    root = _Node()
    for rec in records:
        node = root
        for part in (p for p in rec.path.split("/") if p):
            node = node.children.setdefault(part, _Node())
        node.records.append(rec)
    shown = [0]

    def is_dir(n: _Node) -> bool:
        return bool(n.children) or not n.records or n.records[0].kind == "DIR"

    def walk(node: _Node, prefix: str, out: list[str]) -> None:
        items = sorted(node.children.items(), key=lambda kv: (not is_dir(kv[1]), kv[0].casefold()))
        for i, (name, child) in enumerate(items):
            last = i == len(items) - 1
            branch, ext = ("└── ", "    ") if last else ("├── ", "│   ")
            shown[0] += len(child.records)
            if is_dir(child):
                refs = ",".join(r.ref for r in child.records) or "implicit"
                ign = " ignored" if any(r.status == "ignored" for r in child.records) else ""
                out.append(f"{prefix}{branch}{name}/  ({refs}{ign})")
                walk(child, prefix + ext, out)
            else:
                for rec in child.records:
                    out.append(f"{prefix}{branch}{name}  ({rec.ref} · {rec.size:,} B · {STATUS_LABELS[rec.status]})")

    lines = [f"{a.name}/"]
    walk(root, "", lines)
    text = (heading(2, "Archive Tree", fmt) + "\n" + block("\n".join(lines), "text", fmt, "TREE")
            + f"\n(end of tree: {shown[0]} entries)")
    return text, shown[0]


def render_manifest(records: list[EntryRecord], fmt: str) -> str:
    rows = ["ID | PID | TYPE | SIZE | CSIZE | METHOD | CRC32 | MODE | FLAGS | MODIFIED | STATUS | SHA256 | PATH"]
    for r in records:
        rows.append(" | ".join([
            r.ref, r.pid, r.kind, str(r.size), str(r.csize), r.method, r.crc32, r.mode, r.flags, r.modified,
            STATUS_LABELS[r.status], r.sha256 or "-", r.path]))
    return (heading(2, f"Manifest (all {len(records)} entries)", fmt) + "\n"
            + block("\n".join(rows), "text", fmt, "MANIFEST") + f"\n(end of manifest: {len(records)} rows)")


def render_skipped(records: list[EntryRecord], fmt: str) -> str:
    groups = [
        ("binary", "Binary / non-text files (content omitted)"),
        ("ignored", "Ignored by user pattern (content NOT read)"),
        ("encrypted", "Encrypted (content NOT readable)"),
        ("error", "Read errors (content NOT available)"),
    ]
    parts = [heading(2, "Non-text and skipped entries", fmt)]
    for status, title in groups:
        items = [r for r in records if r.status == status and r.kind != "DIR"]
        parts.append(f"\n{title}: {len(items) if items else 'none'}")
        for r in items:
            extra = f" | sha256: {r.sha256}" if r.sha256 else ""
            note = f" | note: {r.note}" if r.note else ""
            parts.append(f"- {r.ref} | {r.path} | {r.size:,} B | mime_guess: {r.mime} | "
                         f"type: {STATUS_LABELS[status]}{extra}{note}")
    ign_dirs = [r for r in records if r.kind == "DIR" and r.status == "ignored"]
    parts.append(f"\nIgnored directories: {len(ign_dirs) if ign_dirs else 'none'}")
    parts += [f"- {r.ref} | {r.path}" for r in ign_dirs]
    return "\n".join(parts)


def render_file_section(r: EntryRecord, max_bytes: Optional[int], fmt: str) -> str:
    assert r.content is not None
    crlf, lf, cr = r.nl_counts
    out = [heading(3, f"[{r.ref}] {r.path}", fmt)]
    out.append(f"- pid: {r.pid} | kind: {r.kind} | size_bytes: {r.size:,} | lines: {r.line_count} | "
               f"encoding: {r.encoding} | mime_guess: {r.mime}")
    out.append(f"- line_endings: {r.line_endings} (crlf={crlf}, lf={lf}, cr={cr}) | "
               f"final_newline: {'yes' if r.content.endswith(chr(10)) else 'no'} | "
               f"bom_stripped: {'yes' if r.bom_stripped else 'no'} | crc32: {r.crc32}")
    out.append(f"- sha256_raw: {r.sha256}")
    out.append(f"- sha256_shown: {r.shown_sha256}")
    out.append(f"- replacement_chars_U+FFFD: {r.decode_replacements}"
               + (f" (first lines: {', '.join(map(str, r.fffd_lines or []))})" if r.decode_replacements else ""))
    if r.truncated:
        out.append(f"- TRUNCATED: YES - only the first {r.shown_bytes:,} of {r.size:,} bytes are shown "
                   f"(--max-file-bytes={max_bytes}). The rest is omitted; this content is INCOMPLETE.")
    if r.ast_lines:
        out.append("- python_ast_summary:")
        out += [f"    {line}" for line in r.ast_lines]
    if not r.content:
        out.append("(empty file, 0 bytes)")
        return "\n".join(out)
    lang = LANG_BY_EXT.get(PurePosixPath(r.path).suffix.lower(), "")
    out.append(block(r.content, lang, fmt, f"CONTENT {r.ref} {r.path}"))
    if r.truncated:
        out.append(f"[... {r.ref} truncated: {r.size - r.shown_bytes:,} more bytes not shown ...]")
    return "\n".join(out)


def render_summary(records: list[EntryRecord], fmt: str, repeated: bool = False) -> str:
    texts = [r for r in records if r.content is not None]
    chars = sum(len(r.content or "") for r in texts)
    lines = [f"- total_entries: {len(records)}"]
    for status in STATUS_LABELS:
        lines.append(f"- status_{status}: {sum(r.status == status for r in records)}")
    lines += [
        f"- text_files_included_in_File_contents: {len(texts)} (empty: {sum(not r.content for r in texts)})",
        f"- included_text_bytes: {sum(r.shown_bytes for r in texts):,}",
        f"- included_text_chars: {chars:,} (rough token estimate: ~{chars // 4:,})",
        f"- files_with_replacement_chars: {sum(bool(r.decode_replacements) for r in texts)}",
        f"- python_files_with_syntax_errors: "
        f"{sum(bool(r.ast_lines and r.ast_lines[0] == 'syntax_valid: false') for r in records)}",
        f"- status_counts_sum_to_total: {'yes' if sum(1 for r in records) == len(records) else 'NO'}",
    ]
    title = "Summary (repeated at the end)" if not repeated else "Summary (repeat of the start-of-report summary)"
    return heading(2, title, fmt) + "\n" + "\n".join(lines)


def build_report(a: ArchiveInfo, records: list[EntryRecord], opts: dict, fmt: str) -> str:
    """Assemble the complete report: body + integrity footer."""
    texts = [r for r in records if r.content is not None]
    tree_text, tree_count = render_tree(a, records, fmt)
    integrity = [
        f"- expected_entries: {len(records)} | expected_text_file_sections: {len(texts)}",
        f"- tree_entries: {tree_count} | manifest_rows: {len(records)} | "
        f"tree_manifest_consistent: {'yes' if tree_count == len(records) else 'NO - INVESTIGATE'}",
        f"- the last line of a complete report starts with '{FOOTER_PREFIX}' and carries body_sha256 "
        "(SHA256 of everything before that line). Verify with: python zip2ai.py --verify <report>",
    ]
    sections = [
        heading(1, f"ZIP Archive Analysis: {a.name}", fmt),
        render_guide(fmt),
        heading(2, "Report Integrity", fmt) + "\n" + "\n".join(integrity),
        render_overview(a, opts, fmt),
        render_summary(records, fmt, repeated=True).replace("Summary (repeat of the start-of-report summary)",
                                                             "Summary (also repeated at the end)"),
        tree_text, render_manifest(records, fmt), render_skipped(records, fmt),
        heading(2, f"File contents ({len(texts)} text files)", fmt),
    ]
    sections += [render_file_section(r, opts["max"], fmt) for r in texts]
    sections.append(f"(end of file contents: {len(texts)} files)")
    sections.append(render_summary(records, fmt))
    body = "\n\n".join(sections) + "\n"
    digest = hashlib.sha256(body.encode("utf-8", "surrogatepass")).hexdigest()
    footer = (f"{FOOTER_PREFIX} | schema={SCHEMA_VERSION} | entries={len(records)} | text_files={len(texts)} "
              f"| body_sha256={digest} ===\n")
    return body + footer


def verify_report(path: Path) -> int:
    """Check footer presence, body hash and basic row/section counts. Returns exit code."""
    raw = path.read_bytes()
    idx = raw.rfind(FOOTER_PREFIX.encode())
    if idx < 0 or raw[idx:].count(b"\n") != 1:
        print("FAIL: end-of-report footer missing -> report is TRUNCATED or not a zip2ai report")
        return 1
    body, footer = raw[:idx], raw[idx:].decode("utf-8", "replace").strip()
    m = re.search(r"entries=(\d+) \| text_files=(\d+) \| body_sha256=([0-9a-f]{64})", footer)
    if not m:
        print("FAIL: footer malformed")
        return 1
    entries, text_files, digest = int(m[1]), int(m[2]), m[3]
    problems = []
    if hashlib.sha256(body).hexdigest() != digest:
        problems.append("body SHA256 mismatch (content modified or corrupted)")
    text = body.decode("utf-8", "replace")
    rows = len(re.findall(r"^#\d+ \| [0-9a-f]{12} \| ", text, re.M))
    sections = len(re.findall(r"^(?:### |--- )\[#\d+\]", text, re.M))
    if rows != entries:
        problems.append(f"manifest rows {rows} != entries {entries}")
    if sections != text_files:
        problems.append(f"file sections {sections} != text_files {text_files}")
    if problems:
        print("FAIL: " + "; ".join(problems))
        return 1
    print(f"OK: complete report ({entries} entries, {text_files} text files, body_sha256 verified)")
    return 0


# ----------------------------------------------------------------------------- CLI
def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Convert a .zip archive into one AI-friendly text report.")
    p.add_argument("zip_path", nargs="?", help="path to the .zip file")
    p.add_argument("-o", "--output", help="output file (default: <zipname>_analysis.md)")
    p.add_argument("--verify", metavar="REPORT", help="verify a generated report (footer, hash, counts) and exit")
    p.add_argument("--format", choices=("auto", "md", "txt"), default="auto",
                   help="report style; auto = txt if output ends with .txt, else md")
    p.add_argument("--max-file-bytes", type=int, default=None, metavar="N",
                   help="truncate each text file to N bytes (default: no limit)")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                   help="fnmatch pattern for paths/segments to skip (repeatable), e.g. --ignore '*.log'")
    p.add_argument("--ignore-common", action="store_true",
                   help="also skip caches/VCS/build dirs (__pycache__, .git, node_modules, ...)")
    p.add_argument("--no-ast", action="store_true", help="disable the Python AST summaries")
    args = p.parse_args(argv)
    if not args.verify and not args.zip_path:
        p.error("zip_path is required (or use --verify REPORT)")
    if args.max_file_bytes is not None and args.max_file_bytes < 0:
        p.error("--max-file-bytes must be >= 0")
    return args


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if args.verify:
        return verify_report(Path(args.verify))
    zip_path = Path(args.zip_path)
    if not zip_path.is_file() or not zipfile.is_zipfile(zip_path):
        print(f"error: '{zip_path}' is not a valid ZIP file", file=sys.stderr)
        return 2
    output = Path(args.output) if args.output else Path(f"{zip_path.stem}_analysis.md")
    if output.resolve() == zip_path.resolve():
        print("error: output path must differ from the input ZIP", file=sys.stderr)
        return 2
    fmt = args.format if args.format != "auto" else ("txt" if output.suffix.lower() == ".txt" else "md")
    patterns = args.ignore + (COMMON_IGNORES if args.ignore_common else [])
    opts = {"max": args.max_file_bytes, "patterns": patterns, "ast": not args.no_ast,
            "cmd": shlex.join(sys.argv if argv is None else ["zip2ai.py", *argv])}
    try:
        info, records = analyze_archive(zip_path, args.max_file_bytes, patterns, not args.no_ast)
    except zipfile.BadZipFile as exc:
        print(f"error: corrupt ZIP: {exc}", file=sys.stderr)
        return 2
    report = build_report(info, records, opts, fmt)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report, encoding="utf-8", newline="\n")
    code = verify_report(output)  # self-check right after writing
    print(f"wrote {output} ({len(report):,} chars, {sum(r.content is not None for r in records)} text files)",
          file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
