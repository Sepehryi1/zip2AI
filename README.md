# zip2ai

**Turn any `.zip` archive into a single, structured, self-verifying text report that an AI model can read as if it had the whole project in front of it.**

`zip2ai` is a zero-dependency Python CLI. It reads a ZIP file directly (nothing is extracted to disk), maps every entry, includes the complete text of every source/config file, summarizes binaries by hash instead of dumping bytes, and ends the report with an integrity footer so you can prove the report is complete and untampered.

```bash
python zip2ai.py project.zip -o report.md
python zip2ai.py --verify report.md
```

---

## Why this exists

Pasting a project into an LLM usually goes wrong in one of three ways:

| Problem | What happens |
|---|---|
| Files are pasted by hand | Files are forgotten, the folder structure is lost, the model guesses what is missing. |
| Everything is dumped, including binaries | Fonts, images, `.pyc`, and `.git/` objects burn most of the context window and add zero understanding. |
| The paste silently gets cut off | The model confidently answers from a partial project, and nobody notices. |

`zip2ai` fixes all three: **complete structure, complete text, no binary noise, and a cut-off you can detect.**

---

## Token efficiency

Context is the scarce resource. `zip2ai` spends it only where it carries meaning.

- **Binary files are never printed.** Fonts, images, Office/PDF files, compiled bytecode, and Git objects are recorded as one manifest row (path, size, CRC32, SHA256). The model knows they exist and can verify them, but pays ~nothing for them.
- **Optional noise filters.** `--ignore-common` skips caches, VCS data, virtualenvs, and build output (`__pycache__`, `.git`, `node_modules`, `.venv`, `dist`, ...). `--ignore PATTERN` is repeatable. Ignored entries stay in the manifest with status `ignored`, so nothing is hidden, only unread.
- **Optional per-file cap.** `--max-file-bytes N` trims huge data files (logs, CSVs) while marking them clearly as `TRUNCATED`. The default is *no limit*, so no source file is ever cut unless you ask for it.
- **AST summary can be switched off** (`--no-ast`) when you only need raw source.
- **A built-in size estimate** (`~tokens`, computed as characters / 4) appears in the summary so you can predict cost before sending anything.

### A real example

A real Python backend project (document-generation service, with its `.git` folder and bundled fonts):

| Metric | Value |
|---|---|
| Entries in the ZIP | 519 (343 files, 176 directories) |
| Uncompressed size | 2,486,997 bytes |
| Binary files (fonts, `.pyc`, Git objects, generated docs) | 227 files, **~2.2 MB, about 89% of all bytes** |
| Text files included in full | 116 files, 281,510 bytes (~69k estimated tokens) |

Roughly nine of every ten bytes in that archive were binary noise. The report keeps the entire readable project and replaces the noise with a one-line fingerprint per file. Running again with `--ignore-common --ignore ".pytest_cache" --ignore "*.egg-info"` removes most of the remaining non-source text as well.

> Token counts are estimates (characters / 4), not tokenizer output. Actual numbers depend on your model.

---

## Accuracy and detail

The goal is that the AI has **no ambiguity** about what is, and is not, in the archive.

**Archive level**: name, absolute path, byte size, SHA256 of the whole ZIP, UTC generation time, entry counts (files / directories / symlinks), total uncompressed size, ZIP comment, tool and schema version, Python version, the exact command line, and all active options.

**Every entry** (manifest, one row each):

```
ID | PID | TYPE | SIZE | CSIZE | METHOD | CRC32 | MODE | FLAGS | MODIFIED | STATUS | SHA256 | PATH
```

- `ID` is the position in this report. `PID` is the first 12 hex chars of `SHA256(path)`, **stable across versions of the archive**, so two reports of two project versions can be compared reliably.
- `MODIFIED` is UTC when the ZIP stores it, otherwise the DOS timestamp is marked `[tz-unknown]` (ZIP does not record a timezone, and `zip2ai` does not invent one).

**Directory tree**: box-drawing tree with IDs, sizes, and status per entry. Directories that exist only implicitly are labeled `(implicit)`. The tree and manifest are cross-checked and the result is printed in the report.

**Text files**: full content, with per-file metadata:

- encoding, MIME guess, line count
- original line endings with counts (`crlf`, `lf`, `cr`), final-newline flag, BOM handling
- number of U+FFFD replacement characters and the first affected line numbers
- `sha256_raw` (original bytes) and `sha256_shown` (the exact displayed text), so the displayed content can be independently re-hashed
- Markdown output uses code fences that are always longer than any backtick run inside the file, so a README containing code blocks cannot break the report structure

**Python files** also get a static summary from `ast.parse`: `syntax_valid`, module docstring, all imports with line numbers, top-level classes (with bases and methods), top-level functions (with signatures and decorators), and whether a `__main__` guard exists. A syntax error is recorded as data and never crashes the run.

**Binary / skipped / failed entries** are listed explicitly in their own section with size, MIME guess, SHA256, and reason. Empty categories say `none`, so the reader never has to guess.

---

## Self-verifying reports

Silent truncation is the worst failure mode for an audit trail, so the report defends against it:

- A **Report Integrity** block at the top states the expected entry and file-section counts.
- **The summary is printed at the start and again at the end**, so totals survive even if the tail is lost.
- Every large section ends with an explicit marker such as `(end of manifest: 519 rows)`.
- The **last line** is a footer carrying the entry count, text-file count, and `body_sha256`.
- `--verify` checks the footer, the body hash, the manifest row count, and the file-section count:

```
$ python zip2ai.py --verify report.md
OK: complete report (519 entries, 116 text files, body_sha256 verified)
```

A cut-off report fails with `footer missing`; an edited one fails with `SHA256 mismatch`. The tool also self-verifies right after writing the report and returns a non-zero exit code on failure, so it is CI-friendly.

The reading guide embedded at the top of every report tells the model to distrust any report whose footer is missing.

---

## Installation

No packages to install. Requirements: **Python 3.9+** (standard library only, no network access).

```bash
git clone https://github.com/<you>/zip2ai.git
cd zip2ai
python zip2ai.py --help
```

---

## Usage

```bash
# Minimal
python zip2ai.py project.zip

# Choose output (.txt switches to plain-text markers instead of Markdown)
python zip2ai.py project.zip -o report.md
python zip2ai.py project.zip -o report.txt

# Cheaper, focused report
python zip2ai.py project.zip --ignore-common --ignore ".pytest_cache" --ignore "*.egg-info" --no-ast

# Cap very large text files
python zip2ai.py project.zip --max-file-bytes 200000 --ignore "*.log" --ignore "data/*"

# Verify a report
python zip2ai.py --verify report.md
```

| Option | Description |
|---|---|
| `zip_path` | Input `.zip` file. |
| `-o`, `--output` | Output file (default `<zipname>_analysis.md`). |
| `--format {auto,md,txt}` | Report style. `auto` uses `txt` for `.txt` outputs, otherwise `md`. |
| `--max-file-bytes N` | Truncate each text file to `N` bytes. Default: unlimited. Truncated files are flagged in four places. |
| `--ignore PATTERN` | `fnmatch` pattern matched against the full path and every path segment. Repeatable. |
| `--ignore-common` | Also skip caches, VCS folders, virtualenvs, build output. |
| `--no-ast` | Disable Python AST summaries. |
| `--verify REPORT` | Verify a generated report and exit. |

Exit codes: `0` success, `1` verification failed, `2` input/usage error.

---

## Report layout

1. How to read this report (rules for the AI: statuses, detection steps, normalization)
2. Report Integrity
3. Archive Overview
4. Summary (start copy)
5. Archive Tree
6. Manifest (all entries)
7. Non-text and skipped entries
8. File contents (every text file in full)
9. Summary (end copy)
10. End-of-report footer with `body_sha256`

### Status values

| Status | Meaning |
|---|---|
| `dir` | Directory entry. |
| `text` | Text file included completely. |
| `text, TRUNCATED` | Text file cut at `--max-file-bytes`. Content is incomplete. |
| `binary/non-text` | Content omitted; size and SHA256 recorded. |
| `ignored` | Excluded by user pattern; content never read, so no hash. |
| `encrypted` | Password-protected ZIP entry; unreadable. |
| `error` | Read failed (corrupt data, unsupported compression, bad CRC); reason recorded. |

### Text vs. binary detection

Applied in order: (1) known binary extension; (2) UTF-32-LE BOM; (3) UTF-16 BOM means text; (4) a NUL byte in the first 8,192 bytes means binary; (5) known text extension or filename means text; (6) otherwise text only if the first 8,192 bytes are valid UTF-8. Text is decoded as UTF-8 with `errors="replace"`.

---

## Limitations

- **ZIP only.** `.tar`, `.7z`, and `.rar` are not supported.
- **Binary content is not shown.** The AI sees existence, size, and hash, not the contents of images, PDFs, Office files, or fonts.
- **Git history is not interpreted.** `.git/` objects are compressed binaries. If history matters, export it as text first (`git log --oneline -n 100 > GIT_LOG.txt`) and include that file in the ZIP.
- **NUL bytes beyond the first 8,192 bytes** of an unknown-extension file are not detected.
- **AST summaries cover top-level definitions** (methods are listed per class); nested functions are not enumerated.
- **The report is built in memory.** For multi-gigabyte archives, use `--ignore` and `--max-file-bytes`.
- **This is not a security scanner or a malware analyzer.** It reads and fingerprints; it does not execute anything from the archive.

---

## Design principles

- **Read-only and offline.** Nothing is extracted, executed, or sent anywhere. Standard library only.
- **No silent behavior.** Anything skipped, cut, replaced, or normalized is written into the report.
- **Deterministic.** The same ZIP, options, and tool version produce the same report, except for `generated_at_utc` (and therefore `body_sha256`).
- **Verifiable.** Every file's displayed text has a hash; the report as a whole has a hash.

---

## License

Choose a license for your repository (for example MIT) and add a `LICENSE` file.
