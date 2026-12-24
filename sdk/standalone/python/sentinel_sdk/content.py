"""Does a document mention a client it does not belong to? Local, no network or model.

A match is a reason for a person to look, not proof. No match is not proof either: text
inside images is not read, and a client is only found by the identifiers you list.
"""

from __future__ import annotations

import csv
import io
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree

MAX_FILE = 50 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024
_KINDS = {"name": 3, "domain": 4, "account": 4, "email": 6}  # kind: fewest letters and digits
_SEP = r"[\s\-./]*"


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    # Drop invisible characters such as soft hyphens and zero-width spaces.
    return "".join(c for c in text if unicodedata.category(c) != "Cf").casefold()


def _words(text: str) -> str:
    return re.sub(r"[\W_]+", " ", text).strip()


def _squeeze(text: str) -> str:
    return re.sub(r"[\s\-./]+", "", text)


@dataclass(frozen=True, slots=True)
class _Term:
    kind: str
    value: str
    pattern: re.Pattern = field(repr=False)

    @classmethod
    def build(cls, kind: str, raw: str) -> _Term:
        value = _normalize(raw).strip()
        if kind == "name":
            value = _words(value)
            body = r"[\W_]+".join(map(re.escape, value.split()))
        elif kind == "account":
            value = re.sub(r"[\W_]+", "", value)
            body = _SEP.join(map(re.escape, value))
        else:
            value = value.lstrip("@")
            body = re.escape(value)
        if sum(c.isalnum() for c in value) < _KINDS[kind]:
            raise ValueError(f"{kind} is too short to search for reliably")
        # Scripts written without spaces have no word edges to test.
        before = "" if unicodedata.category(value[0]) == "Lo" else r"(?<![^\W_])"
        after = "" if unicodedata.category(value[-1]) == "Lo" else r"(?![^\W_])"
        if kind in ("domain", "email"):
            before, after = r"(?<![\w-])", r"(?![\w-]|\.\w)"
            if kind == "email":
                before = r"(?<![\w.+%-])"
        return cls(kind, value, re.compile(before + body + after))


@dataclass(frozen=True, slots=True)
class Client:
    id: str
    emails: frozenset[str] = field(repr=False)
    terms: tuple[_Term, ...] = field(repr=False)


def load_clients(path: str | Path) -> dict[str, Client]:
    """CSV with columns client, kind, value. One row per identifier; a kind can repeat.

    kind is name, email, domain or account. Every client needs a name, because a client
    without one could be mentioned in the wrong document and go unnoticed. List each
    form a document may use, such as "North Ltd" and "North Limited".
    """
    found: dict[str, tuple[set[str], list[_Term]]] = {}
    for line, row in read_table(path, ("client", "kind", "value")):
        client, kind, value = row["client"], row["kind"].lower(), row["value"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", client):
            raise ValueError(f"{path}, line {line}: client must be letters, digits, _ or -")
        if kind not in _KINDS:
            raise ValueError(f"{path}, line {line}: kind must be one of {', '.join(_KINDS)}")
        try:
            term = _Term.build(kind, value)
        except ValueError as error:
            raise ValueError(f"{path}, line {line}: {error}") from None
        emails, terms = found.setdefault(client, (set(), []))
        terms.append(term)
        if kind == "email":
            emails.add(value.lower())
    for client, (_, terms) in found.items():
        if not any(t.kind == "name" for t in terms):
            raise ValueError(f"{path}: client {client} has no name to search for")
    if not found:
        raise ValueError(f"{path}: no clients")
    return {c: Client(c, frozenset(e), tuple(t)) for c, (e, t) in found.items()}


def read_table(path: str | Path, columns: tuple[str, ...]) -> list[tuple[int, dict[str, str]]]:
    with open(path, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        names = [(n or "").strip().lower() for n in reader.fieldnames or []]
        missing = [c for c in columns if c not in names]
        if missing or len(set(names)) != len(names):
            raise ValueError(f"{path}: expected the columns {', '.join(columns)}, once each")
        reader.fieldnames = names
        rows = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path}, line {reader.line_num}: wrong number of columns")
            row = {k: v.strip() for k, v in row.items()}
            if any(row.values()):
                rows.append((reader.line_num, row))
        return rows


def other_clients(text: str, client: str, clients: dict[str, Client]) -> dict[str, tuple[str, ...]]:
    """Other clients the text mentions, each with the kinds of identifier found."""
    own = clients[client].terms
    text = _normalize(text)
    # Cheap substring tests first; the exact patterns run only on a likely hit.
    words, squeezed = _words(text), _squeeze(text)
    own_values = {(t.kind, t.value) for t in own}
    own_spans: list[tuple[int, int]] | None = None
    hits: dict[str, tuple[str, ...]] = {}
    for other in clients.values():
        if other.id == client:
            continue
        kinds = set()
        for term in other.terms:
            where = {"name": words, "account": squeezed}.get(term.kind, text)
            if (term.kind, term.value) in own_values or term.value not in where:
                continue
            if own_spans is None:
                own_spans = [m.span() for t in own for m in t.pattern.finditer(text)]
            # "North" inside the owner's own "North Star Ltd" is not another client.
            if any(not any(a <= m.start() and m.end() <= b for a, b in own_spans)
                   for m in term.pattern.finditer(text)):
                kinds.add(term.kind)
        if kinds:
            hits[other.id] = tuple(sorted(kinds))
    return hits


def mentions(text: str, client: Client) -> bool:
    text = _normalize(text)
    return any(t.pattern.search(text) for t in client.terms)


@dataclass(frozen=True, slots=True)
class Extracted:
    text: str = field(repr=False)
    #: Why the text is incomplete. None means all text was read. Never treat a document
    #: with a problem as checked, even though the partial text is still worth searching.
    problem: str | None = None
    has_images: bool = False


def extract(content: bytes, filename: str) -> Extracted:
    kind = Path(filename).suffix.lower()
    if len(content) > MAX_FILE:
        return Extracted("", "larger than 50 MB")
    try:
        if kind in (".csv", ".txt"):
            result = _plain(content)
        elif kind == ".docx":
            result = _docx(content)
        elif kind == ".pdf":
            result = _pdf(content)
        else:
            return Extracted("", f"{kind or 'this'} files are not supported")
    except Exception as error:  # a parser failure on any file means "not checked"
        return Extracted("", f"could not be read ({type(error).__name__})")
    if result.problem is None and not result.text.strip():
        return Extracted("", "no text found", result.has_images)
    # A PDF font without a character map yields symbols instead of the visible letters.
    odd = sum(c == "\ufffd" or unicodedata.category(c) in ("Co", "Cc", "Cn") and not c.isspace()
              for c in result.text)
    if result.problem is None and odd * 50 > len(result.text):
        return Extracted(result.text, "its letters could not be decoded", result.has_images)
    return result


def _plain(content: bytes) -> Extracted:
    utf16 = content.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        text = content.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError:
        return Extracted("", "unknown text encoding; save it as UTF-8")
    return Extracted("", "binary data") if "\0" in text else Extracted(text)


_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _docx(content: bytes) -> Extracted:
    out: list[str] = []
    problem, images = None, False
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        parts = [i for i in archive.infolist() if not i.is_dir()]
        if "word/document.xml" not in {i.filename for i in parts}:
            return Extracted("", "not a Word document")
        if sum(i.file_size for i in parts) > MAX_UNPACKED:
            return Extracted("", "too large when unpacked")
        for part in parts:
            name = part.filename.lower()
            if name.startswith("word/media/") or name.startswith("docprops/thumbnail"):
                images = True
            elif name.endswith((".xml", ".rels")):
                data = archive.read(part)
                if b"<!DOCTYPE" in data or b"<!ENTITY" in data or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                    return Extracted("", "unusual XML")
                out.append(_xml_text(ElementTree.fromstring(data)))
            elif not name.endswith((".odttf", ".ttf")):
                problem = "contains an embedded file"
    return Extracted("\n".join(out), problem, images)


def _xml_text(root: ElementTree.Element) -> str:
    """Word splits one word across runs, so runs join without a gap and paragraphs with one."""
    out: list[str] = []

    def walk(node: ElementTree.Element) -> None:
        tag = node.tag
        if tag in (_W + "tab", _W + "br", _W + "cr"):
            out.append(" ")
        elif tag == _W + "noBreakHyphen":
            out.append("-")
        out.append(node.text or "")
        # Link targets, alternative text and field values live in attributes.
        for key, value in node.attrib.items():
            if key.rsplit("}")[-1] in ("Target", "descr", "title", "instr"):
                extra.append(value)
        for child in node:
            walk(child)
            out.append(child.tail or "")
        if not tag.startswith(_W) or tag == _W + "p":
            out.append("\n")

    extra: list[str] = []
    walk(root)
    return "".join(out) + "\n" + "\n".join(extra)


def _pdf(content: bytes) -> Extracted:
    try:
        from pypdf import PdfReader
    except ImportError:
        return Extracted("", "PDF support is not installed: pip install \"sentinel-action-sdk[pdf]\"")
    reader = PdfReader(io.BytesIO(content), strict=False)
    if reader.is_encrypted:
        return Extracted("", "password protected")
    out = [str(v) for v in (reader.metadata or {}).values()]
    empty, images = [], False
    for number, page in enumerate(reader.pages, 1):
        text = page.extract_text() or ""
        if not text.strip():
            empty.append(number)
        out.append(text)
        resources = page.get("/Resources")
        objects = resources.get_object().get("/XObject") if resources else None
        images |= any(o.get_object().get("/Subtype") == "/Image"
                      for o in (objects.get_object().values() if objects else ()))
        for note in page.get("/Annots") or ():
            note = note.get_object()
            action = note.get("/A")
            out += [str(v) for v in (note.get("/Contents"), note.get("/V"),
                                     action and action.get_object().get("/URI")) if v]
    problem = None
    if empty:
        problem = f"no readable text on page {empty[0]}" + (f" and {len(empty) - 1} more" if empty[1:] else "")
    elif reader.attachments:
        problem = "contains an embedded file"
    return Extracted("\n".join(out), problem, images)
