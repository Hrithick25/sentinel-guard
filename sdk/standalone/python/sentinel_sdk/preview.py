"""sentinel-release preview: compare a batch of planned sends with your own records.

Reads files, writes one report and sends nothing. With a local folder it needs no
credentials or network. A SharePoint folder is read with your own sign-in.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import Protocol

from .content import MAX_FILE, Client, extract, load_clients, mentions, other_clients, read_table
from .sharepoint import SharePointFolder, Unavailable, sign_in

#: Worst first. A job takes the worst status of its notes.
STATUSES = ("mismatch", "review", "not checked", "ok")


@dataclass
class Row:
    job: str
    client: str
    to: str
    file: str
    sha256: str = ""
    notes: list[tuple[str, str]] = field(default_factory=list)

    @property
    def status(self) -> str:
        return min((s for s, _ in self.notes), key=STATUSES.index, default="ok")


class Documents(Protocol):
    def read(self, file: str) -> tuple[str, str, bytes]:
        """Owner folder ("" if none), file name and bytes, or raise Unavailable."""


class LocalFolder:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve(strict=True)

    def read(self, file: str) -> tuple[str, str, bytes]:
        try:
            path = (self._root / file).resolve(strict=True)
            if not file or not path.is_file():
                raise FileNotFoundError
            if not path.is_relative_to(self._root):
                raise Unavailable("mismatch", "The file is outside the documents folder.")
            if path.stat().st_size > MAX_FILE:
                raise Unavailable("not checked", "The file is larger than 50 MB.")
            owner = path.relative_to(self._root).parts[0] if path.parent != self._root else ""
            return owner, path.name, path.read_bytes()
        except (OSError, ValueError):
            raise Unavailable("mismatch", "The file could not be opened.") from None


def check(jobs: list[dict[str, str]], clients: dict[str, Client], documents: Documents) -> list[Row]:
    """documents holds one folder per client ID. The folder says who owns the file."""
    by_email: dict[str, set[str]] = {}
    for c in clients.values():
        for address in c.emails:
            by_email.setdefault(address, set()).add(c.id)
    repeats = Counter(j["job"] for j in jobs)
    rows = [Row(j["job"], j["client"], j["to"], j["file"]) for j in jobs]
    used_by: dict[str, set[str]] = {}
    for row in rows:
        def note(status: str, text: str) -> None:
            row.notes.append((status, text))

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", row.job):
            note("mismatch", "The job ID must be letters, digits, _ or -.")
        elif repeats[row.job] > 1:
            note("mismatch", "This job ID appears more than once.")
        known = row.client in clients
        if not known:
            note("mismatch", "The client is not in the client list.")
        owners = by_email.get(row.to.lower(), set())
        if known and row.client not in owners:
            note("mismatch", f"The recipient belongs to {', '.join(sorted(owners))}." if owners
                 else "The recipient is not listed for this client.")
        try:
            folder, name, content = documents.read(row.file)
        except Unavailable as problem:
            note(problem.status, problem.text)
            continue
        # Bind later approvals to these exact bytes.
        row.sha256 = hashlib.sha256(content).hexdigest()
        if folder not in clients:
            note("review", "The file is not in a client's folder, so its owner is unknown.")
        elif folder != row.client:
            note("mismatch", f"The file is stored under {folder}.")
        if folder == row.client or folder not in clients:
            # A job already caught using another's file must not cast doubt on that one.
            used_by.setdefault(row.sha256, set()).add(row.client)
        found = extract(content, name)
        if known:
            for other, kinds in other_clients(found.text, row.client, clients).items():
                note("review", f"The file mentions {other} ({', '.join(kinds)}).")
        if found.problem:
            note("not checked", f"File contents not fully checked: {found.problem}.")
        else:
            if known and not mentions(found.text, clients[row.client]):
                note("ok", "The file never mentions its own client.")
            if found.has_images:
                note("ok", "Text inside images was not read.")
    for row in rows:
        users = used_by.get(row.sha256, set())
        if row.client in users and len(users) > 1:
            row.notes.append(("review", "The same file is planned for more than one client."))
    return rows


def to_csv(rows: list[Row]) -> str:
    # A leading quote stops a spreadsheet from running a cell as a formula.
    def safe(value: str) -> str:
        return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value

    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("status", "job", "client", "to", "file", "notes", "sha256"))
    for r in rows:
        writer.writerow([safe(v) for v in (r.status, r.job, r.client, r.to, r.file,
                                           " ".join(t for _, t in r.notes), r.sha256)])
    return out.getvalue()


def to_html(rows: list[Row]) -> str:
    counts = Counter(r.status for r in rows)
    summary = "".join(f'<li><b>{counts[s]}</b> {s}</li>' for s in STATUSES)
    body = "".join(
        f'<tr class="{r.status.replace(" ", "-")}"><td>{r.status}</td>'
        + "".join(f"<td>{escape(v)}</td>" for v in (r.job, r.client, r.to, r.file))
        + "<td>" + "<br>".join(escape(t) for _, t in r.notes) + "</td></tr>\n"
        for r in sorted(rows, key=lambda r: STATUSES.index(r.status)))
    return f"""<!DOCTYPE html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Release preview</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 72rem; padding: 0 1rem; color: #1c2024; background: #fff }}
ul {{ display: flex; flex-wrap: wrap; gap: .5rem 2rem; list-style: none; padding: 0 }}
div {{ overflow-x: auto }}
table {{ border-collapse: collapse; width: 100% }}
th, td {{ text-align: left; vertical-align: top; padding: .5rem .75rem; border-bottom: 1px solid #d9dde1; overflow-wrap: break-word }}
td:first-child {{ font-weight: 600; white-space: nowrap }}
td:last-child {{ min-width: 18rem }}
.mismatch td:first-child {{ color: #b3261e }} .review td:first-child {{ color: #8a5300 }}
.not-checked td:first-child {{ color: #5b4b9a }} .ok td:first-child {{ color: #1b6e3c }}
</style>
<h1>Release preview</h1>
<p>{len(rows)} planned sends compared with the client list and documents folder. Nothing was sent.</p>
<ul>{summary}</ul>
<div><table><thead><tr><th>Status<th>Job<th>Client<th>Recipient<th>File<th>Why</tr></thead>
<tbody>{body}</tbody></table></div>
<p>"ok" means no problem was found in the records or the text that could be read. It is not an approval to send.</p>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel-release", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("preview", help="write a mismatch report; sends nothing")
    p.add_argument("--jobs", type=Path, required=True, help="CSV: job, client, to, file")
    p.add_argument("--clients", type=Path, required=True, help="CSV: client, kind, value")
    p.add_argument("--documents", required=True,
                   help="folder with one subfolder per client ID, or its https://<company>.sharepoint.com address")
    p.add_argument("--app-id", default=os.environ.get("SENTINEL_MS_APP_ID"),
                   help="SharePoint only: your app registration's ID (or SENTINEL_MS_APP_ID)")
    p.add_argument("--tenant", default=os.environ.get("SENTINEL_MS_TENANT", "organizations"),
                   help="SharePoint only: your Microsoft 365 tenant ID or domain (or SENTINEL_MS_TENANT)")
    p.add_argument("--out", type=Path, required=True, help="report to write, .html or .csv")
    args = parser.parse_args(argv)
    if args.out.suffix.lower() not in (".html", ".csv"):
        parser.error("--out must end in .html or .csv")
    online = args.documents.lower().startswith(("https://", "http://"))
    if online and not args.app_id:
        parser.error("a SharePoint folder needs --app-id")
    try:
        jobs = [row for _, row in read_table(args.jobs, ("job", "client", "to", "file"))]
        if not jobs:
            raise ValueError(f"{args.jobs}: no jobs")
        clients = load_clients(args.clients)  # before asking anyone to sign in
        documents = (SharePointFolder(args.documents, sign_in(args.app_id, args.tenant)) if online
                     else LocalFolder(Path(args.documents)))
        rows = check(jobs, clients, documents)
        text = to_csv(rows) if args.out.suffix.lower() == ".csv" else to_html(rows)
        # The BOM lets Excel read accented names in a CSV.
        args.out.write_text(text, encoding="utf-8-sig" if args.out.suffix.lower() == ".csv" else "utf-8", newline="")
    except (OSError, ValueError, csv.Error) as error:
        print(f"sentinel-release: {error}", file=sys.stderr)
        return 2
    counts = Counter(r.status for r in rows)
    print(f"{len(rows)} jobs: " + ", ".join(f"{counts[s]} {s}" for s in STATUSES))
    print(f"Report: {args.out}. Nothing was sent.")
    return 0 if counts["ok"] == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
