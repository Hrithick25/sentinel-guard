"""Read-only access to one SharePoint or OneDrive for Business folder, for the preview.

The person signs in with their own browser and sees only files they could already open.
The token stays in memory. The only permission requested is Sites.Read.All, which cannot
change, share or send anything.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from .content import MAX_FILE

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
SCOPE = "https://graph.microsoft.com/Sites.Read.All"


class Unavailable(Exception):
    """One document cannot be used. status and text go into the report."""

    def __init__(self, status: str, text: str) -> None:
        self.status, self.text = status, text
        super().__init__(text)


class ServiceError(OSError):
    """The service could not be used at all, so no report should be written."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # would forward the token to another host
        return None


def _send(url: str, token: str | None = None, form: dict[str, str] | None = None) -> bytes:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = urlencode(form).encode() if form else None
    opener = urllib.request.build_opener(*([_NoRedirect()] if token or form else []))
    for attempt in range(5):
        try:
            with opener.open(urllib.request.Request(url, data, headers), timeout=60) as response:
                body = response.read(MAX_FILE + 1)
                size = response.headers.get("Content-Length", "")
                if size.isdigit() and len(body) < min(int(size), MAX_FILE + 1):
                    raise ConnectionError  # a cut-off file could hide another client's name
                return body
        except urllib.error.HTTPError as error:
            with error:
                if error.code == 404:
                    raise FileNotFoundError from None
                if error.code in (429, 503) and attempt < 4:
                    wait = error.headers.get("Retry-After", "")
                    time.sleep(min(int(wait) if wait.isdigit() else 2 ** attempt, 60))
                    continue
                if form:
                    raise ServiceError("Microsoft refused the sign-in: " + _reason(error.read(65536))) from None
            hint = {401: "the sign-in expired; run the command again",
                    403: "your account or the app is not allowed to read this"}
            raise ServiceError(f"Microsoft 365: {hint.get(error.code, f'error {error.code}')}") from None
        except (OSError, http.client.HTTPException) as error:
            raise ServiceError(f"could not reach Microsoft 365 ({type(error).__name__})") from None
    raise AssertionError("unreachable")


def _reason(body: bytes) -> str:
    try:
        return str(json.loads(body)["error_description"]).splitlines()[0][:300]
    except (ValueError, KeyError, TypeError, IndexError):
        return "no reason given"


def sign_in(app_id: str, tenant: str = "organizations", *, wait: int = 300) -> str:
    """Browser sign-in (authorization code with PKCE). Returns a token for about an hour."""
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", app_id) or not re.fullmatch(r"[A-Za-z0-9.-]{1,100}", tenant):
        raise ValueError("expected an application ID and a tenant ID or domain")
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    answer: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self) -> None:
            url = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            mine = url.path == "/" and hmac.compare_digest(query.get("state", "").encode(), state.encode())
            if mine:
                answer.update(query)
            self.send_response(200 if mine else 404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"You can close this tab and return to the terminal." if mine else b"Not found")

        def log_message(self, *args) -> None:  # the request line holds the one-time code
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        redirect = f"http://localhost:{server.server_port}"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        url = f"{LOGIN}/{tenant}/oauth2/v2.0/authorize?" + urlencode({
            "client_id": app_id, "response_type": "code", "redirect_uri": redirect, "scope": SCOPE,
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
            "prompt": "select_account"})
        print(f"Sign in to Microsoft in your browser. If it did not open, visit:\n{url}", file=sys.stderr)
        webbrowser.open(url)
        server.timeout = 1
        deadline = time.monotonic() + wait
        while not answer:
            if time.monotonic() > deadline:
                raise ServiceError("nobody signed in within the time limit")
            server.handle_request()
    if "code" not in answer:
        raise ServiceError("Microsoft refused the sign-in: "
                           + (answer.get("error_description") or answer.get("error", "")).split("\n")[0][:300])
    reply = json.loads(_send(f"{LOGIN}/{tenant}/oauth2/v2.0/token", form={
        "client_id": app_id, "grant_type": "authorization_code", "code": answer["code"],
        "redirect_uri": redirect, "code_verifier": verifier, "scope": SCOPE}))
    return reply["access_token"]


def _locate(url: str) -> tuple[str, str, str]:
    """Host, site path and full server path from a folder address copied from the browser."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if (parts.scheme != "https" or parts.username or parts.port
            or not re.fullmatch(r"[a-z0-9-]+\.sharepoint\.com", host)):
        raise ValueError("expected a folder address starting with https://<company>.sharepoint.com/")
    path = unquote(parts.path)
    if path.startswith("/:"):
        raise ValueError("this is a sharing link; open the folder and copy the address from the browser bar")
    if path.lower().endswith(".aspx"):  # the library page keeps the open folder in ?id=
        path = parse_qs(parts.query).get("id", [""])[0]
        if not path:
            raise ValueError("open the folder itself, then copy its address from the browser bar")
    path = "/" + "/".join(_segments(path))
    site = re.match(r"/(?:sites|teams|personal)/[^/]+", path, re.IGNORECASE)
    return host, site.group() if site else "", path


def _segments(path: str) -> list[str]:
    segments = [s for s in path.replace("\\", "/").split("/") if s]
    if any(s in (".", "..") or ":" in s for s in segments):
        raise ValueError("unexpected folder or file name")
    return segments


def _join(segments: list[str]) -> str:
    return "/".join(quote(s, safe="") for s in segments)


class SharePointFolder:
    """A documents folder whose subfolders are client IDs. The subfolder is the owner."""

    def __init__(self, url: str, token: str, *, send: Callable[..., bytes] = _send) -> None:
        self._token, self._send = token, send
        host, site, path = _locate(url)
        try:
            site_id = self._get(f"/sites/{host}:{quote(site)}" if site else f"/sites/{host}")["id"]
            page = self._get(f"/sites/{quote(site_id, safe=',')}/drives")
            drives = page["value"]
            while next_page := page.get("@odata.nextLink"):
                if not next_page.startswith(GRAPH + "/"):
                    raise ServiceError("Microsoft 365: unexpected reply")
                page = self._get(next_page[len(GRAPH):])
                drives += page["value"]
            # The library whose address is the longest prefix of the folder's.
            best = max(((d["id"], library) for d in drives
                        if (path + "/").lower().startswith((library := unquote(urlsplit(d["webUrl"]).path).rstrip("/"))
                                                           .lower() + "/")),
                       key=lambda d: len(d[1]), default=None)
            if best is None:
                raise FileNotFoundError
            self._drive = "/drives/" + quote(best[0], safe="!")
            self._drive_id = best[0]
            inside = _segments(path[len(best[1]):])
            folder = self._get(f"{self._drive}/root" + (f":/{_join(inside)}" if inside else ""))
        except FileNotFoundError:
            raise ServiceError("that SharePoint folder was not found, or you cannot open it") from None
        if "folder" not in folder:
            raise ServiceError("that SharePoint address is not a folder")
        self._folder = f"{self._drive}/items/{quote(folder['id'], safe='!')}"
        self._owners: dict[str, str] = {}

    def _get(self, path: str) -> dict:
        return json.loads(self._send(GRAPH + path, self._token))

    def read(self, file: str) -> tuple[str, str, bytes]:
        """Owner folder, file name and bytes."""
        try:
            segments = _segments(file)
        except ValueError:
            raise Unavailable("mismatch", "The file is outside the documents folder.") from None
        try:
            if not segments:
                raise FileNotFoundError
            item = self._get(f"{self._folder}:/{_join(segments)}")
            if "file" not in item:
                raise FileNotFoundError
            if item.get("parentReference", {}).get("driveId") != self._drive_id:
                raise Unavailable("mismatch", "The file is outside the documents folder.")
            owner = ""
            if len(segments) > 1:
                key = segments[0].lower()
                if key not in self._owners:  # SharePoint ignores case; report the real name
                    self._owners[key] = self._get(f"{self._folder}:/{_join(segments[:1])}")["name"]
                owner = self._owners[key]
            if item.get("size", 0) > MAX_FILE:
                raise Unavailable("not checked", "The file is larger than 50 MB.")
            download = item.get("@microsoft.graph.downloadUrl", "")
            if not download.startswith("https://"):
                raise ServiceError("Microsoft 365: no download address for a file")
            # Already authorised by its address; the token must not go to that host.
            return owner, item["name"], self._send(download)
        except FileNotFoundError:
            raise Unavailable("mismatch", "The file could not be opened.") from None
