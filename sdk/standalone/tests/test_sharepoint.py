"""The SharePoint connector against simulated Microsoft replies. No network."""
import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from sentinel_sdk import sharepoint
from sentinel_sdk.preview import main
from sentinel_sdk.sharepoint import GRAPH, ServiceError, SharePointFolder, Unavailable, sign_in

URL = "https://contoso.sharepoint.com/sites/Reports/Shared Documents/Clients"
APP = "00000000-0000-0000-0000-000000000001"
D = "/drives/b!1"


def item(id, name, kind, drive="b!1", **extra):
    return {"id": id, "name": name, kind: {}, "size": 5, "parentReference": {"driveId": drive}, **extra}


def file(name, **extra):
    return item("f", name, "file", **{"@microsoft.graph.downloadUrl": f"https://files.example/{name}", **extra})


class Service:
    def __init__(self):
        self.calls = []
        self.replies = {
            "/sites/contoso.sharepoint.com:/sites/Reports": {"id": "contoso.sharepoint.com,1,2"},
            "/sites/contoso.sharepoint.com,1,2/drives": {
                "value": [{"id": "b!0", "webUrl": "https://contoso.sharepoint.com/sites/Reports/Shared"}],
                "@odata.nextLink": GRAPH + "/next"},
            "/next": {"value": [{"id": "b!1",
                                 "webUrl": "https://contoso.sharepoint.com/sites/Reports/Shared%20Documents"}]},
            f"{D}/root:/Clients": item("root", "Clients", "folder"),
            f"{D}/items/root:/north": item("n", "north", "folder"),
            f"{D}/items/root:/NORTH": item("n", "north", "folder"),
            f"{D}/items/root:/north/june%20%231.txt": file("june #1.txt"),
            f"{D}/items/root:/NORTH/june%20%231.txt": file("june #1.txt"),
            f"{D}/items/root:/loose.txt": file("loose.txt"),
            f"{D}/items/root:/north/big.txt": file("big.txt", size=10**9),
            f"{D}/items/root:/north/linked.txt": file("linked.txt", drive="b!9"),
        }

    def send(self, url, token=None, form=None):
        self.calls.append((url, token))
        if url.startswith("https://files.example/"):
            return b"North Bakery"
        path = url.removeprefix(GRAPH)
        if path not in self.replies:
            raise FileNotFoundError
        return json.dumps(self.replies[path]).encode()


class SharePointTests(unittest.TestCase):
    def setUp(self):
        self.service = Service()

    def folder(self, url=URL):
        return SharePointFolder(url, "secret-token", send=self.service.send)

    def test_reads_a_file_and_its_owner(self):
        folder = self.folder()
        self.assertEqual(folder.read("north/june #1.txt"), ("north", "june #1.txt", b"North Bakery"))
        self.assertEqual(folder.read("NORTH\\june #1.txt")[0], "north", "the stored name, not the typed one")
        self.assertEqual(folder.read("loose.txt")[0], "")
        for url, token in self.service.calls:
            self.assertEqual(token, "secret-token" if url.startswith(GRAPH + "/") else None, url)

    def test_library_page_address(self):
        self.folder("https://contoso.sharepoint.com/sites/Reports/Shared%20Documents/Forms/AllItems.aspx"
                    "?id=%2Fsites%2FReports%2FShared%20Documents%2FClients&viewid=1").read("loose.txt")

    def test_files_that_cannot_be_used(self):
        folder = self.folder()
        for name, status in (("../x", "mismatch"), ("north/../loose.txt", "mismatch"), ("north", "mismatch"),
                             ("", "mismatch"), ("gone.txt", "mismatch"), ("north/linked.txt", "mismatch"),
                             ("a:/content", "mismatch"), ("north/big.txt", "not checked")):
            with self.assertRaises(Unavailable) as caught:
                folder.read(name)
            self.assertEqual(caught.exception.status, status, name)

    def test_bad_addresses_never_reach_the_service(self):
        for url in ("http://contoso.sharepoint.com/a", "https://contoso.sharepoint.com.evil.example/a",
                    "https://evil.example/a.sharepoint.com", "https://u@contoso.sharepoint.com/a",
                    "https://contoso.sharepoint.com/:f:/s/Reports/abc", "https://contoso.sharepoint.com/sites/x/../y",
                    "https://contoso.sharepoint.com/sites/Reports/Shared%20Documents/Forms/AllItems.aspx"):
            with self.assertRaises(ValueError):
                self.folder(url)
        self.assertEqual(self.service.calls, [])
        with self.assertRaises(ServiceError):
            self.folder("https://contoso.sharepoint.com/sites/Reports/Other/Clients")
        self.service.replies["/sites/contoso.sharepoint.com,1,2/drives"]["@odata.nextLink"] = "https://evil.example/"
        with self.assertRaises(ServiceError):
            self.folder()

    def run_preview(self, folder, *options):
        (folder / "clients.csv").write_text("client,kind,value\nnorth,name,North Bakery\nnorth,email,a@north.example\n")
        (folder / "jobs.csv").write_text("job,client,to,file\nj,north,a@north.example,north/june #1.txt\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(["preview", "--jobs", str(folder / "jobs.csv"), "--clients", str(folder / "clients.csv"),
                         "--documents", URL, "--out", str(folder / "r.csv"), *options])
        return code, err.getvalue()

    def test_preview_command(self):
        with tempfile.TemporaryDirectory() as tmp, patch("sentinel_sdk.preview.sign_in", return_value="secret-token"):
            with patch.object(SharePointFolder.__init__, "__kwdefaults__", {"send": self.service.send}):
                self.assertEqual(self.run_preview(Path(tmp), "--app-id", APP), (0, ""))
            (Path(tmp) / "r.csv").unlink()

            def expired(*_):
                raise ServiceError("the sign-in expired")
            with patch.object(SharePointFolder, "read", expired), \
                    patch.object(SharePointFolder.__init__, "__kwdefaults__", {"send": self.service.send}):
                code, err = self.run_preview(Path(tmp), "--app-id", APP)
            self.assertEqual(code, 2)
            self.assertIn("expired", err)
            self.assertFalse((Path(tmp) / "r.csv").exists(), "no partial report")

    def test_sign_in(self):
        asked, posted = {}, {}

        def browser(url):
            asked.update({k: v[0] for k, v in parse_qs(urlsplit(url).query).items()})
            back = asked["redirect_uri"].replace("localhost", "127.0.0.1")

            def visit():
                for query in ("/favicon.ico", "/?code=forged&state=wrong", f"/?code=real&state={asked['state']}"):
                    with contextlib.suppress(urllib.error.HTTPError):
                        urllib.request.urlopen(back + query, timeout=10).close()
            threading.Thread(target=visit).start()

        def send(url, token=None, form=None):
            posted.update(form, url=url)
            return b'{"access_token": "t"}'

        with patch.object(sharepoint.webbrowser, "open", browser), patch.object(sharepoint, "_send", send), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sign_in(APP, "contoso.com", wait=20), "t")
        self.assertEqual(posted["code"], "real")
        self.assertEqual(posted["url"], "https://login.microsoftonline.com/contoso.com/oauth2/v2.0/token")
        self.assertEqual(asked["scope"], "https://graph.microsoft.com/Sites.Read.All")
        self.assertNotIn(posted["code_verifier"], str(asked))
        for bad in (("x", "contoso.com"), (APP, "a/b")):
            with self.assertRaises(ValueError):
                sign_in(*bad)

    def test_transport(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                code = {"/busy": 429 if seen.count("/busy") < 2 else 200, "/away": 302, "/none": 404,
                        "/no": 403, "/late": 401}.get(self.path, 200)
                self.send_response(code)
                self.send_header("Retry-After", "0")
                self.send_header("Location", "/stolen")
                self.send_header("Content-Length", "9" if self.path == "/cut" else "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_port}"
            self.assertEqual(sharepoint._send(base + "/busy", "t"), b"ok")
            with self.assertRaises(FileNotFoundError):
                sharepoint._send(base + "/none", "t")
            for path in ("/away", "/no", "/late", "/cut"):
                with self.assertRaises(ServiceError):
                    sharepoint._send(base + path, "t")
            self.assertNotIn("/stolen", seen, "a token must not follow a redirect")
            server.shutdown()
        with self.assertRaises(ServiceError):
            sharepoint._send(base + "/busy", "t")


if __name__ == "__main__":
    unittest.main()
