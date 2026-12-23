import csv
import io
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path

from sentinel_sdk import extract, load_clients, other_clients
from sentinel_sdk.preview import main

CLIENTS = """client,kind,value
north,name,North Star Ltd
north,email,anna@northstar.example
north,email,shared@agency.example
north,account,1002-7781
south,name,South & Sons
south,email,ravi@south.example
south,email,shared@agency.example
south,domain,south.example
south,account,1002-9934
star,name,North
kyoto,name,京都商店
"""
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def docx(body: str, **parts: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f'<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>')
        for name, data in parts.items():
            z.writestr(name.replace("__", "/").replace("_dot_", "."), data)
    return out.getvalue()


def pdf(*pages: str, extra: str = "") -> bytes:
    """A minimal PDF. An empty page string stands for a scanned page."""
    n = len(pages)
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(n))
    objects = [f"<< /Type /Catalog /Pages 2 0 R {extra} >>", f"<< /Type /Pages /Kids [{kids}] /Count {n} >>",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, text in enumerate(pages):
        stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET" if text else ""
        objects.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                       f"/Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>")
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    out, offsets = b"%PDF-1.4\n", []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{body}\nendobj\n".encode()
    start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010} 00000 n \n".encode() for o in offsets)
    return out + f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()


class PreviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.docs = self.dir / "docs"
        self.docs.mkdir()
        (self.dir / "clients.csv").write_text(CLIENTS, encoding="utf-8")
        self.clients = load_clients(self.dir / "clients.csv")

    def put(self, name, content):
        path = self.docs / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def run_cli(self, jobs, out="report.csv", header="job,client,to,file\n"):
        (self.dir / "jobs.csv").write_text(header + jobs, encoding="utf-8")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            code = main(["preview", "--jobs", str(self.dir / "jobs.csv"), "--clients", str(self.dir / "clients.csv"),
                         "--documents", str(self.docs), "--out", str(self.dir / out)])
        self.err = err.getvalue()
        return code

    def rows(self):
        with open(self.dir / "report.csv", encoding="utf-8-sig", newline="") as f:
            return {r["job"]: r for r in csv.DictReader(f)}

    def test_finds_other_clients_but_not_the_owner(self):
        def found(text, client="north"):
            return other_clients(text, client, self.clients)

        for text in ("Prepared for SOUTH &\n  SONS", "south-sons", "So\u00aduth & Sons",
                     "\uff33outh & Sons"):
            self.assertEqual(found(text), {"south": ("name",)}, text)
        self.assertEqual(found("Account 1002 9934."), {"south": ("account",)})
        self.assertEqual(found("Acct 1.0.0.2-9934"), {"south": ("account",)})
        self.assertEqual(found("see mail.south.example"), {"south": ("domain",)})
        self.assertEqual(found("ravi@south.example"), {"south": ("domain", "email")})
        self.assertEqual(found("本件は京都商店向けです"), {"kyoto": ("name",)})
        # Not matches: longer numbers and words, shared contacts, the owner's longer name.
        for text in ("Invoice 91002-99341", "Southern & Sonship", "shared@agency.example",
                     "North Star Ltd report", "notsouth.example", "south.example.org"):
            self.assertEqual(found(text), {}, text)
        # A bare "North" is the other client even beside the owner's name, and vice versa.
        self.assertEqual(found("North Star Ltd and North"), {"star": ("name",)})
        self.assertEqual(found("North Star Ltd", "star"), {"north": ("name",)})

    def test_word_files(self):
        def names(data):
            result = extract(data, "a.docx")
            return result.problem, other_clients(result.text, "north", self.clients)

        split = "<w:p><w:r><w:t>So</w:t></w:r><w:r><w:t>uth &amp; Sons</w:t></w:r></w:p>"
        self.assertEqual(names(docx(split)), (None, {"south": ("name",)}))
        self.assertEqual(names(docx("<w:p><w:r><w:t>Report</w:t></w:r></w:p>",
                                    word__footer1_dot_xml=f'<w:ftr xmlns:w="{W}"><w:p><w:r><w:t>South &amp; Sons'
                                                          "</w:t></w:r></w:p></w:ftr>".encode())),
                         (None, {"south": ("name",)}))
        problem, hits = names(docx(split, word__embeddings__a_dot_xlsx=b"x"))
        self.assertIn("embedded", problem)
        self.assertTrue(hits, "partial text is still searched")
        self.assertIn("unusual XML", names(docx("", word__a_dot_xml=b'<!DOCTYPE a [<!ENTITY b "c">]><a/>'))[0])
        self.assertTrue(extract(b"PK\x03\x04broken", "a.docx").problem)

    @unittest.skipUnless(find_spec("pypdf"), "needs the pdf extra")
    def test_pdf_files(self):
        good = extract(pdf("Report for South & Sons"), "a.pdf")
        self.assertIsNone(good.problem)
        self.assertEqual(other_clients(good.text, "north", self.clients), {"south": ("name",)})
        self.assertIn("page 2", extract(pdf("Report", ""), "a.pdf").problem)
        self.assertTrue(extract(pdf(""), "a.pdf").problem)
        self.assertTrue(extract(b"%PDF-1.4 broken", "a.pdf").problem)

    def test_unreadable_is_never_ok(self):
        for name, data in (("a.png", b"x"), ("a.csv", b"caf\xe9"), ("a.txt", b"a\0b"), ("a.txt", b"  "),
                           ("a", b"x"), ("a.txt", "\ue001\ue002 \ue003".encode())):
            self.assertTrue(extract(data, name).problem, name)
        self.assertIsNone(extract("Zürich".encode("utf-16"), "a.csv").problem)
        self.put("north/a.png", b"x")
        self.assertEqual(self.run_cli("j,north,anna@northstar.example,north/a.png\n"), 1)
        self.assertEqual(self.rows()["j"]["status"], "not checked")

    def test_records_must_agree(self):
        self.put("north/a.txt", "North Star Ltd")
        self.put("south/b.txt", "South & Sons")
        self.put("loose.txt", "North Star Ltd summary")
        (self.dir / "secret.txt").write_text("outside")
        ok = "anna@northstar.example"
        self.assertEqual(self.run_cli(f"good,north,{ok.upper()},north/a.txt\n"), 0, self.err)
        self.assertEqual(self.run_cli(
            f"""person,north,ravi@south.example,north/a.txt
unlisted,north,new@northstar.example,north/a.txt
folder,north,{ok},south/b.txt
outside,north,{ok},../secret.txt
missing,north,{ok},north/none.txt
blank,north,{ok},
twice,north,{ok},north/a.txt
twice,north,{ok},north/a.txt
nobody,west,{ok},north/a.txt
loose,north,{ok},loose.txt
"""), 1)
        rows = self.rows()
        for job in ("person", "unlisted", "folder", "outside", "missing", "blank", "twice", "nobody"):
            self.assertEqual(rows[job]["status"], "mismatch", job)
        self.assertIn("belongs to south", rows["person"]["notes"])
        self.assertEqual(rows["outside"]["sha256"], "")
        self.assertEqual(rows["loose"]["status"], "review")

    def test_same_file_for_two_clients(self):
        for client in ("north", "south"):
            self.put(f"{client}/terms.txt", "General terms")
        self.run_cli("a,north,anna@northstar.example,north/terms.txt\nb,south,ravi@south.example,south/terms.txt\n")
        self.assertEqual({r["status"] for r in self.rows().values()}, {"review"})

    def test_reports_are_safe_to_open(self):
        jobs = '=1+1,north,"<script>x</script>",north/a.txt\n'
        self.assertEqual(self.run_cli(jobs), 1)
        self.assertIn("'=1+1", self.rows())
        self.assertEqual(self.run_cli(jobs, "report.html"), 1)
        page = (self.dir / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_bad_inputs_stop_with_a_reason(self):
        self.assertEqual(self.run_cli(""), 2)
        self.assertEqual(self.run_cli("a,b\n", header="job,client\n"), 2)
        self.assertIn("columns", self.err)
        self.assertEqual(self.run_cli("a,north,x\n"), 2)
        for bad in ("north,name,ab", "north,phone,12345", "north,email,a@b.example", "no rth,name,North"):
            (self.dir / "clients.csv").write_text("client,kind,value\n" + bad, encoding="utf-8")
            self.assertEqual(self.run_cli("a,north,x@y.example,f\n"), 2, bad)


if __name__ == "__main__":
    unittest.main()
