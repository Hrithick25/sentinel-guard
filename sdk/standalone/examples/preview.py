"""Run the batch preview on made-up records and write an HTML report. Sends nothing.

python preview.py [folder]   keeps the inputs and report in that folder
"""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel_sdk.preview import main

CLIENTS = """client,kind,value
north,name,North Bakery
north,email,anna@northbakery.example
north,account,GB-1002-7781
south,name,South Garage
south,email,ravi@southgarage.example
south,account,GB-1002-9934
"""
JOBS = """job,client,to,file
june-north,north,anna@northbakery.example,north/june.txt
june-south,south,ravi@southgarage.example,south/june.txt
wrong-person,north,ravi@southgarage.example,north/june.txt
wrong-folder,north,anna@northbakery.example,south/june.txt
mislabelled,north,anna@northbakery.example,north/july.txt
scanned,south,ravi@southgarage.example,south/scan.png
"""
FILES = {
    "north/june.txt": "June report for North Bakery, account GB-1002-7781.",
    "south/june.txt": "June report for South Garage, account GB-1002-9934.",
    # Filed under north, but it is South Garage's report.
    "north/july.txt": "July report for SOUTH  GARAGE, account GB 1002 9934.",
    "south/scan.png": "not a readable document",
}
EXPECTED = {"june-north": "ok", "june-south": "ok", "wrong-person": "mismatch",
            "wrong-folder": "mismatch", "mislabelled": "review", "scanned": "not checked"}


def run(folder: Path) -> None:
    (folder / "clients.csv").write_text(CLIENTS, encoding="utf-8")
    (folder / "jobs.csv").write_text(JOBS, encoding="utf-8")
    for name, text in FILES.items():
        path = folder / "documents" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for report in ("report.html", "report.csv"):
        code = main(["preview", "--jobs", str(folder / "jobs.csv"), "--clients", str(folder / "clients.csv"),
                     "--documents", str(folder / "documents"), "--out", str(folder / report)])
        if code != 1:
            raise RuntimeError("expected the preview to report problems")
    lines = (folder / "report.csv").read_text(encoding="utf-8-sig").splitlines()[1:]
    seen = {line.split(",")[1]: line.split(",")[0] for line in lines}
    if seen != EXPECTED:
        raise RuntimeError(f"unexpected statuses: {seen}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
        target.mkdir(parents=True, exist_ok=True)
        run(target)
    else:
        with TemporaryDirectory() as tmp:
            run(Path(tmp))
