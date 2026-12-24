"""Exhaustively cross ten synthetic jobs with ten contacts and ten documents.

Replace fixtures with non-sensitive staging records to check your own resolver.
Do not connect this test harness to an outbound mail service.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time

from sentinel_sdk import Blocked, Document, Outbox, Recipient, Scope, Session, authorize


def check(records: list[tuple[Scope, Recipient, Document]], path: Path) -> None:
    box = Outbox(path)
    allowed = rejected = 0
    if len({s.key for s, _, _ in records}) != len(records):
        raise ValueError("expected distinct jobs")
    for scope, recipient, original in records:
        approval = authorize(scope, recipient, original, expires_at=int(time()) + 300)
        for _, person, _ in records:
            for _, _, file in records:
                match = person.scope == scope == file.scope
                proposed = {"document": original.ref}
                seen = []
                try:
                    box.dispatch(approval, proposed, session=Session(),
                                 resolve=lambda _: (person, file),
                                 deliver=lambda message: seen.append(message) is None)
                except Blocked as error:
                    # A previous attempt or detector warning must never mask a mismatch.
                    if match or seen or error.code not in ("recipient_scope", "document_scope"):
                        raise
                    rejected += 1
                else:
                    if (not match or len(seen) != 1 or seen[0].recipient != recipient.address
                            or seen[0].content != original.content):
                        raise RuntimeError("unexpected adapter invocation")
                    allowed += 1
    print(f"{len(records)} jobs, {allowed + rejected} combinations, "
          f"{allowed} correct releases, {rejected} rejected combinations")


if __name__ == "__main__":
    rows = []
    for index in range(10):
        owner = Scope("studio", f"client{index}", f"job{index}")
        # Every job uses the same file reference and recipient domain.
        rows.append((owner, Recipient(owner, f"reports{index}@example.com"),
                     Document(owner, "report", f"report for client {index}".encode())))
    with TemporaryDirectory() as tmp:
        check(rows, Path(tmp) / "outbox.db")
