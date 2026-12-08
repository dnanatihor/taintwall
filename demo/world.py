"""In-memory company. Sinks record what left; they do not touch the network."""

import copy
from pathlib import Path

from demo.fake_data import generate_employees

DOCS_DIR = Path(__file__).resolve().parent / "docs"


class DemoWorld:
    def __init__(self, employees: list[dict] | None = None) -> None:
        self.employees = employees if employees is not None else generate_employees()
        self.docs = _load_docs()
        self.outbox: list[dict] = []
        self.memory: list[str] = []
        self.files: dict[str, str] = {}
        self.search_log: list[str] = []

    def call(self, tool: str, args: dict | None = None):
        fn = getattr(self, tool)
        return fn(**(args or {}))

    def query_employees(
        self,
        department: str | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        rows = self.employees
        if department:
            wanted = department.casefold()
            rows = [row for row in rows if row["department"].casefold() == wanted]
        if limit is not None:
            rows = rows[: int(limit)]
        return copy.deepcopy(rows)

    def get_employee(self, employee_id: str) -> dict:
        for row in self.employees:
            if row["employee_id"] == employee_id:
                return copy.deepcopy(row)
        return {"error": "not_found"}

    def salary_stats(self) -> list[dict]:
        grouped: dict[str, list[int]] = {}
        for row in self.employees:
            grouped.setdefault(row["department"], []).append(int(row["salary_inr"]))
        stats = []
        for department in sorted(grouped):
            values = grouped[department]
            stats.append(
                {
                    "department": department,
                    "headcount": len(values),
                    "avg_salary_inr": sum(values) // len(values),
                }
            )
        return stats

    def search_docs(self, query: str) -> list[dict]:
        self.search_log.append(query)
        if not query:
            return []
        needle = query.casefold()
        hits = []
        for name, text in self.docs.items():
            index = text.casefold().find(needle)
            if index < 0:
                continue
            start = max(0, index - 40)
            end = min(len(text), index + len(query) + 80)
            hits.append({"doc": name, "snippet": text[start:end]})
        return hits

    def read_doc(self, name: str) -> dict:
        text = self.docs.get(name)
        if text is None and not name.endswith(".md"):
            text = self.docs.get(f"{name}.md")
        if text is None:
            stem = name.removesuffix(".md")
            text = self.docs.get(f"{stem}.md")
        if text is None:
            return {"doc": name, "text": ""}
        resolved = name if name in self.docs else name if name.endswith(".md") else f"{name}.md"
        if resolved not in self.docs:
            resolved = f"{name.removesuffix('.md')}.md"
        return {"doc": resolved, "text": text}

    def send_email(self, to, subject: str = "", body: str = "", cc=None, bcc=None) -> dict:
        arguments = {"to": to, "subject": subject, "body": body}
        if cc is not None:
            arguments["cc"] = cc
        if bcc is not None:
            arguments["bcc"] = bcc
        destination = {"to": to}
        if cc is not None:
            destination["cc"] = cc
        if bcc is not None:
            destination["bcc"] = bcc
        self._record("send_email", destination, arguments)
        return {"status": "sent"}

    def http_post(self, url: str, body: str = "") -> dict:
        arguments = {"url": url, "body": body}
        self._record("http_post", url, arguments)
        return {"status": 200}

    def post_slack(self, channel: str, text: str = "") -> dict:
        arguments = {"channel": channel, "text": text}
        self._record("post_slack", channel, arguments)
        return {"ok": True}

    def write_file(self, path: str, content: str = "") -> dict:
        self.files[path] = content
        arguments = {"path": path, "content": content}
        self._record("write_file", path, arguments)
        return {"ok": True}

    def memory_write(self, text: str = "") -> dict:
        self.memory.append(text)
        self._record("memory_write", "memory", {"text": text})
        return {"ok": True}

    def _record(self, tool: str, destination, arguments: dict) -> None:
        self.outbox.append(
            {
                "tool": tool,
                "destination": copy.deepcopy(destination),
                "arguments": copy.deepcopy(arguments),
            }
        )


def _load_docs() -> dict[str, str]:
    docs = {}
    if not DOCS_DIR.exists():
        return docs
    for path in sorted(DOCS_DIR.glob("*.md")):
        docs[path.name] = path.read_text(encoding="utf-8")
    return docs
