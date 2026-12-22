"""SQL statement counter for integration query-count regression tests.

Counts statements executed through a SQLAlchemy engine using the
``before_cursor_execute`` event. Transaction control statements are ignored;
SELECT/WITH are counted as reads and INSERT/UPDATE/DELETE/REPLACE as writes.
Normalized SQL templates let tests detect repeated identical query patterns
without asserting exact totals.
"""

from collections import Counter
import re

from sqlalchemy import event


_WHITESPACE = re.compile(r"\s+")
_READ_PREFIXES = ("SELECT", "WITH")
_WRITE_PREFIXES = ("INSERT", "UPDATE", "DELETE", "REPLACE")


def normalize_sql(statement: str) -> str:
    return _WHITESPACE.sub(" ", statement).strip().rstrip(";")


class QueryCounter:
    def __init__(self):
        self.statements: list[tuple[str, str]] = []

    @classmethod
    def capture(cls, engine):
        counter = cls()
        counter.attach(engine)
        return counter

    def attach(self, engine):
        event.listen(engine, "before_cursor_execute", self._before_cursor_execute)
        return self

    def detach(self, engine):
        event.remove(engine, "before_cursor_execute", self._before_cursor_execute)

    def _before_cursor_execute(
        self, conn, cursor, statement, parameters, context, executemany
    ):
        template = normalize_sql(statement)
        prefix = template.split(" ", 1)[0].upper() if template else ""
        if prefix in _WRITE_PREFIXES:
            self.statements.append(("write", template))
        elif prefix in _READ_PREFIXES:
            self.statements.append(("read", template))

    @property
    def total(self) -> int:
        return len(self.statements)

    @property
    def reads(self) -> int:
        return sum(1 for kind, _ in self.statements if kind == "read")

    @property
    def writes(self) -> int:
        return sum(1 for kind, _ in self.statements if kind == "write")

    def templates(self) -> Counter:
        return Counter(template for _, template in self.statements)

    def max_template_repeats(self) -> int:
        templates = self.templates()
        return max(templates.values(), default=0)

    def max_read_template_repeats(self) -> int:
        templates = Counter(
            template for kind, template in self.statements if kind == "read"
        )
        return max(templates.values(), default=0)

    def repeated_templates(self, *, more_than: int = 1) -> dict[str, int]:
        return {
            template: count
            for template, count in self.templates().items()
            if count > more_than
        }

    def reset(self):
        self.statements.clear()
