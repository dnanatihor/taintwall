"""Log filter redacts tracked values, including exception text."""

import io
import logging
from pathlib import Path

from taintwall.audit import AuditLog
from taintwall.catalog import load_catalog
from taintwall.gateway import Gateway
from taintwall.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]
SALARY = "1845000"
PAN = "ABCPD1234F"


def _session():
    catalog = load_catalog(ROOT / "config" / "catalog.yaml")
    policy = load_policy(ROOT / "config" / "policy.yaml")
    audit = AuditLog()
    gateway = Gateway(catalog, policy, audit=audit)
    session = gateway.session("hr_admin", seed=12)
    session.on_tool_result(
        "get_employee",
        {"employee_id": "E1007", "pan": PAN, "salary_inr": int(SALARY), "department": "HR"},
    )
    return session, audit


def test_logger_writes_redacted_lines_and_keeps_untracked_text():
    session, audit = _session()
    buffer = io.StringIO()
    logger = logging.getLogger("taintwall.test.logguard")
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(buffer)
    logger.addHandler(handler)
    logger.addFilter(session.log_filter())
    logger.info("result salary=%s dept=%s", SALARY, "Engineering")
    written = buffer.getvalue()
    assert SALARY not in written
    assert "Engineering" in written
    assert "REDACTED" in written
    blob = __import__("json").dumps(audit.records)
    assert SALARY not in blob
    assert PAN not in blob


def test_exc_text_is_redacted():
    session, _audit = _session()
    logger = logging.getLogger("taintwall.test.logguard.exc")
    record = logger.makeRecord(logger.name, logging.ERROR, __file__, 1, "boom", None, None)
    record.exc_text = f"Traceback: value {SALARY} pan {PAN}"
    assert session.log_filter().filter(record) is True
    assert SALARY not in record.exc_text
    assert PAN not in record.exc_text
    assert record.args is None
    assert "REDACTED" in record.exc_text
