"""Logging filter that redacts tracked values before a record is written."""

import logging
import traceback


def build_filter(session: object) -> logging.Filter:
    class RedactFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            record.msg = session.redact_for_logs(record.getMessage())
            record.args = None
            if record.exc_info and not record.exc_text:
                record.exc_text = "".join(traceback.format_exception(*record.exc_info))
            if record.exc_text:
                record.exc_text = session.redact_for_logs(record.exc_text)
            # The formatter would otherwise append the original traceback.
            record.exc_info = None
            return True

    return RedactFilter()
