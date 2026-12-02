#!/usr/bin/env python3

from __future__ import annotations

from typing import Any

import maldoctrace  # type: ignore[import-untyped]

from ..helpers import Status
from ..task import Task
from ..report import Report

from .base import BaseWorker

# NOTES:
# * MaldocTrace emulates VBA and Excel 4.0 (XLM) macros in a simulated environment
#   and reports what the document would do. The sample is never executed.
# * The python package is a thin wrapper around a static binary shipped in the wheel,
#   the report is the JSON document described in the project README:
#   https://github.com/debugactiveprocess/MaldocTrace


class MaldocTrace(BaseWorker):

    VERDICTS: dict[str, Status] = {
        'malicious': Status.ALERT,
        'suspicious': Status.WARN,
        'clean': Status.CLEAN,
        # Partial analysis (timeout, unknown password, ...) that found nothing: cannot decide.
        'unknown': Status.UNKNOWN,
    }

    # MaldocTrace indicator type -> Pandora observable type
    OBSERVABLE_TYPES: dict[str, str] = {
        'url': 'url',
        'domain': 'hostname',
        'ipv4': 'ip-dst',
        'ipv6': 'ip-dst',
        'email': 'email',
    }

    MAX_ENTRY_LENGTH: int = 2000

    def _shorten(self, value: Any) -> str:
        value = str(value)
        if len(value) > self.MAX_ENTRY_LENGTH:
            return f'{value[:self.MAX_ENTRY_LENGTH]} [...]'
        return value

    def analyse(self, task: Task, report: Report, manual_trigger: bool=False) -> None:
        if not task.file.is_oletools_concerned:
            report.status = Status.NOTAPPLICABLE
            return

        self.logger.debug(f'analysing file {task.file.path}...')

        # Let the tool stop by itself slightly before the worker gets killed.
        timeout = f'{max(self.timeout - 5, 1)}s' if self.timeout else None
        passwords = [task.password] if task.password else []
        try:
            result = maldoctrace.analyze(str(task.file.path), timeout=timeout, passwords=passwords)
        except (RuntimeError, FileNotFoundError) as e:
            self.logger.warning(f'Unable to process file: {e}')
            report.status = Status.ERROR
            return

        report.status = self.VERDICTS.get(result.get('verdict', ''), Status.UNKNOWN)

        if reasons := result.get('verdict_reasons'):
            report.add_details('Verdict', [self._shorten(reason) for reason in reasons])

        if commands := result.get('commands'):
            report.add_details('Commands', [self._shorten(c['command_line']) for c in commands if c.get('command_line')])

        if payloads := result.get('decoded_payloads'):
            report.add_details('Decoded payloads',
                               [self._shorten(f"{p.get('kind', 'payload')}: {p['content']}") for p in payloads if p.get('content')])

        if findings := result.get('static_findings'):
            report.add_details('Static findings',
                               [self._shorten(f"[{f.get('severity')}] {f.get('kind')}: {f.get('detail')} - {f.get('target')}") for f in findings])

        for indicator in result.get('indicators') or []:
            if observable_type := self.OBSERVABLE_TYPES.get(indicator.get('type')):
                task.add_observable(indicator['value'], observable_type)
