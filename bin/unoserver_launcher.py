#!/usr/bin/env python3

from __future__ import annotations

import importlib
import logging
import logging.config
import shutil
import sys
import tempfile

from pathlib import Path
from types import ModuleType
from typing import Any

from pandora.default import AbstractManager, get_config

logging.config.dictConfig(get_config('logging'))


def disable_databases(converter: ModuleType) -> None:
    """Remove the database drivers from LibreOffice before it opens a document, whatever packages are installed."""

    class UnoConverter(converter.UnoConverter):  # type: ignore[misc,name-defined]

        service: Any

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            drivers = self.service.createContentEnumeration('com.sun.star.sdbc.Driver')
            while drivers and drivers.hasMoreElements():
                self.service.remove(drivers.nextElement().getImplementationName())
            drivers = self.service.createContentEnumeration('com.sun.star.sdbc.Driver')
            if drivers and drivers.hasMoreElements():
                raise RuntimeError('Unable to remove the database drivers from LibreOffice.')

    converter.UnoConverter = UnoConverter  # type: ignore[attr-defined]


class UnoserverLauncher(AbstractManager):

    def __init__(self, loglevel: int | None=None) -> None:
        self.script_name = 'unoserver'
        super().__init__(loglevel)
        disable_unoserver: bool = get_config('generic', 'disable_unoserver')
        if disable_unoserver:
            self.logger.info('Unoserver is disabled by configuration')
            self.force_stop = True
            return

        # Initialize the server, doesn't start it.
        sys.path.append('/usr/lib/python3/dist-packages')
        module = importlib.import_module('unoserver.server')
        sys.path.pop()

        disable_databases(module.converter)

        self.unoserver = module.UnoServer()
        self.tmpuserdir = tempfile.mkdtemp()
        self.unoserver.user_installation = Path(self.tmpuserdir).as_uri()
        self.process = self.unoserver.start()

    def _to_run_forever(self) -> None:
        ...

    def _wait_to_finish(self) -> None:
        self.unoserver.stop()
        shutil.rmtree(self.tmpuserdir, ignore_errors=True)


def main() -> None:
    u = UnoserverLauncher()
    if u.force_stop:
        return
    u.run(sleep_in_sec=5)


if __name__ == '__main__':
    main()
