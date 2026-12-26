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


# LibreOffice services that Pandora doesn't need for the previews.
DISABLED_SERVICES = (
    'com.sun.star.sdbc.Driver',  # databases
    'com.sun.star.ucb.WebDAVContentProvider',  # http(s) and WebDAV
    'com.sun.star.ucb.CmisContentProvider',
    'com.sun.star.ucb.GIOContentProvider',
)


def harden_libreoffice(converter: ModuleType) -> None:
    """Remove the database drivers and the network access from LibreOffice, and block links, before it opens a document."""

    class UnoConverter(converter.UnoConverter):  # type: ignore[misc,name-defined]

        context: Any
        service: Any

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            for name in DISABLED_SERVICES:
                implementations = self.service.createContentEnumeration(name)
                while implementations and implementations.hasMoreElements():
                    self.service.remove(implementations.nextElement().getImplementationName())
                implementations = self.service.createContentEnumeration(name)
                if implementations and implementations.hasMoreElements():
                    raise RuntimeError(f'Unable to remove {name} from LibreOffice.')

            provider = self.service.createInstanceWithContext('com.sun.star.configuration.ConfigurationProvider', self.context)
            settings = provider.createInstanceWithArguments(
                'com.sun.star.configuration.ConfigurationUpdateAccess',
                (converter.PropertyValue(Name='nodepath', Value='/org.openoffice.Office.Common/Security/Scripting'),))
            settings.BlockUntrustedRefererLinks = True
            settings.commitChanges()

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

        harden_libreoffice(module.converter)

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
