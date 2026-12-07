"""Copy this adapter into each REQUIRED-NDlog application.

It deliberately has NO import-time dependency on NDlog. If NDlog is missing,
applications still operate, but activity recording is disabled and its
status is available to the application's UI. This fallback never writes to the
terminal or starts a background warning thread.
"""
from __future__ import annotations

class RequiredNDlog:
    def __init__(self, app_id: str, *, name: str, version: str, edition: str = 'CLI', warning_interval: float = 60, open_app_mirror: bool = True):
        self.client = None
        try:
            from ndlog import NDlogClient
        except ImportError:
            pass
        else:
            self.client = NDlogClient(app_id, name=name, version=version,
                                      edition=edition, warning_interval=warning_interval,
                                      open_app_mirror=open_app_mirror)

    @property
    def is_recording(self) -> bool:
        return bool(self.client and self.client.is_recording)

    @property
    def warning(self) -> str:
        return '' if self.is_recording else 'NDlog missing or unreachable — activity tracking OFF'

    def log(self, message: str, **kwargs) -> bool:
        # Strict: do not buffer or fall back to another tracker.
        return self.client.log(message, **kwargs) if self.client else False

    def close(self):
        if self.client:
            self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
