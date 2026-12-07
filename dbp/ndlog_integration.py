"""Bounded DBP event lifecycle; no arguments, paths or output are sent."""
import sys
from . import VERSION
from .required_dependency import RequiredNDlog

class Activity:
    def __init__(self):
        self.client = None
        try:
            self.client = RequiredNDlog('distribution-builder-pilot', name='Distribution Package Builder', version=VERSION, edition='CLI', open_app_mirror=True)
        except Exception:
            pass
    @property
    def recording(self):
        try:
            return bool(self.client and self.client.is_recording)
        except Exception:
            return False
    def event(self, code, message):
        try:
            return bool(self.client and self.client.log(message, source='dbp-cli', code=code))
        except Exception:
            return False
    def close(self):
        try:
            if self.client:
                self.client.close()
        except Exception:
            print('[NDLOG WARNING] Session close failed.', file=sys.stderr)
    def status_note(self):
        return '' if self.recording else 'NDlog: activity tracking off.'
