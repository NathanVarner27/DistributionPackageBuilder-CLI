"""Non-executing ecosystem readiness report; no service is required for DBP."""
import os
from .catalogue_bridge import locate_catalogue
from .ecosystem import projectshell_profiles, prepared_folder_default


def readiness():
    catalogue = locate_catalogue()
    profiles = projectshell_profiles()
    return {
        'standalone_supported': True,
        'catalogue': {'status': catalogue['status'], 'version_verified': catalogue['version_verified'], 'mode': 'preview-only'},
        'projectshell': {'status': profiles['status'], 'profile_count': len(profiles['profiles']), 'folder_source': prepared_folder_default()['source'], 'mode': 'read-only discovery'},
        'ndlog': {'status': 'adapter-present', 'mode': 'not attached by discovery'},
        'actions_performed': [],
    }
