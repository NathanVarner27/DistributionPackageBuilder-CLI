"""Export an offline GitHub draft handoff without granting upload authority."""
import json

from .distribution_center import ask, prompt_path, require
from .release_everywhere_rehearsal import directory, locked, read, validate

FILENAME = 'DPB-GitHub-Draft-Handoff-Review.json'


def menu(profile, profiles, mode):
    selected = prompt_path('Saved rehearsal folder', directory=True)
    if selected is None:
        return
    parent = directory(selected)
    with locked(parent) as path:
        state = read(path)
        validate(state, profile, profiles, mode)
        plan = state['plan']
        build = plan.get('private_build_pin')
        require(isinstance(build, dict) and build['private_candidate'] is True,
                'Save a rehearsal with an exact private GitHub build pin first.')
        handoff = {
            'schema': 'dpb-github-draft-handoff-review-v1',
            'destination': build['listing'],
            'tag': build['tag'],
            'private_files': build['files'],
            'private_build_receipt_sha256': build['receipt_sha256'],
            'rehearsal_plan_hash': state['plan_hash'],
            'status': 'BLOCKED_PRIVATE_CANDIDATE',
            'execution_authorized': False,
            'ready_for_draft': False,
            'required': [
                'Review the final source commit and release notes; confirm successful main CI for that commit.',
                'Build the final four ReleaseAssets with the reviewed runtime licenses and checksums.',
                'Verify the exact signed annotated tag and source commit on GitHub.',
                'Re-read any existing draft before attempting to create one.',
                'Use the separate signed draft workflow and approve only the exact reviewed upload.',
            ],
        }
        print(f"GitHub handoff: {handoff['destination']}@{handoff['tag']}")
        print('BLOCKED: The pinned files are private review files, not the final release assets.')
        print('The offline rehearsal does not authorize a push, upload, or publish.')
        if ask('Type EXPORT GITHUB HANDOFF to save the offline checklist (Enter cancels): ') != 'EXPORT GITHUB HANDOFF':
            print('Cancelled. No handoff saved.')
            return
        out = parent / FILENAME
        try:
            with out.open('x', encoding='utf-8') as fh:
                json.dump(handoff, fh, indent=2)
                fh.write('\n')
        except FileExistsError:
            require(False, 'A GitHub handoff already exists here; it was not replaced.')
        print('Saved to folder: ' + str(parent))
        print('Handoff file: ' + out.name)
        print('No GitHub request made. No files uploaded.')
