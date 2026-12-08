"""Legacy GPB/NRB imports refer to the canonical DBP modules."""
import importlib
import sys
from dbp import __version__
for _part in ('core','settings','builders','ai_bridge','safety','actions','bootstrap','gitops','package_audit','publisher','catalogue_bridge','ecosystem','windows_distribution','cli'):
    _mod=importlib.import_module('dbp.'+_part)
    sys.modules[__name__+'.'+_part]=_mod
    globals()[_part]=_mod
del importlib,sys,_part,_mod
