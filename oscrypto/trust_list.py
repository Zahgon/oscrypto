# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import os
import time
import sys
import tempfile
import threading

from ._asn1 import armor, Certificate
from ._errors import pretty_message
from .errors import CACertsError

if sys.platform == 'win32':
    from ._win.trust_list import extract_from_system, system_path
elif sys.platform == 'darwin':
    from ._mac.trust_list import extract_from_system, system_path
else:
    from ._linux_bsd.trust_list import extract_from_system, system_path


__all__ = [
    'clear_cache',
    'get_list',
    'get_path',
]


path_lock = threading.Lock()
memory_lock = threading.Lock()
_module_values = {
    'last_update': None,
    'certs': None
}

_oid_map = {
    '1.2.840.113635.100.1.8': set(['1.3.6.1.5.5.7.3.4']),
    '1.2.840.113635.100.1.16': set(['1.3.6.1.5.5.7.3.3']),
    '1.2.840.113635.100.1.20': set(['1.3.6.1.5.5.7.3.8']),
    '1.3.6.1.4.1.311.10.3.2': set(['1.3.6.1.5.5.7.3.8']),
    '1.2.840.113635.100.1.3': set([
        '1.3.6.1.5.5.7.3.1',
        '1.3.6.1.5.5.7.3.2',
    ]),
    '1.2.840.113635.100.1.9': set([
        '1.3.6.1.5.5.7.3.13',
        '1.3.6.1.5.5.7.3.14',
    ]),
    '1.2.840.113635.100.1.11': set([
        '1.3.6.1.5.5.7.3.5',
        '1.3.6.1.5.5.7.3.6',
        '1.3.6.1.5.5.7.3.7',
        '1.3.6.1.5.5.7.3.17',
    ])
}


def get_path(temp_dir=None, cache_length=24, cert_callback=None):
    pass


def get_list(cache_length=24, map_vendor_oids=True, cert_callback=None):
    pass


def clear_cache(temp_dir=None):
    pass


def _ca_path(temp_dir=None):
    pass


def _map_oids(oids):
    pass


def _cached_path_needs_update(ca_path, cache_length):
    pass


def _in_memory_up_to_date(cache_length):
    pass
