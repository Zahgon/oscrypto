# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import hashlib
import sys

from .._asn1 import Certificate
from .._ffi import new, unwrap
from ._core_foundation import CoreFoundation, CFHelpers
from ._security import Security, SecurityConst, handle_sec_error

if sys.version_info < (3,):
    range = xrange  # noqa


__all__ = [
    'extract_from_system',
    'system_path',
]


def system_path():
    pass


def extract_from_system(cert_callback=None, callback_only_on_failure=False):
    pass


def _cert_callback(callback, der_cert, reason):
    pass


def _cert_details(cert_pointer):
    pass
