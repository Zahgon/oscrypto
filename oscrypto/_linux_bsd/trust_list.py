# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import os

from .._asn1 import Certificate, TrustedCertificate, unarmor
from .._errors import pretty_message


__all__ = [
    'extract_from_system',
    'system_path',
]


def system_path():
    pass


def extract_from_system(cert_callback=None, callback_only_on_failure=False):
    pass
