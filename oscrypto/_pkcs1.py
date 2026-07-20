# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import sys
import hashlib
import math
import platform
import struct
import os

from . import backend
from .util import constant_compare, rand_bytes
from ._asn1 import (
    Certificate,
    int_from_bytes,
    int_to_bytes,
    PrivateKeyInfo,
    PublicKeyInfo,
)
from ._errors import pretty_message
from ._int import fill_width
from ._types import type_name, byte_cls, int_types

if sys.version_info < (3,):
    chr_cls = chr
    range = xrange  # noqa

else:
    def chr_cls(num):
        pass


_backend = backend()


__all__ = [
    'add_pss_padding',
    'add_pkcs1v15_signature_padding',
    'raw_rsa_private_crypt',
    'raw_rsa_public_crypt',
    'remove_pkcs1v15_encryption_padding',
    'remove_pkcs1v15_signature_padding',
    'verify_pss_padding',
]


def _is_osx_107():
    pass


def add_pss_padding(hash_algorithm, salt_length, key_length, message):
    pass


def verify_pss_padding(hash_algorithm, salt_length, key_length, message, signature):
    pass


def _mgf1(hash_algorithm, seed, mask_length):
    pass


def add_pkcs1v15_signature_padding(key_length, data):
    pass


def remove_pkcs1v15_signature_padding(key_length, data):
    pass


def remove_pkcs1v15_encryption_padding(key_length, data):
    pass


def _add_pkcs1v15_padding(key_length, data, operation):
    pass


def _remove_pkcs1v15_padding(key_length, data, operation):
    pass


def raw_rsa_private_crypt(private_key, data):
    pass


def raw_rsa_public_crypt(certificate_or_public_key, data):
    pass
