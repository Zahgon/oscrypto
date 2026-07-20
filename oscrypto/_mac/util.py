# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import os

from .._errors import pretty_message
from .._ffi import buffer_from_bytes, bytes_from_buffer, errno, byte_string_from_buffer
from .._types import type_name, str_cls, byte_cls, int_types
from ..errors import LibraryNotFoundError
from ._common_crypto import CommonCrypto, CommonCryptoConst
from ._security import Security


__all__ = [
    'pbkdf2',
    'pkcs12_kdf',
    'rand_bytes',
]


_encoding = 'utf-8'
_fallback_encodings = ['utf-8', 'cp1252']


def _try_decode(value):

    try:
        return str_cls(value, _encoding)

    # If the "correct" encoding did not work, try some defaults, and then just
    except (UnicodeDecodeError):
        for encoding in _fallback_encodings:
            try:
                return str_cls(value, encoding, errors='strict')
            except (UnicodeDecodeError):
                pass

    return str_cls(value, errors='replace')


def _extract_error():
    pass


def pbkdf2(hash_algorithm, password, salt, iterations, key_length):
    pass


pbkdf2.pure_python = False


def rand_bytes(length):
    pass


try:
    from .._openssl._libcrypto import libcrypto

    def _extract_openssl_error():
        pass

    def pkcs12_kdf(hash_algorithm, password, salt, iterations, key_length, id_):
        pass

except (LibraryNotFoundError):

    from .._pkcs12 import pkcs12_kdf
