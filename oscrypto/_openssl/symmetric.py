# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import math

from .._errors import pretty_message
from .._ffi import new, null, is_null, buffer_from_bytes, bytes_from_buffer, deref
from ._libcrypto import libcrypto, libcrypto_legacy_support, LibcryptoConst, handle_openssl_error
from ..util import rand_bytes
from .._types import type_name, byte_cls


__all__ = [
    'aes_cbc_no_padding_decrypt',
    'aes_cbc_no_padding_encrypt',
    'aes_cbc_pkcs7_decrypt',
    'aes_cbc_pkcs7_encrypt',
    'des_cbc_pkcs5_decrypt',
    'des_cbc_pkcs5_encrypt',
    'rc2_cbc_pkcs5_decrypt',
    'rc2_cbc_pkcs5_encrypt',
    'rc4_decrypt',
    'rc4_encrypt',
    'tripledes_cbc_pkcs5_decrypt',
    'tripledes_cbc_pkcs5_encrypt',
]


def aes_cbc_no_padding_encrypt(key, data, iv):
    pass


def aes_cbc_no_padding_decrypt(key, data, iv):
    pass


def aes_cbc_pkcs7_encrypt(key, data, iv):
    pass


def aes_cbc_pkcs7_decrypt(key, data, iv):
    pass


def _calculate_aes_cipher(key):
    pass


def rc4_encrypt(key, data):
    pass


def rc4_decrypt(key, data):
    pass


def rc2_cbc_pkcs5_encrypt(key, data, iv):
    pass


def rc2_cbc_pkcs5_decrypt(key, data, iv):
    pass


def tripledes_cbc_pkcs5_encrypt(key, data, iv):
    pass


def tripledes_cbc_pkcs5_decrypt(key, data, iv):
    pass


def des_cbc_pkcs5_encrypt(key, data, iv):
    pass


def des_cbc_pkcs5_decrypt(key, data, iv):
    pass


def _encrypt(cipher, key, data, iv, padding):
    pass


def _decrypt(cipher, key, data, iv, padding):
    pass


def _setup_evp_encrypt_decrypt(cipher, data):
    pass
