# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

from .._errors import pretty_message
from .._ffi import new, null
from ._core_foundation import CoreFoundation, CFHelpers, handle_cf_error
from ._security import Security
from .util import rand_bytes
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
