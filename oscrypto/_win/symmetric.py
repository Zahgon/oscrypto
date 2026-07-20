# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

from .._errors import pretty_message
from .._ffi import (
    buffer_from_bytes,
    bytes_from_buffer,
    deref,
    new,
    null,
    pointer_set,
    struct,
    struct_bytes,
    unwrap,
    write_to_buffer,
)
from .util import rand_bytes
from .. import backend
from .._types import type_name, byte_cls

_backend = backend()

if _backend == 'winlegacy':
    from ._advapi32 import advapi32, Advapi32Const, handle_error, open_context_handle, close_context_handle
else:
    from ._cng import bcrypt, BcryptConst, handle_error, open_alg_handle, close_alg_handle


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


def _advapi32_create_handles(cipher, key, iv):
    pass


def _bcrypt_create_key_handle(cipher, key):
    pass


def _encrypt(cipher, key, data, iv, padding):
    pass


def _advapi32_encrypt(cipher, key, data, iv, padding):
    pass


def _bcrypt_encrypt(cipher, key, data, iv, padding):
    pass


def _decrypt(cipher, key, data, iv, padding):
    pass


def _advapi32_decrypt(cipher, key, data, iv, padding):
    pass


def _bcrypt_decrypt(cipher, key, data, iv, padding):
    pass
