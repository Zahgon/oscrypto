# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import hashlib

from .._asn1 import (
    Certificate as Asn1Certificate,
    DHParameters,
    ECDomainParameters,
    PrivateKeyInfo,
    PublicKeyAlgorithm,
    PublicKeyInfo,
)
from .._asymmetric import (
    _CertificateBase,
    _fingerprint,
    _parse_pkcs12,
    _PrivateKeyBase,
    _PublicKeyBase,
    _unwrap_private_key_info,
    parse_certificate,
    parse_private,
    parse_public,
)
from .._errors import pretty_message
from .._ffi import (
    buffer_from_bytes,
    buffer_pointer,
    bytes_from_buffer,
    deref,
    is_null,
    new,
    null,
    unwrap,
    write_to_buffer,
)
from ._libcrypto import libcrypto, LibcryptoConst, libcrypto_version_info, handle_openssl_error
from ..errors import AsymmetricKeyError, IncompleteAsymmetricKeyError, SignatureError
from .._types import type_name, str_cls, byte_cls, int_types
from ..util import constant_compare


__all__ = [
    'Certificate',
    'dsa_sign',
    'dsa_verify',
    'ecdsa_sign',
    'ecdsa_verify',
    'generate_pair',
    'load_certificate',
    'load_pkcs12',
    'load_private_key',
    'load_public_key',
    'parse_pkcs12',
    'PrivateKey',
    'PublicKey',
    'rsa_oaep_decrypt',
    'rsa_oaep_encrypt',
    'rsa_pkcs1v15_decrypt',
    'rsa_pkcs1v15_encrypt',
    'rsa_pkcs1v15_sign',
    'rsa_pkcs1v15_verify',
    'rsa_pss_sign',
    'rsa_pss_verify',
]


class PrivateKey(_PrivateKeyBase):

    evp_pkey = None
    _public_key = None

    _lib = None

    def __init__(self, evp_pkey, asn1):
        """
        :param evp_pkey:
            An OpenSSL EVP_PKEY value from loading/importing the key

        :param asn1:
            An asn1crypto.keys.PrivateKeyInfo object
        """

        self.evp_pkey = evp_pkey
        self.asn1 = asn1
        self._lib = libcrypto

    @property
    def public_key(self):
        pass

    @property
    def fingerprint(self):
        pass

    def __del__(self):
        if self.evp_pkey:
            self._lib.EVP_PKEY_free(self.evp_pkey)
            self._lib = None
            self.evp_pkey = None


class PublicKey(_PublicKeyBase):

    evp_pkey = None

    _lib = None

    def __init__(self, evp_pkey, asn1):
        """
        :param evp_pkey:
            An OpenSSL EVP_PKEY value from loading/importing the key

        :param asn1:
            An asn1crypto.keys.PublicKeyInfo object
        """

        self.evp_pkey = evp_pkey
        self.asn1 = asn1
        self._lib = libcrypto

    def __del__(self):
        if self.evp_pkey:
            self._lib.EVP_PKEY_free(self.evp_pkey)
            self._lib = None
            self.evp_pkey = None


class Certificate(_CertificateBase):

    x509 = None
    _public_key = None
    _self_signed = None

    _lib = None

    def __init__(self, x509, asn1):
        """
        :param x509:
            An OpenSSL X509 value from loading/importing the certificate

        :param asn1:
            An asn1crypto.x509.Certificate object
        """

        self.x509 = x509
        self.asn1 = asn1
        self._lib = libcrypto

    @property
    def evp_pkey(self):
        pass

    @property
    def public_key(self):
        pass

    @property
    def self_signed(self):
        pass

    def __del__(self):
        if self._public_key:
            self._public_key.__del__()
            self._public_key = None

        if self.x509:
            self._lib.X509_free(self.x509)
            self._lib = None
            self.x509 = None


def generate_pair(algorithm, bit_size=None, curve=None):
    pass


def generate_dh_parameters(bit_size):
    pass


def load_certificate(source):
    """
    Loads an x509 certificate into a Certificate object

    :param source:
        A byte string of file contents, a unicode string filename or an
        asn1crypto.x509.Certificate object

    :raises:
        ValueError - when any of the parameters contain an invalid value
        TypeError - when any of the parameters are of the wrong type
        OSError - when an error is returned by the OS crypto library

    :return:
        A Certificate object
    """

    if isinstance(source, Asn1Certificate):
        certificate = source

    elif isinstance(source, byte_cls):
        certificate = parse_certificate(source)

    elif isinstance(source, str_cls):
        with open(source, 'rb') as f:
            certificate = parse_certificate(f.read())

    else:
        raise TypeError(pretty_message(
            '''
            source must be a byte string, unicode string or
            asn1crypto.x509.Certificate object, not %s
            ''',
            type_name(source)
        ))

    return _load_x509(certificate)


def _load_x509(certificate):
    """
    Loads an ASN.1 object of an x509 certificate into a Certificate object

    :param certificate:
        An asn1crypto.x509.Certificate object

    :return:
        A Certificate object
    """

    source = certificate.dump()

    buffer = buffer_from_bytes(source)
    evp_pkey = libcrypto.d2i_X509(null(), buffer_pointer(buffer), len(source))
    if is_null(evp_pkey):
        handle_openssl_error(0)
    return Certificate(evp_pkey, certificate)


def load_private_key(source, password=None):
    pass


def load_public_key(source):
    pass


def _load_key(private_object):
    """
    Loads a private key into a PrivateKey object

    :param private_object:
        An asn1crypto.keys.PrivateKeyInfo object

    :return:
        A PrivateKey object
    """

    if libcrypto_version_info < (1,) and private_object.algorithm == 'dsa' and private_object.hash_algo == 'sha2':
        raise AsymmetricKeyError(pretty_message(
            '''
            OpenSSL 0.9.8 only supports DSA keys based on SHA1 (2048 bits or
            less) - this key is based on SHA2 and is %s bits
            ''',
            private_object.bit_size
        ))

    source = _unwrap_private_key_info(private_object).dump()

    buffer = buffer_from_bytes(source)
    evp_pkey = libcrypto.d2i_AutoPrivateKey(null(), buffer_pointer(buffer), len(source))
    if is_null(evp_pkey):
        handle_openssl_error(0)
    return PrivateKey(evp_pkey, private_object)


def parse_pkcs12(data, password=None):
    pass


def load_pkcs12(source, password=None):
    pass


def rsa_pkcs1v15_encrypt(certificate_or_public_key, data):
    pass


def rsa_pkcs1v15_decrypt(private_key, ciphertext):
    pass


def rsa_oaep_encrypt(certificate_or_public_key, data):
    pass


def rsa_oaep_decrypt(private_key, ciphertext):
    pass


def _evp_pkey_get_size(evp_pkey):
    pass


def _encrypt(certificate_or_public_key, data, padding):
    pass


def _decrypt(private_key, ciphertext, padding):
    pass


def rsa_pkcs1v15_verify(certificate_or_public_key, signature, data, hash_algorithm):
    pass


def rsa_pss_verify(certificate_or_public_key, signature, data, hash_algorithm):
    pass


def dsa_verify(certificate_or_public_key, signature, data, hash_algorithm):
    pass


def ecdsa_verify(certificate_or_public_key, signature, data, hash_algorithm):
    pass


def _verify(certificate_or_public_key, signature, data, hash_algorithm, rsa_pss_padding=False):
    pass


def rsa_pkcs1v15_sign(private_key, data, hash_algorithm):
    pass


def rsa_pss_sign(private_key, data, hash_algorithm):
    pass


def dsa_sign(private_key, data, hash_algorithm):
    pass


def ecdsa_sign(private_key, data, hash_algorithm):
    pass


def _sign(private_key, data, hash_algorithm, rsa_pss_padding=False):
    pass
