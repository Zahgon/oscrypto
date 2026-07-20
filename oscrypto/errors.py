# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import sys
import socket


__all__ = [
    'AsymmetricKeyError',
    'CACertsError',
    'LibraryNotFoundError',
    'SignatureError',
    'TLSError',
    'TLSConnectionError',
    'TLSDisconnectError',
    'TLSGracefulDisconnectError',
    'TLSVerificationError',
]


class LibraryNotFoundError(Exception):


    pass


class SignatureError(Exception):


    pass


class AsymmetricKeyError(Exception):


    pass


class IncompleteAsymmetricKeyError(AsymmetricKeyError):


    pass


class CACertsError(Exception):


    pass


class TLSError(socket.error):


    message = None

    def __init__(self, message):
        self.args = (message,)
        self.message = message

    def __str__(self):
        output = self.__unicode__()
        if sys.version_info < (3,):
            output = output.encode('utf-8')
        return output

    def __unicode__(self):
        return self.message


class TLSConnectionError(TLSError):
    pass


class TLSDisconnectError(TLSConnectionError):
    pass


class TLSGracefulDisconnectError(TLSDisconnectError):
    pass


class TLSVerificationError(TLSError):


    certificate = None

    def __init__(self, message, certificate):
        TLSError.__init__(self, message)
        self.certificate = certificate
        self.args = (message, certificate)
