# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import sys

from ._errors import pretty_message
from ._types import type_name, byte_cls

if sys.platform == 'darwin':
    from ._mac.util import rand_bytes
elif sys.platform == 'win32':
    from ._win.util import rand_bytes
else:
    from ._openssl.util import rand_bytes


__all__ = [
    'constant_compare',
    'rand_bytes',
]


def constant_compare(a, b):
    pass
