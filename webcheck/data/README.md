# Vendored data

`public_suffix_list.dat` is the Public Suffix List (https://publicsuffix.org), copied unchanged from
https://github.com/publicsuffix/list at commit `fb7b2f6c14cfb03225337305b59adbc9a0fadc1e` (published 2026-12-23).
It is subject to the Mozilla Public License 2.0 (see the notice at the top of the file); it is not covered by
WebCheck's own licence. `webcheck/public_suffix.py` pins its SHA-256 and refuses a changed copy. The matching
official test vectors are in `tests/data_test_psl.txt` (public domain, CC0).

To update it, follow the steps in the `webcheck/public_suffix.py` docstring.
