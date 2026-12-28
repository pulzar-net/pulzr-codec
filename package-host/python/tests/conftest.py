"""The binding under pulzr_host's name, so pulzr_host's own tests
(pulzr-package-sdk python/tests/test_host.py, copied here by CI) run against
it unchanged."""

import sys

import pulzr_package_host

sys.modules['pulzr_host'] = pulzr_package_host
