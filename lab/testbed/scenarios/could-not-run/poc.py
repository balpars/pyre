"""Testbed scenario could-not-run: a PoC that needs a package nobody installed."""

import sys

import tb_package_that_is_not_there as helper

print(helper.exploit(sys.argv[1]))
