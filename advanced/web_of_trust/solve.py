#!/bin/python3

import subprocess as sp


print(sp.run(["gpg", "--help"], stdout=sp.DEVNULL))