# pynfs for WEKA QA

Upstream: git://git.linux-nfs.org/projects/cdmackay/pynfs.git, commit
cd4701827a8261fedbfb4c6e39029fb9671321a6 (2026-03-27). License: GPL v2 (see COPYING); used internally for
testing only.

This branch adds the XDR code that `./setup.py build` generates, so a lab client can run the tests without ply:

    git clone git@github.com:weka/pynfs.git && cd pynfs/nfs4.1
    ./testserver.py <server>:/<export> <test codes or flags>

Built on Oracle Linux 8.7 with python 3.6.8 and ply 3.9 (python3-ply-3.9-9.el8). Checked that `testserver.py`
loads under python 3.6 and 3.7 in nfs4.0 and nfs4.1. The generated code uses `xdrlib`, which python 3.13 removed:
on 3.13+ install `standard-xdrlib`.

To move to a newer upstream: merge it into `master`, rebuild with `./setup.py build`, and commit the generated
files with `git add -f`.
