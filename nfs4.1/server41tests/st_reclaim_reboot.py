"""Reclaims from a rebooted client while the server is not in a grace period.

A client "reboots" by sending EXCHANGE_ID with its old name and a new verifier; the server drops the old instance's
state, so the rebooted client has nothing to reclaim. RFC 8881 answers such reclaims with NO_GRACE.
"""
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4
from .environment import check, create_confirm, open_file
import nfs_ops
op = nfs_ops.NFS4ops()

HELD = (0, 100)
NEVER_HELD = (500, 100)


def _lock(sess, fh, open_stateid, lock_owner, offset, length, reclaim=False):
    locker = locker4(open_owner=open_to_lock_owner4(0, open_stateid, 0, lock_owner4(0, lock_owner)),
                     new_lock_owner=True)
    return sess.compound([op.putfh(fh), op.lock(WRITE_LT, reclaim, offset, length, locker)])


def _holder_then_reboot(t, env):
    """Client instance 1 opens a file and write-locks HELD; the same client name then comes back with a new
    verifier (verifier4 is 8 bytes, so the two must differ within 8). Returns a session of the new instance, the file
    handle and the open and lock owners."""
    name = env.testname(t)
    owner = b"owner_" + name
    lock_owner = b"lock_" + name
    first = env.c1.new_client(name, verf=b"incarn01")
    sess = first.create_session()
    check(sess.compound([op.reclaim_complete(FALSE)]), msg="RECLAIM_COMPLETE of the first instance")
    fh, stateid = create_confirm(sess, owner)
    check(_lock(sess, fh, stateid, lock_owner, *HELD), msg="first instance locks %s" % (HELD,))
    second = env.c1.new_client(name, verf=b"incarn02")
    return second.create_session(), fh, owner, lock_owner


def _reclaim_open(sess, fh, owner):
    return open_file(sess, owner, path=fh, claim_type=CLAIM_PREVIOUS, access=OPEN4_SHARE_ACCESS_BOTH,
                     deny=OPEN4_SHARE_DENY_NONE, deleg_type=OPEN_DELEGATE_NONE)


def testUncoveredReclaimNoGrace(t, env):
    """A rebooted client reclaims a range it never held, outside a grace period: refused with NO_GRACE or
    RECLAIM_BAD, never GRACE or DELAY.

    FLAGS: reclaim_reboot
    CODE: RECLAIM_UNHELD_NO_GRACE
    """
    sess, fh, owner, lock_owner = _holder_then_reboot(t, env)
    res = _reclaim_open(sess, fh, owner)
    check(res, [NFS4_OK, NFS4ERR_NO_GRACE], msg="reclaim OPEN (CLAIM_PREVIOUS)")
    if res.status == NFS4_OK:
        res = _lock(sess, fh, res.resarray[-2].stateid, lock_owner, *NEVER_HELD, reclaim=True)
        check(res, [NFS4ERR_NO_GRACE, NFS4ERR_RECLAIM_BAD], msg="LOCK reclaim of a never-held range, no grace")


def testReclaimOpenNoGrace(t, env):
    """A rebooted client reopens its file with CLAIM_PREVIOUS outside a grace period: refused with NO_GRACE.

    FLAGS: reclaim_reboot
    CODE: RECLAIM_OPEN_NO_GRACE
    """
    sess, fh, owner, _ = _holder_then_reboot(t, env)
    check(_reclaim_open(sess, fh, owner), NFS4ERR_NO_GRACE, msg="CLAIM_PREVIOUS OPEN outside a grace period")
