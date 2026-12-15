"""Byte-range locks between two clients: conflicts, a holder that goes silent, and edge-case ranges.

How long a silent holder keeps its lock is server policy: --lockholdmin and --lockreleasemax set the window the
timing tests accept.
"""
import threading
import time
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4, exist_lock_owner4
from .environment import check, fail, create_file, open_file
import nfs_ops
op = nfs_ops.NFS4ops()

POLL = 5


def _lease(sess):
    res = sess.compound([op.putrootfh(), op.getattr(1 << FATTR4_LEASE_TIME)])
    return res.resarray[-1].obj_attributes[FATTR4_LEASE_TIME]


def _release_max(env, lease):
    return env.opts.lockreleasemax or lease + 15


def _new_lock(sess, fh, open_stateid, owner, locktype, offset, length):
    locker = locker4(open_owner=open_to_lock_owner4(0, open_stateid, 0, lock_owner4(0, owner)), new_lock_owner=True)
    return sess.compound([op.putfh(fh), op.lock(locktype, False, offset, length, locker)])


def _relock(sess, fh, lock_stateid, locktype, offset, length):
    locker = locker4(lock_owner=exist_lock_owner4(lock_stateid, 0), new_lock_owner=False)
    return sess.compound([op.putfh(fh), op.lock(locktype, False, offset, length, locker)])


def _lockt(sess, fh, owner, locktype, offset, length):
    return sess.compound([op.putfh(fh), op.lockt(locktype, offset, length, lock_owner4(0, owner))])


def _holder_and_prober(t, env, prober_access=OPEN4_SHARE_ACCESS_BOTH):
    """The holder creates and opens a file; a second client opens it. Returns both sessions, the file handle and the
    open stateids and open-result flags."""
    name = env.testname(t)
    holder = env.c1.new_client_session(b'%s_holder' % name)
    res = create_file(holder, name)
    check(res, msg='holder creates and opens the file')
    fh, holder_open = res.resarray[-1].object, res.resarray[-2].stateid
    prober = env.c1.new_client_session(b'%s_prober' % name)
    res = open_file(prober, name, access=prober_access)
    check(res, msg='prober opens the file')
    return holder, prober, fh, holder_open, res.resarray[-2].stateid, res.resarray[-2].rflags


def testDeniedNamesHolder(t, env):
    """A LOCKT and a LOCK that conflict with a held WRITE lock are denied, and the reply names the holder's lock:
    its offset, length, type, lock owner and client.

    FLAGS: brlock
    CODE: LOCK_DENIAL_HOLDER
    """
    holder, prober, fh, holder_open, prober_open, _ = _holder_and_prober(t, env)
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 100, 100), msg='holder write-locks [100, 200)')
    expected = (100, 100, WRITE_LT, holder.client.clientid, b'holder_lo')
    for what, res in (('LOCKT', _lockt(prober, fh, b'prober_lo', WRITE_LT, 150, 100)),
                      ('LOCK', _new_lock(prober, fh, prober_open, b'prober_lo', WRITE_LT, 150, 100))):
        check(res, NFS4ERR_DENIED, msg='%s of [150, 250) over the holder\'s [100, 200)' % what)
        d = res.resarray[-1]
        got = (d.offset, d.length, d.locktype, d.owner.clientid, d.owner.owner)
        if got != expected:
            fail('%s denial names (offset, length, type, clientid, owner) %r, the holder is %r' % (what, got, expected))


def testSilentHolderReleased(t, env):
    """A holder that stops renewing keeps its lock for at least --lockholdmin seconds and loses it within
    --lockreleasemax seconds of going silent.

    FLAGS: brlock
    CODE: LOCK_SILENT_HOLDER
    """
    holder, prober, fh, holder_open, prober_open, _ = _holder_and_prober(t, env)
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100), msg='holder write-locks [0, 100)')
    silent_at = time.time()
    release_max = _release_max(env, _lease(prober))
    if env.opts.lockholdmin:
        env.sleep(env.opts.lockholdmin, 'holder silent for --lockholdmin')
        check(_new_lock(prober, fh, prober_open, b'prober_lo', WRITE_LT, 0, 100), NFS4ERR_DENIED,
              msg='prober LOCK %d s after the holder went silent' % env.opts.lockholdmin)
    while True:
        res = _new_lock(prober, fh, prober_open, b'prober_lo', WRITE_LT, 0, 100)
        waited = time.time() - silent_at
        if res.status == NFS4_OK:
            env.sleep(0, 'prober granted %d s after the holder went silent' % waited)
            return
        check(res, NFS4ERR_DENIED, msg='prober LOCK while the silent holder may still hold the lock')
        if waited > release_max:
            fail('silent holder\'s lock still held %d s after it went silent (max %d s)' % (waited, release_max))
        time.sleep(POLL)


def testRenewingHolderKept(t, env):
    """A holder that sends nothing but SEQUENCE keeps its lock for longer than --lockreleasemax seconds.

    FLAGS: brlock
    CODE: LOCK_RENEWING_HOLDER
    """
    holder, prober, fh, holder_open, _, _ = _holder_and_prober(t, env)
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100), msg='holder write-locks [0, 100)')
    lease = _lease(holder)
    renew = max(lease // 3, 1)
    start = time.time()
    while time.time() - start < _release_max(env, lease) + 15:
        check(holder.compound([]), msg='holder SEQUENCE-only renewal')
        check(_lockt(prober, fh, b'prober_lo', WRITE_LT, 0, 100), NFS4ERR_DENIED,
              msg='prober LOCKT %d s into the holder\'s renew-only period' % (time.time() - start))
        time.sleep(renew)


def testWaiterNotified(t, env):
    """The server offers CB_NOTIFY_LOCK at OPEN and sends it to a client whose blocking LOCK was denied, when the
    holder unlocks.

    FLAGS: brlock
    CODE: LOCK_NOTIFY_WAITER
    """
    holder, prober, fh, holder_open, prober_open, rflags = _holder_and_prober(t, env)
    if not rflags & OPEN4_RESULT_MAY_NOTIFY_LOCK:
        fail('OPEN does not set OPEN4_RESULT_MAY_NOTIFY_LOCK (rflags 0x%x)' % rflags)
    notified = threading.Event()

    def pre_hook(arg, env):
        env.notify = notified.set

    prober.client.cb_pre_hook(OP_CB_NOTIFY_LOCK, pre_hook)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='holder write-locks [0, 100)')
    check(_new_lock(prober, fh, prober_open, b'prober_lo', WRITEW_LT, 0, 100), NFS4ERR_DENIED,
          msg='prober blocking LOCK while held')
    check(holder.compound([op.putfh(fh), op.locku(WRITE_LT, 0, res.resarray[-1].lock_stateid, 0, 100)]),
          msg='holder unlocks')
    if not notified.wait(5):
        fail('no CB_NOTIFY_LOCK within 5 s of the holder\'s unlock')


def testFreeAndCloseWithLocksHeld(t, env):
    """FREE_STATEID of a lock stateid and CLOSE of its open, while the lock is held, are refused with LOCKS_HELD;
    after LOCKU both succeed.

    FLAGS: brlock
    CODE: LOCK_CLOSE_HELD
    """
    holder, _, fh, holder_open, _, _ = _holder_and_prober(t, env)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='holder write-locks [0, 100)')
    lock_stateid = res.resarray[-1].lock_stateid
    check(holder.compound([op.free_stateid(lock_stateid)]), NFS4ERR_LOCKS_HELD, msg='FREE_STATEID with the lock held')
    check(holder.compound([op.putfh(fh), op.close(0, holder_open)]), NFS4ERR_LOCKS_HELD, msg='CLOSE with the lock held')
    res = holder.compound([op.putfh(fh), op.locku(WRITE_LT, 0, lock_stateid, 0, 100)])
    check(res, msg='LOCKU')
    check(holder.compound([op.free_stateid(res.resarray[-1].lock_stateid)]), msg='FREE_STATEID after LOCKU')
    check(holder.compound([op.putfh(fh), op.close(0, holder_open)]), msg='CLOSE after LOCKU')


def testDowngradeWithWaiter(t, env):
    """The holder downgrades its WRITE lock to READ while another client's blocking WRITE waits: the downgrade is
    granted, and a READ from the other client is then granted too.

    FLAGS: brlock
    CODE: LOCK_DOWNGRADE_WAITER
    """
    holder, prober, fh, holder_open, prober_open, _ = _holder_and_prober(t, env)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='holder write-locks [0, 100)')
    check(_new_lock(prober, fh, prober_open, b'prober_lo', WRITEW_LT, 0, 100), NFS4ERR_DENIED,
          msg='prober blocking WRITE while held')
    check(_relock(holder, fh, res.resarray[-1].lock_stateid, READ_LT, 0, 100), msg='holder downgrades to READ')
    check(_lockt(prober, fh, b'prober_lo2', READ_LT, 0, 100), msg='prober LOCKT READ after the downgrade')


ALL_ONES = NFS4_UINT64_MAX
SIGN_BIT = 1 << 63


def _locku(sess, fh, lock_stateid, offset, length):
    return sess.compound([op.putfh(fh), op.locku(WRITE_LT, 0, lock_stateid, offset, length)])


def _range_honoured(prober, fh, offset, length, inside, outside):
    """The holder's lock on [offset, offset + length) was granted: a prober LOCKT at inside is denied and names that
    range, a LOCKT at outside is free."""
    res = _lockt(prober, fh, b'prober_lo', WRITE_LT, inside, 1)
    check(res, NFS4ERR_DENIED, msg='prober LOCKT at %d, inside the held range' % inside)
    d = res.resarray[-1]
    if (d.offset, d.length) != (offset, length):
        fail('denial names range (%d, %d), the holder locked (%d, %d)' % (d.offset, d.length, offset, length))
    check(_lockt(prober, fh, b'prober_lo', WRITE_LT, outside, 1), msg='prober LOCKT at %d, outside the held range'
          % outside)


def _lock_or_bad_range(t, env, offset, length, inside, outside):
    holder, prober, fh, holder_open, _, _ = _holder_and_prober(t, env)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, offset, length)
    check(res, [NFS4_OK, NFS4ERR_BAD_RANGE], msg='LOCK (%d, %d)' % (offset, length))
    if res.status == NFS4_OK:
        _range_honoured(prober, fh, offset, length, inside, outside)
        check(_locku(holder, fh, res.resarray[-1].lock_stateid, offset, length), msg='LOCKU (%d, %d)' % (offset, length))


def testZeroLength(t, env):
    """LOCK, LOCKT and LOCKU with length 0 are refused with INVAL.

    FLAGS: brlock brlock_neg
    CODE: LOCK_ZERO_LENGTH
    """
    holder, _, fh, holder_open, _, _ = _holder_and_prober(t, env)
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 0), NFS4ERR_INVAL, msg='LOCK length 0')
    check(_lockt(holder, fh, b'other_lo', WRITE_LT, 0, 0), NFS4ERR_INVAL, msg='LOCKT length 0')
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='LOCK [0, 100)')
    check(_locku(holder, fh, res.resarray[-1].lock_stateid, 0, 0), NFS4ERR_INVAL, msg='LOCKU length 0')


def testRangeOverflow(t, env):
    """LOCK, LOCKT and LOCKU whose offset + length passes 2^64 are refused with INVAL.

    FLAGS: brlock brlock_neg
    CODE: LOCK_RANGE_OVERFLOW
    """
    holder, _, fh, holder_open, _, _ = _holder_and_prober(t, env)
    offset = ALL_ONES - 50
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, offset, 100), NFS4ERR_INVAL,
          msg='LOCK past 2^64')
    check(_lockt(holder, fh, b'other_lo', WRITE_LT, offset, 100), NFS4ERR_INVAL, msg='LOCKT past 2^64')
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='LOCK [0, 100)')
    check(_locku(holder, fh, res.resarray[-1].lock_stateid, offset, 100), NFS4ERR_INVAL, msg='LOCKU past 2^64')


def testOffsetAtSignBit(t, env):
    """A lock at offset 2^63, negative as a signed 64-bit value, is granted or refused with BAD_RANGE. If granted, it
    conflicts only inside itself: nothing wraps to offset 0.

    FLAGS: brlock brlock_neg
    CODE: LOCK_OFFSET_SIGN_BIT
    """
    _lock_or_bad_range(t, env, SIGN_BIT, 100, SIGN_BIT + 50, 50)


def testRangeAcrossSignBit(t, env):
    """A lock from 2^63 - 50 to 2^63 + 50 is granted or refused with BAD_RANGE. If granted, it conflicts on both sides
    of 2^63 and nowhere below it.

    FLAGS: brlock brlock_neg
    CODE: LOCK_RANGE_SIGN_BIT
    """
    _lock_or_bad_range(t, env, SIGN_BIT - 50, 100, SIGN_BIT + 10, SIGN_BIT - 60)


def testLengthAtSignBit(t, env):
    """A lock of length 2^63 from offset 0, negative as a signed length, is granted or refused with BAD_RANGE. If
    granted, it ends at 2^63.

    FLAGS: brlock brlock_neg
    CODE: LOCK_LENGTH_SIGN_BIT
    """
    _lock_or_bad_range(t, env, 0, SIGN_BIT, SIGN_BIT - 1, SIGN_BIT + 1)


def testToEndOfFile(t, env):
    """A lock with length all ones runs to the end of the file: it conflicts at 2^62 and at 2^64 - 2, the denial
    reports length all ones, and it leaves the bytes before it free.

    FLAGS: brlock brlock_neg
    CODE: LOCK_TO_EOF
    """
    holder, prober, fh, holder_open, _, _ = _holder_and_prober(t, env)
    check(_new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 1000, ALL_ONES), msg='LOCK [1000, EOF)')
    _range_honoured(prober, fh, 1000, ALL_ONES, 1 << 62, 999)
    _range_honoured(prober, fh, 1000, ALL_ONES, ALL_ONES - 1, 0)


def testWriteLockOnReadOpen(t, env):
    """A WRITE lock through a read-only open is refused with OPENMODE.

    FLAGS: brlock brlock_neg
    CODE: LOCK_READ_OPEN_WRITE
    """
    _, prober, fh, _, prober_open, _ = _holder_and_prober(t, env, prober_access=OPEN4_SHARE_ACCESS_READ)
    check(_new_lock(prober, fh, prober_open, b'prober_lo', WRITE_LT, 0, 100), NFS4ERR_OPENMODE,
          msg='WRITE lock through a read-only open')


def testOtherClientsStateid(t, env):
    """LOCK with another client's open stateid, and LOCKU with another client's lock stateid, are refused with
    BAD_STATEID, and the other client's lock stays held.

    FLAGS: brlock brlock_neg
    CODE: LOCK_FOREIGN_STATEID
    """
    holder, prober, fh, holder_open, _, _ = _holder_and_prober(t, env)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='holder write-locks [0, 100)')
    check(_new_lock(prober, fh, holder_open, b'prober_lo', WRITE_LT, 200, 100), NFS4ERR_BAD_STATEID,
          msg='prober LOCK with the holder\'s open stateid')
    check(_locku(prober, fh, res.resarray[-1].lock_stateid, 0, 100), NFS4ERR_BAD_STATEID,
          msg='prober LOCKU with the holder\'s lock stateid')
    check(_lockt(prober, fh, b'prober_lo', WRITE_LT, 0, 100), NFS4ERR_DENIED, msg='holder\'s lock still held')


def testUnlockUnheldRange(t, env):
    """LOCKU of a range the lock owner never locked succeeds and leaves its held range locked.

    FLAGS: brlock brlock_neg
    CODE: LOCKU_UNHELD_RANGE
    """
    holder, prober, fh, holder_open, _, _ = _holder_and_prober(t, env)
    res = _new_lock(holder, fh, holder_open, b'holder_lo', WRITE_LT, 0, 100)
    check(res, msg='holder write-locks [0, 100)')
    check(_locku(holder, fh, res.resarray[-1].lock_stateid, 500, 100), msg='LOCKU of the never-locked [500, 600)')
    check(_lockt(prober, fh, b'prober_lo', WRITE_LT, 0, 100), NFS4ERR_DENIED, msg='[0, 100) still held')
