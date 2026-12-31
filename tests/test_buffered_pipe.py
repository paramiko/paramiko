# Copyright (C) 2006-2007  Robey Pointer <robeypointer@gmail.com>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.

"""
Some unit tests for BufferedPipe.
"""

import threading
import time
import unittest

from paramiko.buffered_pipe import BufferedPipe, PipeTimeout
from paramiko import pipe


def delay_thread(p):
    p.feed("a")
    time.sleep(0.5)
    p.feed("b")
    p.close()


def close_thread(p):
    time.sleep(0.2)
    p.close()


class BufferedPipeTest(unittest.TestCase):
    def test_buffered_pipe(self):
        p = BufferedPipe()
        self.assertTrue(not p.read_ready())
        p.feed("hello.")
        self.assertTrue(p.read_ready())
        data = p.read(6)
        self.assertEqual(b"hello.", data)

        p.feed("plus/minus")
        self.assertEqual(b"plu", p.read(3))
        self.assertEqual(b"s/m", p.read(3))
        self.assertEqual(b"inus", p.read(4))

        p.close()
        self.assertTrue(not p.read_ready())
        self.assertEqual(b"", p.read(1))

    def test_delay(self):
        p = BufferedPipe()
        self.assertTrue(not p.read_ready())
        threading.Thread(target=delay_thread, args=(p,)).start()
        self.assertEqual(b"a", p.read(1, 0.1))
        try:
            p.read(1, 0.1)
            self.assertTrue(False)
        except PipeTimeout:
            pass
        self.assertEqual(b"b", p.read(1, 1.0))
        self.assertEqual(b"", p.read(1))

    def test_close_while_reading(self):
        p = BufferedPipe()
        threading.Thread(target=close_thread, args=(p,)).start()
        data = p.read(1, 1.0)
        self.assertEqual(b"", data)

    def test_read_returns_data_or_eof_when_deadline_expires(self):
        class LateWakeCV:
            def __init__(self, action):
                self._action = action

            def wait(self, timeout=None):
                time.sleep(timeout + 0.02)
                self._action()

        p_data = BufferedPipe()
        p_data._cv = LateWakeCV(lambda: p_data._buffer_frombytes(b"ok"))
        self.assertEqual(b"ok", p_data.read(2, timeout=0.05))

        p_eof = BufferedPipe()
        p_eof._cv = LateWakeCV(lambda: setattr(p_eof, "_closed", True))
        self.assertEqual(b"", p_eof.read(2, timeout=0.05))

        p_timeout = BufferedPipe()
        p_timeout._cv = LateWakeCV(lambda: None)
        with self.assertRaises(PipeTimeout):
            p_timeout.read(2, timeout=0.05)

    def test_or_pipe(self):
        p = pipe.make_pipe()
        p1, p2 = pipe.make_or_pipe(p)
        self.assertFalse(p._set)
        p1.set()
        self.assertTrue(p._set)
        p2.set()
        self.assertTrue(p._set)
        p1.clear()
        self.assertTrue(p._set)
        p2.clear()
        self.assertFalse(p._set)
