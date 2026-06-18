# Copyright (C) 2024  Jeff Forcier <jeff@bitprophet.org>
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
# 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA.

"""
Regression tests for the "strict kex" mitigation of the Terrapin attack
(CVE-2023-48795), backported from upstream paramiko 3.4.0.
"""

import threading
import unittest

from paramiko import MessageOrderError, RSAKey, SSHException, Transport
from paramiko.common import MSG_IGNORE
from paramiko.packet import Packetizer

from .util import _support
from .loop import LoopSocket
from .test_transport import NullServer


class TerrapinStrictKexTest(unittest.TestCase):
    def tearDown(self):
        for t in getattr(self, "_transports", []):
            t.close()

    def _handshake(self, client_strict=True, server_strict=True):
        socks = LoopSocket()
        sockc = LoopSocket()
        sockc.link(socks)
        tc = Transport(sockc, strict_kex=client_strict)
        ts = Transport(socks, strict_kex=server_strict)
        self._transports = [tc, ts]
        host_key = RSAKey.from_private_key_file(_support("test_rsa.key"))
        public_host_key = RSAKey(data=host_key.asbytes())
        ts.add_server_key(host_key)
        event = threading.Event()
        ts.start_server(event, NullServer())
        tc.connect(
            hostkey=public_host_key,
            username="slowdive",
            password="pygmalion",
        )
        event.wait(1.0)
        self.assertTrue(event.is_set())
        self.assertTrue(ts.is_active())
        return tc, ts

    # --- unit-level mechanics -------------------------------------------

    def test_MessageOrderError_is_an_SSHException(self):
        self.assertTrue(issubclass(MessageOrderError, SSHException))

    def test_strict_kex_advertised_by_default(self):
        t = Transport(LoopSocket())
        self.assertTrue(t.advertise_strict_kex)
        self.assertFalse(t.agreed_on_strict_kex)

    def test_strict_kex_can_be_disabled(self):
        t = Transport(LoopSocket(), strict_kex=False)
        self.assertFalse(t.advertise_strict_kex)

    def test_can_override_packetizer_used(self):
        class MyPacketizer(Packetizer):
            pass

        self.assertIs(
            Transport(sock=LoopSocket()).packetizer.__class__, Packetizer
        )
        tweaked = Transport(sock=LoopSocket(), packetizer_class=MyPacketizer)
        self.assertIs(tweaked.packetizer.__class__, MyPacketizer)

    def test_enforce_strict_kex_raises_during_initial_kex(self):
        t = Transport(LoopSocket())
        t.agreed_on_strict_kex = True
        t.initial_kex_done = False
        self.assertRaises(
            MessageOrderError, t._enforce_strict_kex, MSG_IGNORE
        )

    def test_enforce_strict_kex_noop_when_not_strict(self):
        t = Transport(LoopSocket())
        t.agreed_on_strict_kex = False
        t.initial_kex_done = False
        # Should not raise.
        t._enforce_strict_kex(MSG_IGNORE)

    def test_enforce_strict_kex_noop_after_initial_kex(self):
        t = Transport(LoopSocket())
        t.agreed_on_strict_kex = True
        t.initial_kex_done = True
        # Should not raise once initial kex is complete.
        t._enforce_strict_kex(MSG_IGNORE)

    def test_packetizer_seqno_reset_helpers(self):
        p = Packetizer(LoopSocket())
        # Poke the name-mangled counters then reset them.
        p._Packetizer__sequence_number_in = 5
        p._Packetizer__sequence_number_out = 7
        p.reset_seqno_in()
        p.reset_seqno_out()
        self.assertEqual(p._Packetizer__sequence_number_in, 0)
        self.assertEqual(p._Packetizer__sequence_number_out, 0)

    def test_seqno_rollover_during_initial_kex_raises(self):
        p = Packetizer(LoopSocket())
        self.assertFalse(p._initial_kex_done)
        # Simulate being one increment away from rollover before initial kex.
        p._Packetizer__sequence_number_out = 0xFFFFFFFF
        self.assertRaises(SSHException, p.send_message, _DummyMessage())

    # --- end-to-end handshake -------------------------------------------

    def test_strict_kex_agreed_after_handshake(self):
        tc, ts = self._handshake()
        self.assertTrue(tc.agreed_on_strict_kex)
        self.assertTrue(ts.agreed_on_strict_kex)
        # Sanity: the connection actually authenticated.
        self.assertTrue(tc.is_authenticated())

    def test_strict_kex_not_agreed_when_client_disables(self):
        tc, ts = self._handshake(client_strict=False)
        self.assertFalse(tc.agreed_on_strict_kex)
        self.assertFalse(ts.agreed_on_strict_kex)


class _DummyMessage(object):
    """Minimal stand-in carrying just enough for Packetizer.send_message."""

    def asbytes(self):
        # 1 byte payload; Packetizer pads/frames it. Content is irrelevant
        # because the seqno rollover check fires before write_all completes.
        return b"\x00"


if __name__ == "__main__":
    unittest.main()
