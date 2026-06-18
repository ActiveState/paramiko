# Copyright (C) 2026  Jeff Forcier <jeff@bitprophet.org>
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
Regression tests for the removal of SHA-1 (ssh-rsa) RSA signing/verification
support (CVE-2026-44405 / GHSA-r374-rxx8-8654 / CWE-327).

RSA keys must still be usable (via rsa-sha2-256/512) and ssh-rsa keys must
still be *readable*; we only refuse to produce or accept SHA-1 RSA signatures
and no longer advertise/negotiate the ssh-rsa algorithm.
"""

import threading
import unittest

from paramiko import RSAKey, Transport
from paramiko.message import Message

from .util import _support
from .loop import LoopSocket
from .test_transport import NullServer


class RSASHA1RemovalTest(unittest.TestCase):
    def tearDown(self):
        for t in getattr(self, "_transports", []):
            t.close()

    # --- static surface -------------------------------------------------

    def test_sha1_not_in_rsakey_hashes(self):
        self.assertNotIn("ssh-rsa", RSAKey.HASHES)
        self.assertNotIn("ssh-rsa-cert-v01@openssh.com", RSAKey.HASHES)
        # SHA-2 variants are still present.
        self.assertIn("rsa-sha2-256", RSAKey.HASHES)
        self.assertIn("rsa-sha2-512", RSAKey.HASHES)

    def test_ssh_rsa_not_advertised(self):
        self.assertNotIn("ssh-rsa", Transport._preferred_keys)
        self.assertNotIn("ssh-rsa", Transport._preferred_pubkeys)
        # RSA is still offered via SHA-2.
        self.assertIn("rsa-sha2-512", Transport._preferred_keys)
        self.assertIn("rsa-sha2-256", Transport._preferred_pubkeys)

    def test_ssh_rsa_keys_still_readable(self):
        # Loading an existing ssh-rsa key must still work (we only drop SHA-1
        # signing/verification, not key parsing).
        key = RSAKey.from_private_key_file(_support("test_rsa.key"))
        self.assertTrue(key.can_sign())
        # And transport can still map the ssh-rsa blob type to RSAKey.
        self.assertIs(Transport._key_info["ssh-rsa"], RSAKey)

    # --- signing / verification behaviour -------------------------------

    def test_default_signature_is_sha2_not_sha1(self):
        key = RSAKey.from_private_key_file(_support("test_rsa.key"))
        # No explicit algorithm -> must NOT fall back to ssh-rsa/SHA-1.
        m = key.sign_ssh_data(b"hello world")
        m.rewind()
        self.assertEqual(m.get_text(), "rsa-sha2-512")

    def test_sha2_sign_verify_roundtrip(self):
        key = RSAKey.from_private_key_file(_support("test_rsa.key"))
        for algo in ("rsa-sha2-256", "rsa-sha2-512"):
            sig = key.sign_ssh_data(b"some data", algo)
            sig.rewind()
            self.assertTrue(key.verify_ssh_sig(b"some data", sig))

    def test_ssh_rsa_sha1_signature_is_rejected(self):
        # A signature blob claiming the ssh-rsa (SHA-1) algorithm must be
        # refused, since that identifier is no longer in HASHES.
        key = RSAKey.from_private_key_file(_support("test_rsa.key"))
        forged = Message()
        forged.add_string("ssh-rsa")
        forged.add_string(b"\x00" * 256)
        forged.rewind()
        self.assertFalse(key.verify_ssh_sig(b"some data", forged))

    # --- end-to-end handshake -------------------------------------------

    def test_rsa_hostkey_handshake_uses_sha2(self):
        socks = LoopSocket()
        sockc = LoopSocket()
        sockc.link(socks)
        tc = Transport(sockc)
        ts = Transport(socks)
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
        self.assertTrue(tc.is_authenticated())
        # The negotiated RSA host-key algorithm must be a SHA-2 variant.
        self.assertIn(ts.host_key_type, ("rsa-sha2-256", "rsa-sha2-512"))
        self.assertNotEqual(ts.host_key_type, "ssh-rsa")


if __name__ == "__main__":
    unittest.main()
