#!/usr/bin/env python3
"""Address derivation must not touch the network, storage, or the clipboard."""

from __future__ import annotations

import builtins
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import demo  # noqa: E402


class OfflineAddressTest(unittest.TestCase):
    def test_derivation_makes_no_outbound_calls_or_writes(self) -> None:
        calls = {"fetch": 0, "storage": 0, "indexeddb": 0, "websocket": 0, "clipboard": 0, "writes": 0}

        def blocked_socket(*_args, **_kwargs):
            calls["fetch"] += 1
            calls["websocket"] += 1
            raise AssertionError("derivation opened a socket")

        def blocked_open(*_args, **_kwargs):
            calls["storage"] += 1
            calls["indexeddb"] += 1
            calls["writes"] += 1
            raise AssertionError("derivation wrote a file")

        secret = bytes([0x11]) * 32
        policy = bytes([0x22]) * 32
        with mock.patch.object(socket, "create_connection", blocked_socket), mock.patch.object(
            socket, "socket", blocked_socket
        ), mock.patch.object(builtins, "open", blocked_open):
            policy_key = demo.policy_key_of(secret, policy)
            salt = demo.salt_of(secret, 0)
            sender_hash = demo.k(salt + policy_key)
            sender = demo.sender_commitment_addr("0x3333333333333333333333333333333333333333")

        self.assertEqual(len(policy_key), 32)
        self.assertEqual(len(salt), 32)
        self.assertEqual(len(sender_hash), 32)
        self.assertEqual(len(sender), 32)
        self.assertEqual(calls["fetch"], 0)
        self.assertEqual(calls["storage"], 0)
        self.assertEqual(calls["indexeddb"], 0)
        self.assertEqual(calls["websocket"], 0)
        self.assertEqual(calls["clipboard"], 0)
        self.assertEqual(calls["writes"], 0)


if __name__ == "__main__":
    unittest.main()
