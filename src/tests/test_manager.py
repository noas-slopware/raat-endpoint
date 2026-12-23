#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""get_device_config against a fixture device, on 127.0.0.1 only.

The Core's Device Setup reads config_info.supported_formats without a null
check, so the endpoint has to list every format of the device there, DSD too.

usage: test_manager.py <raat-endpoint binary>
"""
import json
import re
import socket
import struct
import subprocess
import sys
import tempfile

DEV = 'hw:CARD=T,DEV=0'
FORMATS = [(44100, 16, 2), (192000, 32, 2), (2822400, 1, 2)]


def request(sock, rid, obj):
    body = struct.pack('>I', rid) + json.dumps(obj).encode()
    sock.sendall(struct.pack('>II', 8 + len(body), 0x80000001) + body)
    f = sock.makefile('rb')
    while True:
        total, typ = struct.unpack('>II', f.read(8))
        body = f.read(total - 8)
        if typ == 0x80000002 and struct.unpack('>I', body[:4])[0] == rid:
            return json.loads(body[5:])


with tempfile.TemporaryDirectory() as tmp:
    with open(tmp + '/fixture.json', 'w') as f:
        json.dump({'devices': [{'device_id': DEV, 'name': 'Test', 'card_id': 'T', 'longname': 'T',
                                'supported_formats': ','.join('%d/%d/%d' % x for x in FORMATS)}]}, f)
    p = subprocess.Popen([sys.argv[1], '-d', tmp + '/data', '--fixture', tmp + '/fixture.json',
                          '--null-sink', tmp, '--bind', '127.0.0.1', '--manager-port', '0',
                          '--sood-port', '0', '--no-multicast'],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        port = int(re.match(r'READY manager_port=(\d+)', p.stdout.readline()).group(1))
        with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
            r = request(s, 1, {'request': 'get_device_config', 'device_id': DEV})
    finally:
        p.terminate()
        p.wait()

want = [{'sample_type': 'dsd' if bits == 1 else 'pcm', 'sample_rate': rate,
         'bits_per_sample': bits, 'channels': ch} for rate, bits, ch in FORMATS]
got = r['config_info']['supported_formats']
key = lambda f: sorted(f.items())
assert r['status'] == 'Success', r
assert sorted(got, key=key) == sorted(want, key=key), got
print('manager test passed: Device Setup gets %d formats' % len(got))
