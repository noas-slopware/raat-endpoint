# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake Roon Core for the tests, and the private networks it runs in.

It behaves like the Core does towards RAAT servers, as far as the endpoint can
tell (RAAT-PROTOCOL.md 4, 5.1, 5.2, 15):

- A fresh Core knows no endpoint. It sends its SOOD query at start and once
  more 5 s later, to the multicast group and to the subnet broadcast address,
  and then stays silent. After that only an endpoint's announce can introduce it.
- A discovered endpoint gets a manager connection; it is forgotten after five
  failed attempts (500 ms, growing by 1.5), and retried 500 ms after a loss.
- Every connection starts with LL_BEGIN_KEEPALIVE 2000/10000 and a keepalive
  every 2 s.
- enable_device subscription ids start over with every Core process.

The script it loads is ours (the Core's own are not in this repository): it
sets the output up, plays a known pattern and reports each step.
"""
import contextlib
import json
import os
import select
import socket
import struct
import subprocess
import threading
import time
import uuid

SERVICE_ID = 'd7634b85-8190-470f-aa51-6cb5538dc1b9'
GROUP, SOOD_PORT = '239.255.90.90', 9003
REQUEST, RESPONSE, KEEPALIVE, BEGIN_KA = 0x80000001, 0x80000002, 0x80000003, 0x80000004
PATTERN = bytes(range(1, 101)) * 40  # 1000 frames of 16-bit stereo, never silent

SCRIPT = '''
local fmt = { sample_type = "pcm", sample_rate = 44100, bits_per_sample = 16, channels = 2 }
local token, st
local function say(s) raat.session.send_message(2, s) end
table.insert(raat.session.message_handlers, function(typ, body)
  raat.output.setup(fmt, {
    on_setup = function(ok, tok)
      if not ok then say("setup failed: " .. tostring(tok)) return end
      token = tok
      st = stream.new(fmt, 44100)
      st:write(0, 0, 0, body, #body // 4)
      raat.output.start(token, raat.output.get_local_time(token) + 200000000, 0, st)
      say("playing")
    end,
    on_output_lost = function() token = nil; say("lost") end,
  })
end)
table.insert(raat.session.shutdown_handlers, function()
  if token then raat.output.teardown(token) end
end)
'''


def sood_pack(kind, kv):
    out = bytearray(b'SOOD\x02' + kind)
    for k, v in kv.items():
        out += bytes([len(k)]) + k.encode()
        out += b'\xff\xff' if v is None else struct.pack('>H', len(v)) + v.encode()
    return bytes(out)


def sood_parse(p):
    """(kind, dict), or None when the packet is not SOOD."""
    if p[:5] != b'SOOD\x02':
        return None
    off, kv = 6, {}
    while off < len(p):
        kl = p[off]
        k = p[off + 1:off + 1 + kl].decode()
        off += 1 + kl
        vl = struct.unpack('>H', p[off:off + 2])[0]
        off += 2
        if vl == 0xFFFF:
            kv[k] = None
        else:
            kv[k] = p[off:off + vl].decode()
            off += vl
    return p[5:6], kv


class Netns:
    """A network namespace, kept by a child that dies with this process."""

    def __init__(self):
        self.proc = subprocess.Popen(['unshare', '-n', 'sh', '-c', 'echo; exec cat'],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.proc.stdout.readline()
        self.pid = self.proc.pid
        self.fd = os.open(f'/proc/{self.pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        self.ip('link set lo up')

    def ip(self, args, check=True):
        subprocess.run(['nsenter', f'--net=/proc/{self.pid}/ns/net', 'ip', *args.split()],
                       check=check, capture_output=not check)

    def run(self, cmd, **kw):
        return subprocess.Popen(['nsenter', f'--net=/proc/{self.pid}/ns/net', *cmd], **kw)

    @contextlib.contextmanager
    def entered(self):
        """Sockets this thread opens inside the block belong to the namespace."""
        back = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.setns(self.fd, os.CLONE_NEWNET)
            yield
        finally:
            os.setns(back, os.CLONE_NEWNET)
            os.close(back)

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()
        os.close(self.fd)


class Conn:
    """One LL connection of the Core."""

    def __init__(self, sock):
        self.s = sock
        self.buf = b''
        self.rid = 0
        self.next_ka = time.monotonic() + 2
        self.last_rx = time.monotonic()
        self.send(BEGIN_KA, struct.pack('>II', 2000, 10000))
        self.send(KEEPALIVE, b'')

    def send(self, typ, body):
        self.s.sendall(struct.pack('>II', 8 + len(body), typ) + body)

    def request(self, obj):
        self.rid += 1
        self.send(REQUEST, struct.pack('>I', self.rid) + json.dumps(obj).encode())

    def frames(self):
        d = self.s.recv(65536)
        if not d:
            raise ConnectionResetError('closed by the endpoint')
        self.last_rx = time.monotonic()
        self.buf += d
        while len(self.buf) >= 8:
            total, typ = struct.unpack('>II', self.buf[:8])
            if len(self.buf) < total:
                break
            body, self.buf = self.buf[8:total], self.buf[total:]
            if typ != KEEPALIVE:
                yield typ, body


class FakeCore:
    """One Core process, from start to exit. A restart is a new object."""

    def __init__(self, ns, addr, bcast, play=True, name='core', queries=(0, 5)):
        self.ns, self.addr, self.bcast, self.play, self.name = ns, addr, bcast, play, name
        self.t0 = time.monotonic()
        self.queries = [self.t0 + q for q in queries]
        self.known = {}     # unique_id -> state of that endpoint
        self.events = []    # (seconds, text)
        self.tids = set()
        self.sub = 0
        self.stop = threading.Event()
        self.cond = threading.Condition()
        self.udp = []
        with ns.entered():
            self._open_udp()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    # ---- control, from the test

    def wait(self, text, timeout, after=0):
        """Wait for an event starting with text, beyond the first `after` ones;
        returns its time or None."""
        end = time.monotonic() + timeout
        with self.cond:
            while True:
                for t, e in self.events[after:]:
                    if e.startswith(text):
                        return t
                left = end - time.monotonic()
                if left <= 0:
                    return None
                self.cond.wait(left)

    def exit(self):
        """The process ends: the kernel closes every socket."""
        self.stop.set()
        self.th.join()
        for ep in self.known.values():
            for c in (ep['mgr'], ep['dev']):
                if c:
                    c.s.close()
        for s in self.udp:
            s.close()

    # ---- the Core

    def log(self, text):
        with self.cond:
            self.events.append((round(time.monotonic() - self.t0, 2), text))
            self.cond.notify_all()

    def _open_udp(self):
        self.rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.rx.bind(('0.0.0.0', SOOD_PORT))
        self.rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                           socket.inet_aton(GROUP) + socket.inet_aton(self.addr))
        self.tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        self.tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.addr))
        self.tx.bind(('0.0.0.0', 0))
        self.udp = [self.rx, self.tx]

    def _query(self):
        tid = str(uuid.uuid4())
        self.tids.add(tid)
        pkt = sood_pack(b'Q', {'service_id': SERVICE_ID, '_tid': tid})
        for dst in (GROUP, self.bcast):
            with contextlib.suppress(OSError):
                self.tx.sendto(pkt, (dst, SOOD_PORT))
        self.log('query')

    def _sood(self, sock):
        pkt, src = sock.recvfrom(4096)
        m = sood_parse(pkt)
        if not m or m[1].get('service_id') != SERVICE_ID or 'tcp_port' not in m[1]:
            return
        kind, kv = m
        if kind == b'Q':
            if kv.get('_tid') in self.tids:
                return
            self.tids.add(kv.get('_tid'))
            self.log('announce heard')
        elif kv.get('_tid') not in self.tids:
            return
        else:
            self.log('response')
        where = (kv.get('_replyaddr', src[0]), int(kv['tcp_port']))
        ep = self.known.get(kv['unique_id'])
        if not ep:
            ep = next((e for e in self.known.values() if e['where'] == where), None)
        if ep:
            ep['where'] = where
            return
        self.log('discovered')
        self.known[kv['unique_id']] = {'where': where, 'mgr': None, 'dev': None, 'tries': 0,
                                       'delay': 0.5, 'at': 0, 'dport': None}

    def _connect(self, addr):
        with self.ns.entered():
            s = socket.socket()
        s.settimeout(2)
        s.connect(addr)
        return Conn(s)

    def _manager(self, uid, ep):
        try:
            ep['mgr'] = self._connect(ep['where'])
        except OSError:
            ep['tries'] += 1
            if ep['tries'] == 5:
                self.log('gave up')
                del self.known[uid]
                return
            ep['at'] = time.monotonic() + ep['delay']
            ep['delay'] *= 1.5
            return
        ep['tries'], ep['delay'] = 0, 0.5
        self.log('manager connected')
        ep['mgr'].request({'request': 'enumerate_devices', 'subscription_id': '0'})

    def _device(self, ep, d):
        if ep['dport'] is None:
            self.sub += 1
            ep['dport'] = 0
            ep['mgr'].request({'request': 'enable_device', 'device_id': d['device_id'],
                               'subscription_id': str(self.sub)})
        port = d.get('discovery_data', {}).get('tcp_port')
        if port and port != ep['dport']:
            ep['dport'] = port
            if ep['dev']:
                ep['dev'].s.close()
            ep['dev'] = self._connect((ep['where'][0], port))
            self.log('device connected')
            ep['dev'].request({'request': 'load_script', 'script': SCRIPT, 'name': 'test.lua'})
            if self.play:
                ep['dev'].send(1, PATTERN)

    def _frame(self, ep, which, typ, body):
        if typ == RESPONSE:
            j = json.loads(body[5:])
            if which == 'mgr':
                for d in j.get('devices', []) + ([j['device']] if 'device' in j else []):
                    self._device(ep, d)
            elif j.get('status') != 'Success':
                self.log(f'script: {j}')
        elif which == 'dev' and typ == 2:
            self.log(body.decode())

    def _lost(self, ep, why):
        self.log(f'lost: {why}')
        for k in ('mgr', 'dev'):
            if ep[k]:
                ep[k].s.close()
                ep[k] = None
        ep['dport'], ep['at'] = None, time.monotonic() + 0.5

    def _run(self):
        while not self.stop.is_set():
            now = time.monotonic()
            while self.queries and now >= self.queries[0]:
                self.queries.pop(0)
                self._query()
            for uid, ep in list(self.known.items()):
                if not ep['mgr'] and now >= ep['at']:
                    self._manager(uid, ep)
            socks = {s: None for s in self.udp}
            for ep in self.known.values():
                for k in ('mgr', 'dev'):
                    if ep[k]:
                        socks[ep[k].s] = (ep, k)
            for s in select.select(list(socks), [], [], 0.05)[0]:
                if not socks[s]:
                    self._sood(s)
                    continue
                ep, k = socks[s]
                if not ep[k] or ep[k].s is not s:
                    continue
                try:
                    for typ, body in ep[k].frames():
                        self._frame(ep, k, typ, body)
                except OSError as e:
                    self._lost(ep, e)
            for ep in self.known.values():
                for k in ('mgr', 'dev'):
                    c = ep[k]
                    if c and now >= c.next_ka:
                        c.next_ka = now + 2
                        try:
                            c.send(KEEPALIVE, b'')
                            if now - c.last_rx > 10:
                                raise TimeoutError('no data for 10 s')
                        except OSError as e:
                            self._lost(ep, e)
                            break
