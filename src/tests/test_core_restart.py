#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The Core goes away and comes back; the endpoint is never restarted.

usage: test_core_restart.py [--long] [--no-raatflector] <build dir> [scenario...]

Every scenario runs an endpoint and a fake Core (fakecore.py) as two hosts in
private network namespaces, so nothing reaches a real network. The sound goes
to files. Each one first gets the Core to play on the endpoint, then restarts
the Core in its own way, and passes when the new Core finds the endpoint by
itself and the pattern it plays arrives in the output a second time.

--long adds the scenarios that have to wait for timeouts (about 2 minutes).
Without user namespaces the test reports itself as skipped.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakecore import PATTERN, FakeCore, Netns  # noqa: E402

CORE, CORE2, LAN = '192.0.2.20', '192.0.2.21', '192.0.2.255'
ENDPOINT, REMOTE = '192.0.2.10', '198.51.100.10'
FIXTURE = {'devices': [{'device_id': 'hw:CARD=T,DEV=0', 'name': 'Test', 'card_id': 'T',
                        'longname': 'Test', 'supported_formats': '44100/16/2'}]}


class Lan:
    """A switch, with 192.0.2.0/24 behind it. It also routes to a VPN peer."""

    def __init__(self):
        self.sw = Netns()
        self.sw.ip('link add br0 type bridge')
        self.sw.ip('addr add 192.0.2.1/24 dev br0')
        self.sw.ip('link set br0 up')
        self.n = 0

    def host(self, addr):
        ns = Netns()
        self.n += 1
        ns.port = f'p{self.n}'
        self.sw.ip(f'link add {ns.port} type veth peer name eth0 netns {ns.pid}')
        self.sw.ip(f'link set {ns.port} master br0 up')
        ns.ip(f'addr add {addr}/24 brd + dev eth0')
        ns.ip('link set eth0 up')
        ns.ip('route add default via 192.0.2.1')
        return ns

    def vpn_peer(self):
        with self.sw.entered(), open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
            f.write('1')
        ns = Netns()
        self.sw.ip(f'link add vpn type veth peer name eth0 netns {ns.pid}')
        self.sw.ip('addr add 198.51.100.1/24 dev vpn')
        self.sw.ip('link set vpn up')
        ns.ip(f'addr add {REMOTE}/24 brd + dev eth0')
        ns.ip('link set eth0 up')
        ns.ip('route add default via 198.51.100.1')
        return ns

    def unplug(self, ns):
        """The host is gone from one moment to the next, address and MAC included."""
        self.sw.ip(f'link del {ns.port}')


class Run:
    """What one scenario works with."""

    def __init__(self, build, tmp):
        self.build, self.tmp = build, tmp
        self.lan = Lan()
        self.core_ns = self.lan.host(CORE)
        self.procs = []
        self.log = open(tmp + '/log', 'w')
        with open(tmp + '/fixture.json', 'w') as f:
            json.dump(FIXTURE, f)
        os.mkdir(tmp + '/sink')

    def start(self, ns, name, *args, ready='READY'):
        p = ns.run([f'{self.build}/{name}', *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                   stderr=self.log, text=True)
        self.procs.append(p)
        assert p.stdout.readline().startswith(ready), f'{name} did not start'
        return p

    def endpoint(self, ns=None, *args):
        self.ep = self.start(ns or self.lan.host(ENDPOINT), 'raat-endpoint', '-v',
                             '-d', self.tmp + '/data', '--fixture', self.tmp + '/fixture.json',
                             '--null-sink', self.tmp + '/sink', *args)

    def library(self, ns=None, *args):
        self.ep = self.start(ns or self.lan.host(ENDPOINT), 'libhost', self.tmp + '/data',
                             self.tmp + '/fixture.json', self.tmp + '/sink', *args)

    def reflector(self, *args):
        return self.start(self.core_ns, 'raatflector', '-v', '--bind', CORE, *args)

    def core(self, ns=None, addr=CORE, within=15, **kw):
        """A Core starts; returns it once it plays."""
        c = FakeCore(ns or self.core_ns, addr, LAN, **kw)
        t = c.wait('playing', within)
        assert t is not None, f'not found and playing within {within} s; the Core saw {c.events}'
        self.took = t
        time.sleep(0.5)
        return c

    def played(self):
        n = 0
        for f in os.listdir(self.tmp + '/sink'):
            with open(f'{self.tmp}/sink/{f}', 'rb') as s:
                n += PATTERN in s.read()
        return n

    def close(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait()
        self.log.close()


SCENARIOS, LONG = {}, set()


def scenario(f):
    SCENARIOS[f.__name__] = f
    return f


def long(f):
    LONG.add(f.__name__)
    return scenario(f)


# ---- same LAN, multicast and broadcast

@scenario
def clean_stop(r):
    """Closed connections, back 2 s later on the same address; twice."""
    r.endpoint()
    for _ in range(3):
        c = r.core()
        c.exit()
        time.sleep(2)
    return 3


@scenario
def queries_lost(r):
    """The new Core's two queries never arrive. Only an announce can help."""
    r.endpoint()
    r.core().exit()
    time.sleep(1)
    r.core(queries=())


@scenario
def vanished_new_mac(r):
    """The Core's host is gone without a FIN and back with another MAC: our
    answers to its queries go to the old one."""
    r.endpoint()
    r.core()
    r.lan.unplug(r.core_ns)
    r.core(r.lan.host(CORE), within=30)


@scenario
def vanished_same_mac(r):
    """Gone without a FIN; the old connections are half-open when it is back."""
    r.endpoint()
    c = r.core()
    r.lan.sw.ip(f'link set {r.core_ns.port} down')
    c.exit()
    time.sleep(3)
    r.lan.sw.ip(f'link set {r.core_ns.port} up')
    r.core(within=30)


@scenario
def vanished_new_address(r):
    r.endpoint()
    r.core()
    r.lan.unplug(r.core_ns)
    r.core(r.lan.host(CORE2), CORE2, within=30)


@scenario
def shared_port(r):
    """Other programs on the endpoint's host listen on UDP 9003 as well."""
    import socket
    ns = r.lan.host(ENDPOINT)
    r.endpoint(ns)
    with ns.entered():
        others = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(3)]
        for s in others:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', 9003))
    r.core().exit()
    r.core()


@long
def away_70s(r):
    r.endpoint()
    r.core().exit()
    time.sleep(70)
    r.core()


# ---- the shared library in a host application

@scenario
def library(r):
    r.library()
    r.core().exit()
    time.sleep(1)
    r.core(queries=())


@scenario
def library_restart(r):
    """The host application restarts the endpoint while the Core is connected:
    the Core must see the connection close and come back at once."""
    r.library()
    c = r.core()
    n = len(c.events)
    # the new instance counts its output files from 1 again
    os.rename(r.tmp + '/sink/sink-1.raw', r.tmp + '/sink/before.raw')
    r.ep.stdin.write('\n')
    r.ep.stdin.flush()
    assert r.ep.stdout.readline() == 'READY\n'
    assert c.wait('playing', 5, after=n) is not None, c.events
    time.sleep(0.5)


# ---- RAATflector: the endpoint is in another network, no multicast between

@scenario
def reflector_clean_stop(r):
    r.reflector('--core-ip', CORE)
    r.endpoint(r.lan.vpn_peer(), '--raatflector', CORE)
    time.sleep(0.5)
    r.core().exit()
    time.sleep(2)
    r.core()


@scenario
def reflector_queries_lost(r):
    r.reflector()
    r.library(r.lan.vpn_peer(), CORE)
    time.sleep(0.5)
    r.core().exit()
    time.sleep(1)
    r.core(queries=())


def _reflector_late(r, *args):
    p = r.reflector(*args)
    r.endpoint(r.lan.vpn_peer(), '--raatflector', CORE)
    time.sleep(0.5)
    c = r.core()
    p.terminate()
    p.wait()
    c.exit()
    c = FakeCore(r.core_ns, CORE, LAN)
    time.sleep(6)  # both queries are out
    r.reflector(*args)
    assert c.wait('playing', 20) is not None, c.events
    time.sleep(0.5)


@scenario
def reflector_late(r):
    """Their host reboots and the reflector is up after the Core has asked. It
    also bound UDP 9003 last, so unicast packets to the Core's port end there."""
    _reflector_late(r, '--core-ip', CORE)


@scenario
def reflector_late_no_core_ip(r):
    """The same, and the new reflector does not know where the Core is."""
    _reflector_late(r)


@long
def reflector_vanished(r):
    """Their host is gone without a FIN and back with everything restarted."""
    p = r.reflector('--core-ip', CORE)
    r.endpoint(r.lan.vpn_peer(), '--raatflector', CORE)
    time.sleep(0.5)
    r.core()
    r.lan.unplug(r.core_ns)
    r.core_ns = r.lan.host(CORE)
    r.reflector('--core-ip', CORE)
    r.core(within=100)


# ----

def available():
    """Whether this kernel lets us have namespaces, bridges and veth pairs."""
    try:
        Lan().host(ENDPOINT)
        return True
    except (OSError, subprocess.CalledProcessError) as e:
        print(f'core restart test skipped: {e}')
        return False


def run(name, build, results):
    with tempfile.TemporaryDirectory(prefix='raat-restart-') as tmp:
        r = Run(build, tmp)
        try:
            want = SCENARIOS[name](r) or 2
            assert r.ep.poll() is None, 'the endpoint died'
            assert r.played() >= want, f'the pattern arrived {r.played()} times, not {want}'
            results[name] = f'ok ({r.took:.1f} s after the Core started)'
        except Exception:
            r.log.flush()
            with open(tmp + '/log') as f:
                results[name] = 'FAILED\n' + traceback.format_exc() + ''.join(f.readlines()[-40:])
        finally:
            r.close()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    build = os.path.abspath(args[0])
    names = args[1:] or [n for n in SCENARIOS if n not in LONG or '--long' in sys.argv]
    if '--no-raatflector' in sys.argv:
        names = [n for n in names if not n.startswith('reflector')]
    if not os.environ.get('RAAT_TEST_NETNS'):
        os.environ['RAAT_TEST_NETNS'] = '1'
        if subprocess.run(['unshare', '-Urn', 'true'], capture_output=True).returncode:
            print('core restart test skipped: no user namespaces here')
            return 0
        os.execvp('unshare', ['unshare', '-Urn', sys.executable, *sys.argv])
    if not available():
        return 0
    results = {}
    threads = [threading.Thread(target=run, args=(n, build, results)) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for n in names:
        print(f'  {n}: {results[n]}')
    bad = sum(not results[n].startswith('ok') for n in names)
    print(f'core restart test: {len(names) - bad} passed, {bad} failed')
    return bad != 0


if __name__ == '__main__':
    sys.exit(main())
