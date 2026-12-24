# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
"""Tailcat between two computers on simulated networks (Linux, as root).

Each scenario has a server, a client, NAT routers and a relay of its own, all in
network namespaces. Nothing reaches the real network.

  lab.py                          every scenario below, four at a time
  lab.py SERVER CLIENT SCENARIO   one; SERVER and CLIENT are cpp or go

  open       both have public addresses
  nat        both are behind their own NAT
  lan        both are on one local network behind the same NAT
  hard       the client's NAT uses a random port for every destination
  hardboth   both NATs do
  cut        like nat, then UDP is blocked during a transfer
  norelay    like nat, then the relay disappears once there is a direct path
  firewall   like lan, but the computers in FIREWALLED (s, c or sc) block a pair of
             ports for good if a packet arrives unrequested, as macOS does
  exit       like nat, and the server is an exit node: the client uses it to reach a
             third computer in the network of the server
  options    like nat, with the options of ping, serve, genkey and forward
  services   like nat, with servers that run commands, and the ways to use a proxy
  perf       like nat, with tests of the throughput
  names      like nat, with servers that have a name in DNS, for ssh and cp
  reconnect  like nat, but over the relay, which restarts while the client uses it

Environment: TAILCAT_CPP, TAILCAT_GO and LAB_RELAY (relay.go) name the programs.
LOGS=1 always prints the logs.
"""
import concurrent.futures, json, os, re, shutil, signal, subprocess, sys, tempfile, time

ALL = """
cpp cpp open
cpp cpp nat
cpp go nat
go cpp nat
cpp cpp lan
cpp go lan
go cpp lan
cpp cpp hard
cpp cpp hardboth
cpp cpp cut
cpp go cut
go cpp cut
cpp cpp norelay
FIREWALLED=c cpp cpp firewall
FIREWALLED=s cpp cpp firewall
FIREWALLED=c go cpp firewall
FIREWALLED=s cpp go firewall
cpp cpp exit
cpp go exit
go cpp exit
cpp cpp options
cpp go options
go cpp options
cpp cpp services
cpp go services
go cpp services
cpp cpp perf
cpp go perf
go cpp perf
cpp cpp names
cpp go names
go cpp names
cpp cpp reconnect
go cpp reconnect
"""


def run_all():
    def one(line):
        words = line.split()
        env = dict(os.environ, **dict(w.split('=') for w in words if '=' in w))
        r = subprocess.run([sys.executable, __file__, *(w for w in words if '=' not in w)],
                           env=env, capture_output=True, text=True)
        print(r.stdout + r.stderr, end='', flush=True)
        return r.returncode == 0
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(one, ALL.split('\n')[1:-1]))
    print(f'{sum(results)} of {len(results)} scenarios passed')
    sys.exit(not all(results))


if len(sys.argv) == 1:
    run_all()
srv, cli, scenario = sys.argv[1:4]
BIN = {'cpp': os.environ['TAILCAT_CPP'], 'go': os.environ['TAILCAT_GO']}
U = f'{os.getpid() % 10000}'
RELAY, INET = '203.0.113.1', f'i{U}'
FIREWALLED = os.environ.get('FIREWALLED', 'sc')
W = tempfile.mkdtemp(prefix='lab.')
spaces, procs = [], []
tag = f'{scenario + (":" + FIREWALLED if scenario == "firewall" else ""):11} {srv:3} server, {cli:3} client'


def sh(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f'FAIL {tag}: {" ".join(args)}: {r.stderr}')
    return r.stdout


def space(name):
    sh('ip', 'netns', 'add', name)
    spaces.append(name)
    sh('ip', '-n', name, 'link', 'set', 'lo', 'up')


def ns(name, *args, **kw):
    return sh('ip', 'netns', 'exec', name, *args, **kw)


def start(name, log, *args):
    f = open(f'{W}/{log}', 'w')
    p = subprocess.Popen(['ip', 'netns', 'exec', name, *args], stdout=f, stderr=f, stdin=subprocess.DEVNULL,
                         env=dict(os.environ, HOME=f'{W}/{name}', XDG_CONFIG_HOME=f'{W}/{name}',
                                  TS_DEBUG_USE_DERP_HTTP='true',
                                  TAILCAT_DERPMAP_URL=f'http://{RELAY}:3340/derpmap.json'))
    procs.append(p)
    return p


def run(name, *args, data='', seconds=30, relay_list=True):
    """Runs a program to its end."""
    env = dict(os.environ, HOME=f'{W}/{name}', XDG_CONFIG_HOME=f'{W}/{name}', TS_DEBUG_USE_DERP_HTTP='true',
               TAILCAT_DERPMAP_URL=f'http://{RELAY}:3340/derpmap.json' if relay_list else 'http://127.0.0.1:1/')
    try:
        return subprocess.run(['ip', 'netns', 'exec', name, *args], input=data, env=env, capture_output=True, text=True,
                              timeout=seconds)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(args, 'timeout', str(e.stdout), str(e.stderr))


checks, bad = [], []


def check(what, ok, shown=''):
    if not ok:
        bad.append(f'{what}: {shown}')
    checks.append(what)


def report():
    print(f'{"FAIL" if bad else "ok  "} {tag}: {len(checks) - len(bad)} of {len(checks)} checks', *bad, sep='\n     ' if bad else '', flush=True)
    return not bad


def try_reconnect():
    names = [f'{i:05}-{"x" * 100}' for i in range(5000)]
    os.mkdir(f'{W}/files')
    for name in names:
        open(f'{W}/files/{name}', 'w').close()
    start(S, 'server', BIN[srv], '--key=new', 'serve', f'--files={W}/files', '9000')
    address = find('server', r'(tc[\w-]{40,})')

    def interrupted(*args, pieces=(), restart=1.0):
        """Runs a client, whose relay ends after some time and is back a second later."""
        global relay
        with open(f'{W}/out', 'w+') as out, open(f'{W}/err', 'w+') as err:
            p = subprocess.Popen(['ip', 'netns', 'exec', C, 'env', 'TS_DEBUG_NEVER_DIRECT_UDP=true', BIN[cli], '--key=new', *args],
                                 stdin=subprocess.PIPE, stdout=out, stderr=err, text=True,
                                 env=dict(os.environ, HOME=f'{W}/{C}', XDG_CONFIG_HOME=f'{W}/{C}', TS_DEBUG_USE_DERP_HTTP='true',
                                          TAILCAT_DERPMAP_URL=f'http://{RELAY}:3340/derpmap.json'))
            procs.append(p)

            def send():
                for piece in pieces:
                    p.stdin.write(piece)
                    p.stdin.flush()
                    time.sleep(.1)
                p.stdin.close()
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                sent = pool.submit(send)
                time.sleep(restart)
                running = p.poll() is None
                relay.kill()
                relay.wait()
                time.sleep(1)
                relay = start(R, 'relay', os.environ['LAB_RELAY'], RELAY, f'{W}/map.json')
                time.sleep(.5)
                try:
                    p.wait(40)
                except subprocess.TimeoutExpired:
                    p.kill()
                failed = sent.exception()
            out.seek(0)
            err.seek(0)
            return running, p.returncode, out.read(), f'{err.read()[-600:]} {failed or ""}'

    pieces = [f'{i:06}' * 5000 for i in range(50)]
    running, code, out, err = interrupted(address, '9000', pieces=['e', *pieces], restart=2)
    check('a pipe', running and code == 0 and out == ''.join(pieces) and 'reconnected to the relay' in err, (running, code, len(out), err))
    running, code, out, err = interrupted('ls', address)
    check('ls', running and code == 0 and sorted(out.split()) == names and 'reconnected to the relay' in err, (running, code, len(out), err))
    return report()


def try_services():
    client_key = f'{W}/client.json'
    public = run(C, BIN[cli], 'genkey', '--client', f'--key={client_key}').stdout.strip()
    me = f'--key={client_key}'

    def serve(name, *args):
        p = start(S, name, BIN[srv], '--key=new', 'serve', *args)
        return p, find(name, r'(tc[\w-]{40,})')

    # The command answers a client that has not finished, and ends before it.
    _, address = serve('exec', '--log', '9000', '--', 'sh', '-c',
                       'read line; echo "$line"; env | grep ^TAILCAT_.*_ | sort')
    r = run(C, BIN[cli], me, address, '1234', data='hi\n' + 'x' * 1_000_000)
    lines = dict(line.split('=', 1) for line in r.stdout.split('\n')[1:-1])
    check('exec', r.stdout.startswith('hi\n') and lines.get('TAILCAT_PEER_KEY') == public and
          lines.get('TAILCAT_LOCAL_ADDR', '').endswith(']:1234') and 'TAILCAT_REMOTE_ADDR' in lines, r)
    r = run(C, BIN[cli], me, address, '9000', data='ehi')
    check('a served port next to exec', r.stdout == 'hi', r)
    check('log of exec', re.search(rf'\[conn\] close peer={public} proto=tcp port=1234 service=exec', read('exec')), read('exec')[-900:])
    data = ''.join(chr(65 + i * 31 % 58) for i in range(3_000_000))
    server, address = serve('cat', 'exec', '--', 'cat')
    r = run(C, BIN[cli], me, address, '1', data=data)
    check('3 MB through exec', r.returncode == 0 and r.stdout == data, r.returncode)

    # SSH sessions that run one command only.
    _, address = serve('ssh', 'no-auth-ssh', '--', 'sh', '-c', 'cat; echo "cmd=$SSH_ORIGINAL_COMMAND $TAILCAT_PEER_KEY"; exit 7')
    r = run(C, BIN[cli], me, 'ssh', address, 'echo', 'hi', data='line\n')
    check('ssh -- command', r.stdout == f'line\ncmd=echo hi {public}\n' and r.returncode == 7, r)
    if cli == 'cpp':
        r = run(C, BIN[cli], me, 'ls', address)
        check('no files next to it', r.returncode == 1 and not r.stdout, r)
    # The command takes its input only after all buffers are full.
    _, address = serve('shell', 'no-auth-ssh')
    r = run(C, BIN[cli], me, 'ssh', address, 'sleep 1; cat', data=data)
    check('3 MB through a slow command over SSH', r.returncode == 0 and r.stdout == data, (r.returncode, len(r.stdout), r.stderr[-200:]))
    r = run(C, 'sh', '-c', f'{BIN[cli]} {me} ssh {address} "head -c 1000000 /dev/zero" | (sleep 2; wc -c)')
    check('output for a client that pauses', r.stdout.strip() == '1000000', r)
    shared = ['ssh', '-o', f'ProxyCommand={BIN[cli]} {me} {address} 22', '-o', 'StrictHostKeyChecking=no',
              '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR', '-o', 'ControlMaster=auto',
              '-o', f'ControlPath={W}/mux', '-o', 'ControlPersist=3', 'x']
    answers = [run(C, *shared, f'cat; exit {i}', data=f'{i}') for i in (1, 2, 3)]
    check('sessions that share a connection', [(r.returncode, r.stdout, r.stderr) for r in answers] ==
          [(1, '1', ''), (2, '2', ''), (3, '3', '')], answers)

    # One proxy, which reaches several servers by their addresses.
    one = serve('one', '--', 'sh', '-c', 'cat; echo " one"')[1]
    two = serve('two', '--', 'sh', '-c', 'cat; echo " two"')[1]
    ask = [sys.executable, '-c', PROXY_USER]
    code = 7 if cli == 'cpp' else 1  # The Go program does not pass on the code of the command.
    r = run(C, BIN[cli], me, 'socks', one, *ask, 'server.tailcat', two, one, two, 'server.tailcat')
    check('socks ADDRESS COMMAND', r.stdout == 'hi one\nhi two\nhi one\nhi two\nhi one\n' and r.returncode == code, r)
    r = run(C, BIN[cli], me, 'socks', *ask, two, one, 'server.tailcat', '127.0.0.1')
    check('socks COMMAND', r.stdout == 'hi two\nhi one\nrefused\nrefused\n' and r.returncode == code, r)
    return report()


def try_names():
    client_key = f'{W}/client.json'
    public = run(C, BIN[cli], 'genkey', '--client', f'--key={client_key}').stdout.strip()
    me = f'--key={client_key}'
    sh('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', f'{W}/id')
    addresses = {}
    for name, *args in (('open', 'no-auth-ssh'), ('keys', f'--ssh-authorized-keys={W}/id.pub', 'ssh'),
                        ('allow', f'--allow={public}', 'no-auth-ssh')):
        start(S, name, BIN[srv], '--key=new', 'serve', *args)
        addresses[f'{name}.test'] = find(name, r'(tc[\w-]{40,})')
    os.makedirs(f'/etc/netns/{C}')
    with open(f'/etc/netns/{C}/resolv.conf', 'w') as f:
        f.write('nameserver 127.0.0.1\n')
    start(C, 'dns', sys.executable, '-c', DNS, json.dumps({k: f'tailcat={v}' for k, v in addresses.items()}))
    time.sleep(.5)

    r = run(C, BIN[cli], me, 'ssh', 'open.test', 'echo', 'hi')
    check('refuses a server that is open to everybody',
          r.returncode not in (0, 'timeout') and not r.stdout and '--skip-dns-safety-check' in r.stderr, r)
    r = run(C, BIN[cli], me, 'ssh', '--skip-dns-safety-check', 'open.test', 'echo', 'hi')
    check('without the check', r.stdout == 'hi\n' and r.returncode == 0, r)
    r = run(C, BIN[cli], me, 'ssh', addresses['open.test'], 'echo', 'hi')
    check('its address, which can be secret', r.stdout == 'hi\n' and r.returncode == 0, r)
    r = run(C, BIN[cli], me, 'ssh', '-i', f'{W}/id', 'keys.test', 'echo', 'hi')
    check('a server that wants an SSH key', r.stdout == 'hi\n' and r.returncode == 0, r)
    r = run(C, BIN[cli], me, 'ssh', 'allow.test', 'echo', 'hi')
    check('a server that does not answer strangers', r.stdout == 'hi\n' and r.returncode == 0, r)
    r = run(C, BIN[cli], me, 'ssh', 'missing.test', 'echo', 'hi')
    check('no such name', r.returncode not in (0, 'timeout') and not r.stdout, r)
    r = run(C, BIN[cli], me, 'cp', f'{W}/id.pub', f'open.test:{W}/copy')
    check('cp', r.returncode == 0 and read('copy') == read('id.pub'), r)
    return report()


def try_perf():
    """Checks that both sides counted the same. How fast it is says nothing here."""
    start(S, 'server', BIN[srv], '--key=new', 'serve', '--log', 'perf')
    address = find('server', r'(tc[\w-]{40,})')
    me = '--key=new'
    size, rate = r' +\S+ [KMG]?B', r' +\S+ [KMG]?bit/s'

    r = run(C, BIN[cli], me, 'perf', '--time=1s', '--interval=250ms', address)
    lines = r.stdout.split('\n')
    check('TCP', r.returncode == 0 and '# path: direct via 203.' in r.stderr and
          lines[0] == 'TCP, client -> server, 1 stream, 1s' and
          re.search(rf'^\[ +0\.\ds\]  sent{size}{rate}', r.stdout, re.M) and
          re.search(rf'^sent{size} in +1\.\ds{rate}$', r.stdout, re.M) and
          re.search(rf'^received{size} in +\S+s{rate}$', r.stdout, re.M) and
          re.search(r'^rtt under load  min \S+  avg \S+  max \S+  \(\d+ samples\)$', r.stdout, re.M), r)

    def counts(what, *args):
        r = run(C, BIN[cli], me, '--json', 'perf', *args, address)
        try:
            return json.loads(r.stdout)
        except ValueError:
            return check(what, False, r) or {}

    got = counts('UDP', '--udp', '--reverse', '--parallel=2', '--bitrate=4M', '--time=1s')
    sent, received = got.get('serverSent', {}), got.get('clientReceived', {})
    check('UDP', 600 < sent.get('datagrams', 0) < 1000 and sent['datagrams'] * 1232 == sent['bytes'] and
          0 <= sent['datagrams'] - received['datagrams'] < 40 and received['jitter'] < 20_000_000 and
          got['path']['direct'] and got['rtt']['count'] > 1 and 'clientSent' not in got, got)
    got = counts('UDP in both directions', '--udp', '--bidir', '--bitrate=20M', '--time=1s')
    for sent, received in (('clientSent', 'serverReceived'), ('serverSent', 'clientReceived')):
        sent, received = (got.get(name, {}).get('datagrams', 0) for name in (sent, received))
        check('UDP in both directions', sent > 1000 and received > sent * .8, got)
    got = counts('both directions', '--bidir', '--parallel=8', '--bytes=1M', '--interval=0')
    check('both directions', {got.get(name, {}).get('bytes') for name in
          ('clientSent', 'serverReceived', 'serverSent', 'clientReceived')} == {8_000_000}, got)

    # Only one at a time. A client that is stopped makes room for the next.
    p = start(C, 'first', BIN[cli], me, 'perf', '--time=60s', address)
    find('first', r'(rtt)')
    r = run(C, BIN[cli], me, 'perf', address)
    check('a second test', r.returncode == 1 and 'busy with another test' in r.stderr, r)
    p.send_signal(signal.SIGINT)
    p.wait()
    # The Go client needs two seconds on GitHub's computers before it says anything.
    relayed = ['env', 'TS_DEBUG_NEVER_DIRECT_UDP=true', BIN[cli], me, 'perf', '--time=1s', '--timeout=8s']
    r = run(C, *relayed, address)
    check('no relay unasked', r.returncode == 1 and 'no direct path to the server' in r.stderr, r)
    for _ in range(3):  # The Go client's goodbye can get lost. The server then waits a little.
        r = run(C, *relayed, '--via-derp', address)
        if 'busy' not in r.stderr:
            break
    check('--via-derp', r.returncode == 0 and '# path: relayed via DERP(' in r.stderr and 'rtt under' in r.stdout, r)

    log = read('server')
    for what, rx in (('TCP', r'# perf test from \[fd7a\S+\]:\d+: TCP client -> server \S+ [KMG]?bit/s'),
                     ('UDP', r'UDP server -> client \S+ [KMG]?bit/s \([\d.]+% lost\)'),
                     ('connections', r'\[conn\] close peer=nodekey:\w+ proto=tcp port=5201 service=perf'),
                     ('flows', r'\[conn\] close peer=nodekey:\w+ proto=udp port=5201 service=perf')):
        check(f'log of {what}', re.search(rx, log), log[-2500:])
    return report()


def try_options():
    """Both programs also use a key and an address that the other one made."""
    client_key, server_key = f'{W}/client.json', f'{W}/server.json'
    public = run(C, BIN[cli], 'genkey', '--client', f'--key={client_key}').stdout.strip()
    check('genkey --client', re.fullmatch('nodekey:[0-9a-f]{64}', public), public)
    r = run(S, BIN[cli], 'genkey', '--embed-derp-map', f'--key={server_key}')
    made = r.stdout.strip()
    check('genkey --embed-derp-map', made.startswith('tc'), r)
    start(S, 'server', BIN[srv], f'--key={server_key}', '--json', 'serve', '--log', '--qr', f'--allow={public}', '9000')
    address = find('server', r'"listenAddr": ?"(tc[\w-]+)"')
    check('serve --qr', re.search('██|##', read('server')))

    me = f'--key={client_key}'
    for name, a in (('the address of the server', address), ('the address of genkey', made)):
        r = run(C, BIN[cli], me, a, '9000', data='ehi', relay_list=False)
        check(f'{name} without a relay list', r.stdout == 'hi', r)
    line = re.compile(r'pong in [\d.]+(ms|µs) via (DERP\(\w+\)|203\.0\.113\.11:\d+)')
    r = run(C, BIN[cli], me, 'ping', address)
    check('ping', line.fullmatch(r.stdout.strip()), r)
    r = run(C, BIN[cli], me, 'ping', '--until-direct', '--timeout=20s', address)
    lines = r.stdout.split('\n')[:-1]
    check('ping --until-direct', r.returncode == 0 and all(map(line.fullmatch, lines)) and '203.0' in lines[-1], r)
    # The Go client needs two seconds on GitHub's computers before it says anything.
    r = run(C, BIN[cli], '--key=new', 'ping', '--timeout=8s', address)
    check('ping of a stranger', r.returncode == 1 and not r.stdout, r)
    r = run(C, BIN[cli], me, address, '9', data='x')
    check('a closed port', r.returncode == 1, r)
    start(C, 'client', BIN[cli], me, 'forward', address, '9001:9000')
    r = run(C, 'python3', '-c', USER, 'echo', '1')
    check('forward --key', r.returncode == 0, r)
    log = read('server')
    for what, rx in (('an allowed client', rf'\[peer\] allowed key={public}'),
                     ('a refused client', r'\[peer\] refused key=nodekey:\w+ reason=not-in-allow'),
                     ('the start', rf'\[conn\] open peer={public} proto=tcp port=9000 service=forward via=(derp:|direct:203\.)'),
                     ('the end', rf'\[conn\] close peer={public} proto=tcp port=9000 service=forward duration=[\d.]+m?s'),
                     # The Go program writes this only for ports of the exit node.
                     *([('a refused port', r'\[conn\] refused proto=tcp port=9\b')] if srv == 'cpp' else [])):
        check(f'log of {what}', re.search(rf'^\d{{4}}/\d\d/\d\d \d\d:\d\d:\d\d {rx}', log, re.M), log[-900:])

    # A server without arguments takes one connection to any port.
    pipe = start(S, 'pipe', BIN[srv], '--key=new', *(['serve', '--full-address'] if srv == 'cpp' else []))
    address = find('pipe', r'(tc[\w-]{40,})')
    r = run(C, BIN[cli], '--key=new', address, '1234', data='to the pipe')
    check('pipe', r.returncode == 0, r)
    try:
        pipe.wait(10)
    except subprocess.TimeoutExpired:
        pass
    check('end of the pipe', pipe.returncode == 0 and 'to the pipe' in read('pipe'), read('pipe')[-300:])
    if srv == cli == 'cpp':
        # A command that stops reading must not end the server, and "yes" must still end
        # once nobody reads its output.
        ssh = start(S, 'ssh', BIN[srv], '--key=new', 'serve', 'no-auth-ssh')
        address = find('ssh', r'(tc[\w-]{40,})')
        r = run(C, BIN[cli], 'ssh', address, 'exec 0<&-; sleep 1; echo end', data='x' * 3_000_000)
        check('ssh command without input', r.stdout == 'end\n', r)
        r = run(C, BIN[cli], 'ssh', address, 'yes | head -1; echo end')
        check('ssh after it', ssh.poll() is None and r.stdout == 'y\nend\n' and 'roken pipe' not in r.stderr, r)
    return report()


def read(log):
    return open(f'{W}/{log}').read()


def find(log, rx, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        if m := re.search(rx, read(log)):
            return m[1]
        time.sleep(.05)
    raise SystemExit(f'FAIL {tag}: {log}: no {rx!r} in\n{read(log)[-1500:]}')


links = 0


def plug(name, bridge_space, address, gateway=None):
    """Connects a computer to the switch of a network."""
    global links
    links += 1
    a, b = f'a{links}x{U}', f'b{links}x{U}'
    sh('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
    sh('ip', 'link', 'set', a, 'netns', name)
    sh('ip', 'link', 'set', b, 'netns', bridge_space)
    if 'br0' not in sh('ip', '-n', bridge_space, 'link', 'show'):
        sh('ip', '-n', bridge_space, 'link', 'add', 'br0', 'type', 'bridge')
        sh('ip', '-n', bridge_space, 'link', 'set', 'br0', 'up')
    sh('ip', '-n', bridge_space, 'link', 'set', b, 'master', 'br0')
    sh('ip', '-n', bridge_space, 'link', 'set', b, 'up')
    sh('ip', '-n', name, 'addr', 'add', address, 'dev', a)
    sh('ip', '-n', name, 'link', 'set', a, 'up')
    if gateway:
        sh('ip', '-n', name, 'route', 'add', 'default', 'via', gateway)
    return a


def nat(name, public, lan, hard=False):
    space(name)
    wan = plug(name, INET, f'{public}/24')
    sh('ip', '-n', name, 'link', 'add', 'br0', 'type', 'bridge')
    sh('ip', '-n', name, 'link', 'set', 'br0', 'up')
    sh('ip', '-n', name, 'addr', 'add', f'{lan}/24', 'dev', 'br0')
    if ns(name, 'cat', '/proc/sys/net/ipv4/ip_forward').strip() != '1':
        ns(name, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
    ns(name, 'iptables', '-t', 'nat', '-A', 'POSTROUTING', '-o', wan, '-j', 'MASQUERADE', *(['--random-fully'] if hard else []))
    ns(name, 'iptables', '-A', 'FORWARD', '-i', wan, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT')
    ns(name, 'iptables', '-A', 'FORWARD', '-i', wan, '-j', 'DROP')
    ns(name, 'iptables', '-A', 'INPUT', '-i', wan, '-m', 'conntrack', '--ctstate', 'NEW', '-j', 'DROP')


# Asks each host of its arguments through the proxy in its environment.
PROXY_USER = '''
import os, re, socket, sys
host, port = re.fullmatch(r"socks5h://(.+):([0-9]+)", os.environ["all_proxy"]).groups()
for name in sys.argv[1:]:
    c = socket.create_connection((host, int(port)), 30); c.sendall(bytes([5, 1, 0])); assert c.recv(2) == bytes([5, 0])
    c.sendall(bytes([5, 1, 0, 3, len(name)]) + name.encode() + bytes([0, 80]))
    if (c.recv(300) + b"xx")[1] != 0: print("refused"); continue
    c.sendall(b"hi"); c.shutdown(socket.SHUT_WR); got = b""
    while d := c.recv(999): got += d
    print(got.decode(), end="")
sys.stdout.flush(); sys.exit(7)
'''
SERVICE = '''
import socket, threading
l = socket.create_server(("127.0.0.1", 9000))
def one(c):
    mode = c.recv(1)
    if mode == b"d":
        n = int(c.recv(20)); block = bytes(range(256)) * 256
        while n: k = min(n, len(block)); c.sendall(block[:k]); n -= k
    else:
        while d := c.recv(4096): c.sendall(d)
    c.close()
while True: threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
'''
USER = '''
import socket, sys, time
def connect():
    for _ in range(100):
        try: c = socket.create_connection(("127.0.0.1", 9001), 5); c.settimeout(40); return c
        except OSError: time.sleep(.1)
    raise SystemExit("no forward")
def echo(c):
    t = time.time(); c.sendall(b"x"); assert c.recv(10) == b"x"; return (time.time() - t) * 1000
if sys.argv[1] == "echo":
    c = connect(); c.sendall(b"e"); r = []
    end = time.time() + float(sys.argv[2])
    while time.time() < end: r.append(echo(c)); time.sleep(.1)
    print(round(sorted(r)[len(r) // 2], 1), round(max(r)))
else:
    n = int(sys.argv[2]); c = connect(); c.sendall(b"d"); time.sleep(.05); c.sendall(str(n).encode())
    t = time.time(); got = 0; ok = True; pause = 0; last = t
    while d := c.recv(65536):
        now = time.time(); pause = max(pause, now - last); last = now
        ok &= d[0] == got % 256 and d[-1] == (got + len(d) - 1) % 256; got += len(d)
    print("complete" if ok and got == n else f"WRONG {got}/{n}", f"{n / (time.time() - t) / 1e6:.1f} MB/s, longest pause {pause:.1f}s")
'''
# Answers with its name and what it received, over TCP and UDP.
NAMED = '''
import socket, sys, threading
host, name = sys.argv[1], sys.argv[2].encode()
def all_of(c):
    got = b""
    while d := c.recv(65536): got += d
    return got
def tcp(l):
    while True:
        c = l.accept()[0]; c.sendall(name + b":" + all_of(c)); c.close()
def udp(u):
    while True: d, a = u.recvfrom(65536); u.sendto(name + b":" + d, a)
for h in host.split(","):
    family = socket.AF_INET6 if ":" in h else socket.AF_INET
    u = socket.socket(family, socket.SOCK_DGRAM); u.bind((h, 9000))
    threading.Thread(target=tcp, args=(socket.create_server((h, 9000), family=family),)).start()
    threading.Thread(target=udp, args=(u,)).start()
'''
EXIT_USER = '''
import ipaddress, os, socket, struct, subprocess, sys, time
program, address, server, client = sys.argv[1:]
def finish(c, data=b"hi"):
    import threading
    def send(): c.sendall(data); c.shutdown(socket.SHUT_WR)
    threading.Thread(target=send).start()
    got = b""
    while d := c.recv(65536): got += d
    return got
def connect(port):
    for _ in range(150):
        try: c = socket.create_connection(("127.0.0.1", port), 5); c.settimeout(20); return c
        except OSError: time.sleep(.1)
    raise SystemExit(f"nothing listens on {port}")
def head(host):
    try: a = ipaddress.ip_address(host); return bytes([1 if a.version == 4 else 4]) + a.packed
    except ValueError: return bytes([3, len(host)]) + host.encode()
def request(command, host, port):
    c = connect(1080); c.sendall(bytes([5, 1, 0])); assert c.recv(2) == bytes([5, 0])
    c.sendall(bytes([5, command, 0]) + head(host) + struct.pack(">H", port)); r = c.recv(300)
    return c, r
def socks(host, port=9000):
    c, r = request(1, host, port)
    return finish(c) if r[1] == 0 else b"refused"
def socks_udp(host, data=b"hi"):
    c, r = request(3, "0.0.0.0", 0); assert r[1] == 0, r
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
    h = bytes(3) + head(host) + struct.pack(">H", 9000)
    for _ in range(3):
        u.sendto(h + data, ("127.0.0.1", struct.unpack(">H", r[-2:])[0]))
        try: d = u.recv(65536)
        except TimeoutError: continue
        # The Go program answers with the address, also if it was asked for a name.
        return d[len(h):] if d.startswith(h) else d[10:]
    return b"no answer"
def udp(port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
    for _ in range(3):
        u.sendto(b"hi", ("127.0.0.1", port))
        try: return u.recv(65536)
        except TimeoutError: pass
    return b"no answer"
big = os.urandom(4_000_000)
checks = {
    "forward to IPv4": (b"lan:hi", lambda: finish(connect(9001))),
    "forward to IPv6": (b"lan:hi", lambda: finish(connect(9002))),
    "forward to localhost": (b"self:hi", lambda: finish(connect(9003))),
    "4 MB each way": (b"lan:" + big, lambda: finish(connect(9001), big)),
    "pipe": (b"lan:hi", lambda: subprocess.run([program, "--key=new", address, "10.1.0.9:9000"], input=b"hi", capture_output=True, timeout=30).stdout),
    "SOCKS to IPv4": (b"lan:hi", lambda: socks("10.1.0.9")),
    "SOCKS to IPv6": (b"lan:hi", lambda: socks("fd00:1::9")),
    "SOCKS to a name": (b"self:hi", lambda: socks("localhost")),
    "SOCKS to the server": (b"self:hi", lambda: socks("server.tailcat")),
    "SOCKS to a closed port": (b"", lambda: socks("10.1.0.9", 9)),
    "SOCKS UDP to IPv4": (b"lan:hi", lambda: socks_udp("10.1.0.9")),
    "SOCKS UDP to IPv6": (b"lan:hi", lambda: socks_udp("fd00:1::9")),
    "SOCKS UDP to a name": (b"self:hi", lambda: socks_udp("localhost")),
    "SOCKS UDP, 1200 bytes": (b"lan:" + big[:1200], lambda: socks_udp("10.1.0.9", big[:1200])),
}
if client == "cpp": checks["forward UDP"] = (b"lan:hi", lambda: udp(9004))
# The Go program loses datagrams that need more than one packet.
if server == client == "cpp":
    checks["SOCKS UDP, 9000 bytes"] = (b"lan:" + big[:9000], lambda: socks_udp("10.1.0.9", big[:9000]))
bad = 0
for name, (want, ask) in checks.items():
    t = time.time()
    try: got = ask()
    except Exception as e: got = repr(e).encode()
    if got != want: bad += 1; print(f"{name}: got {got[:80]!r}")
    elif time.time() - t > 8: bad += 1; print(f"{name}: took {time.time() - t:.0f} s")
print(f"{len(checks) - bad} of {len(checks)} ways work")
sys.exit(bad > 0)
'''
# Answers questions for TXT records.
DNS = r'''
import json, socket, struct, sys
records = json.loads(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    query, peer = s.recvfrom(4096)
    at, labels = 12, []
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode())
        at += query[at] + 1
    text = records.get(".".join(labels), "").encode() if query[at + 1:at + 3] == b"\0\x10" else b""
    answer = b"".join(bytes([len(text[i:i + 255])]) + text[i:i + 255] for i in range(0, len(text), 255))
    if answer: answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(answer)) + answer
    s.sendto(query[:2] + struct.pack(">HHHHH", 0x8180 if answer else 0x8183, 1, bool(answer), 0, 0) +
             query[12:at + 5] + answer, peer)
'''
FIREWALL = '''
table inet fw {
  set asked { type inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 5m; }
  set blocked { type inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 5m; }
  chain out {
    type filter hook output priority 0;
    ip daddr 10.0.0.0/8 udp sport . ip daddr . udp dport @blocked drop
    ip daddr 10.0.0.0/8 add @asked { udp sport . ip daddr . udp dport }
  }
  chain in {
    type filter hook input priority 0;
    ip saddr 10.0.0.0/8 udp dport . ip saddr . udp sport @blocked drop
    ip saddr 10.0.0.0/8 udp dport . ip saddr . udp sport @asked accept
    ip saddr 10.0.0.0/8 meta l4proto udp add @blocked { udp dport . ip saddr . udp sport } drop
  }
}'''

try:
    space(INET)
    R, S, C = f'r{U}', f's{U}', f'c{U}'
    space(R)
    dev = plug(R, INET, f'{RELAY}/24')
    # The relay is slower, as in reality. Not every kernel can do this.
    sh('tc', '-n', R, 'qdisc', 'add', 'dev', dev, 'root', 'netem', 'delay', '20ms', 'limit', '100000', check=False)
    space(S)
    space(C)
    if scenario == 'open':
        plug(S, INET, '203.0.113.20/24')
        plug(C, INET, '203.0.113.30/24')
    elif scenario in ('lan', 'firewall'):
        nat(f'n{U}', '203.0.113.11', '10.1.0.1')
        plug(S, f'n{U}', '10.1.0.2/24', '10.1.0.1')
        plug(C, f'n{U}', '10.1.0.3/24', '10.1.0.1')
    else:
        nat(f'n{U}', '203.0.113.11', '10.1.0.1', hard=scenario == 'hardboth')
        nat(f'm{U}', '203.0.113.12', '10.2.0.1', hard=scenario in ('hard', 'hardboth'))
        server_link = plug(S, f'n{U}', '10.1.0.2/24', '10.1.0.1')
        plug(C, f'm{U}', '10.2.0.2/24', '10.2.0.1')
    if scenario == 'firewall':
        for name in FIREWALLED:
            ns(name + U, 'nft', FIREWALL)
    json.dump({'Regions': {'900': {'RegionID': 900, 'RegionCode': 'lab', 'RegionName': 'Lab', 'Nodes': [
        {'Name': '900a', 'RegionID': 900, 'HostName': RELAY, 'IPv4': RELAY, 'IPv6': 'none', 'DERPPort': 3340,
         'STUNPort': 3478, 'InsecureForTests': True}]}}}, open(f'{W}/map.json', 'w'))
    relay = start(R, 'relay', os.environ['LAB_RELAY'], RELAY, f'{W}/map.json')
    if scenario == 'exit':
        L = f'l{U}'
        space(L)
        lan = {L: plug(L, f'n{U}', '10.1.0.9/24', '10.1.0.1'), S: server_link}
        for name, last in ((S, 2), (L, 9)):
            sh('ip', '-n', name, 'addr', 'add', f'fd00:1::{last}/64', 'dev', lan[name], 'nodad')
        start(L, 'lan', 'python3', '-c', NAMED, '10.1.0.9,fd00:1::9', 'lan')
        start(S, 'self', 'python3', '-c', NAMED, '127.0.0.1', 'self')
    else:
        start(S, 'service', 'python3', '-c', SERVICE)
    time.sleep(.5)
    if scenario == 'options':
        sys.exit(not try_options())
    if scenario == 'perf':
        sys.exit(not try_perf())
    if scenario == 'reconnect':
        sys.exit(not try_reconnect())
    if scenario == 'names':
        sys.exit(not try_names())
    if scenario == 'services':
        sys.exit(not try_services())
    start(S, 'server', BIN[srv], '--key=new', '--verbose', 'serve', 'exit-node' if scenario == 'exit' else '9000')
    address = find('server', r'(tc[\w-]{40,})')
    if scenario == 'exit':
        start(C, 'client', BIN[cli], '--key=new', '--verbose', 'forward', address, '9001:10.1.0.9:9000',
              '9002:[fd00:1::9]:9000', '9003:127.0.0.1:9000', *(['9004:10.1.0.9:9000/udp'] if cli == 'cpp' else []))
        start(C, 'socks', BIN[cli], '--key=new', '--verbose', 'socks', '--listen=1080', address)
        r = subprocess.run(['ip', 'netns', 'exec', C, 'env', f'TAILCAT_DERPMAP_URL=http://{RELAY}:3340/derpmap.json',
                            'TS_DEBUG_USE_DERP_HTTP=true', f'HOME={W}/{C}', 'python3', '-c', EXIT_USER, BIN[cli], address, srv, cli],
                           capture_output=True, text=True)
        ok = r.returncode == 0 and all(p.poll() is None for p in procs)
        print(f'{"ok  " if ok else "FAIL"} {tag}: ' + '\n     '.join(r.stdout.splitlines()[::-1]) + r.stderr[-300:], flush=True)
        if not ok or os.environ.get('LOGS'):
            for log in ('server', 'client', 'socks'):
                print(f'  -- {log}', *[re.sub(r'tc[\w-]{40,}', 'ADDR', x)[:180] for x in read(log).splitlines()[-14:]], sep='\n     ')
        sys.exit(not ok)
    start(C, 'client', BIN[cli], '--key=new', '--verbose', 'forward', address, '9001:9000')

    def user(*args):
        r = subprocess.run(['ip', 'netns', 'exec', C, 'python3', '-c', USER, *args], capture_output=True, text=True)
        return r.stdout.strip() or 'FAIL ' + r.stderr.strip()[-200:]

    def relayed():
        return int(ns(R, 'cat', f'/sys/class/net/{dev}/statistics/rx_bytes'))

    # Time to find a path, including the retries for the harder cases.
    user('echo', '17' if scenario in ('firewall', 'hardboth', 'hard') else '7')
    before = relayed()
    size = 5_000_000
    moved = user('down', str(size))
    direct = relayed() - before < size // 10
    if scenario == 'cut':
        p = subprocess.Popen(['ip', 'netns', 'exec', C, 'python3', '-c', USER, 'down', '60000000'], stdout=subprocess.PIPE, text=True)
        time.sleep(.5)
        for router in 'nm':
            ns(router + U, 'iptables', '-I', 'FORWARD', '-p', 'udp', '-j', 'DROP')
        moved = 'cut: ' + p.communicate()[0].strip()
    elif scenario == 'norelay':
        relay.kill()
        time.sleep(1)
        moved = 'without relay: ' + user('down', '50000000') + ', round trip ' + user('echo', '8').split()[0] + ' ms'
    want = scenario not in ('hardboth', 'hard')
    alive = all(p.poll() is None for p in procs if p is not relay)
    ok = direct == want and 'complete' in moved and 'FAIL' not in moved and alive
    print(f'{"ok  " if ok else "FAIL"} {tag}: {"direct" if direct else "relay "}, {moved}{"" if alive else ", A PROGRAM ENDED"}', flush=True)
    if not ok or os.environ.get('LOGS'):
        for log, who in (('server', srv), ('client', cli)):
            lines = [x for x in read(log).splitlines() if who == 'cpp' or re.search('disco|direct|endpoint', x)]
            print(f'  -- {log}', *[re.sub(r'tc[\w-]{40,}', 'ADDR', x)[:180] for x in lines[-14:]], sep='\n     ')
    sys.exit(not ok)
finally:
    for p in procs:
        p.kill()
    for p in procs:
        p.wait()
    shutil.rmtree(f'/etc/netns/c{U}', ignore_errors=True)
    for name in reversed(spaces):
        sh('ip', 'netns', 'del', name, check=False)
