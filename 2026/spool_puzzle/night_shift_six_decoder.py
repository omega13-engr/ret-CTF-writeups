import argparse
import bisect
from collections import Counter
import json
import re
import socket
import struct
import sys
import time
import zipfile
from pathlib import Path

P = 257
PROFILES = {
    'cold-relay': (34, 22, 6, 10),
    'chrome-echo': (35, 23, 6, 11),
    'dead-channel': (38, 24, 7, 12),
    'shadow-ledger': (39, 25, 7, 13),
    'false-dawn': (40, 26, 7, 14),
    'eye-of-raijin': (43, 27, 8, 15),
}

def solve_mod(rows):
    """Solve an augmented linear system over GF(257), free variables = 0."""
    a = [[v % P for v in row] for row in rows]
    n, m = len(a), len(a[0]) - 1
    rank = 0
    pivots = []
    for col in range(m):
        pivot = next((i for i in range(rank, n) if a[i][col]), None)
        if pivot is None:
            continue
        a[rank], a[pivot] = a[pivot], a[rank]
        inv = pow(a[rank][col], -1, P)
        a[rank] = [(x * inv) % P for x in a[rank]]
        for i in range(n):
            if i != rank and a[i][col]:
                f = a[i][col]
                a[i] = [(x - f*y) % P for x, y in zip(a[i], a[rank])]
        pivots.append(col)
        rank += 1
        if rank == n:
            break
    if any(row[-1] for row in a[rank:]):
        raise ValueError("Not this time buddy you are too far to be consistent kekw...")
    result = [0] * m
    for i, col in enumerate(pivots):
        result[col] = a[i][-1]
    return result


def polyval(f, x):
    y = 0
    for v in reversed(f):
        y = (y*x + v) % P
    return y


def decode_block(symbols, N, K, T, SHIFT):
    """Berlekamp-Welch: Q(x_i) = y_i E(x_i), E monic of degree T."""
    if len(symbols) != 2*N or any(not 0 <= x < P for x in symbols):
        raise ValueError("Invalid field symbols")
    points = list(zip(symbols[::2], symbols[1::2]))
    if len({x for x, _ in points}) != N:
        raise ValueError("Repeated evaluation coordinates")
    rows = []
    for x, y in points:
        powers = [1]
        for _ in range(1, K+T):
            powers.append(powers[-1]*x % P)
        rows.append(powers + [(-y*v) % P for v in powers[:T]]
                    + [y*powers[T] % P])
    u = solve_mod(rows)
    q = u[:K+T]
    e = u[K+T:] + [1]
    # Exact polynomial long division, low-degree coefficient first.
    f = [0]*K
    for i in range(K-1, -1, -1):
        f[i] = q[i+T]
        for j, ej in enumerate(e):
            q[i+j] = (q[i+j] - f[i]*ej) % P
    if any(q):
        raise ValueError("Nonzero polynomial division remainder")
    errors = sum(polyval(f, x) != y for x, y in points)
    if errors > T:
        raise ValueError("Exceeded correction radius")
    if any(v > 255 for v in f):
        raise ValueError("Recovered coefficient outside byte range")
    return bytes(f[SHIFT:]+f[:SHIFT]), errors


def extract_hex(text):
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    match = re.search(r"\bSPOOL[ \t]+([0-9a-fA-F]+)", text)
    if match:
        return match.group(1)
    text = re.sub(r"\s+", "", text)
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        return text
    raise ValueError("No SPOOL hex found")

# Here is the reason we need to be an overthinker since it's reasonable in part of being a reverse engineer in any kind of software since WIDTH, STALE, RACE was made from my old reverse engineering journey see the writeup after.
def diagnose(selected):
    """Return the incident family, final tick, and impact from selected rows."""
    events = sorted((r['sequence'], r['step'], r['value']) for r in selected)
    ops = [op for _, op, _ in events]
    values = [value for _, _, value in events]
    if ops == [1, 2, 3]:
        count, reserved, written = values
        if reserved != count % 256 or written <= reserved:
            raise ValueError('Inconsistent width trace')
        family, impact = 'WIDTH', written - reserved
    elif ops == [4, 5, 6, 7]:
        original, current, used, charged = values
        if used != original or used == current:
            raise ValueError('Inconsistent generation trace')
        family, impact = 'STALE', charged
    elif ops == [8, 9, 10, 11]:
        first_snapshot, second_snapshot, first, second = values
        if first_snapshot != second_snapshot or first + second <= first_snapshot:
            raise ValueError('Inconsistent quota trace')
        family, impact = 'RACE', first + second - first_snapshot
    else:
        raise ValueError('Unknown incident trace')
    return {'family': family, 'final_tick': events[-1][0], 'impact': impact}


def select_id(header, challenge):
    if challenge == 'cold-relay':
        address = int(header['mapping'][header['trace_index']], 16)
        base = int(header['image_base'], 16)
        return address - base, {'address': hex(address), 'image_base': hex(base)}
    if challenge == 'chrome-echo':
        offsets = header['page_offsets']
        owners = header['owner_ids']
        fault = header['fault_offset']
        if len(offsets) != len(owners) or offsets != sorted(set(offsets)):
            raise ValueError('Invalid ownership intervals')
        i = bisect.bisect_right(offsets, fault) - 1
        if i < 0:
            raise ValueError('Fault precedes all ownership intervals')
        return owners[i], {'fault_offset': fault, 'owner_id': owners[i],
                           'interval_start': offsets[i],
                           'interval_end_exclusive': offsets[i+1] if i+1<len(offsets) else None}
    if challenge == 'dead-channel':
        total = 0
        for i, size in enumerate(header['append_sizes'], 1):
            previous, total = total, total + size
            if total > header['budget']:
                return i, {'first_over_budget_append': i, 'previous_total': previous,
                           'attempted_total': total, 'budget': header['budget']}
        raise ValueError('No append crosses the budget')
    if challenge == 'shadow-ledger':
        acc = header['seed']
        for index in header['read_order']:
            acc = (((acc << 1) | (acc >> 7)) & 255) ^ header['rom'][index]
        return acc, {'method': 'rotate-left-1-xor-rom', 'header_selection_verified': True}
    if challenge == 'false-dawn':
        outstanding = Counter()
        for action, resource in header['trace']:
            if action not in ('acquire', 'release'):
                raise ValueError('Unknown resource action')
            outstanding[resource] += 1 if action == 'acquire' else -1
            if outstanding[resource] < 0:
                raise ValueError('Release without acquisition')
        remaining = {k: v for k, v in outstanding.items() if v}
        total = sum(header['weights'][str(k)] * v for k, v in remaining.items())
        return total, {'outstanding': remaining, 'header_selection_verified': True}
    if challenge == 'eye-of-raijin':
        memory = bytes.fromhex(header['sram'])
        if not memory or len(memory) % 3:
            raise ValueError('Incomplete SRAM node')
        nodes = list(struct.iter_unpack('<BBB', memory))
        if any(enabled not in (0, 1) for _, _, enabled in nodes):
            raise ValueError('Invalid SRAM enabled bit')
        path = []
        cursor = header['entry']
        total = 0
        while cursor != 255 and cursor not in path:
            if not 0 <= cursor < len(nodes):
                raise ValueError('Invalid SRAM pointer')
            path.append(cursor)
            cursor, charge, enabled = nodes[cursor]
            total += charge * enabled
        return total, {'nodes': nodes, 'path': path, 'total': total,
                      'cycle': path[path.index(cursor):] if cursor in path else [],
                      'header_selection_verified': True,
                      'method': 'sum enabled charges before revisiting a node'}
    raise ValueError('Unsupported challenge')

# Enjoy my spaghetti code
def decode(text, challenge=None):
    if challenge is None:
        matches = [name for name in PROFILES if name.replace('-', ' ') in text.lower()]
        if len(matches) != 1:
            raise ValueError('Cannot identify challenge: use --challenge')
        challenge = matches[0]
    N, K, T, SHIFT = PROFILES[challenge]
    raw = bytes.fromhex(extract_hex(text))
    if not raw or len(raw) % (4*N):
        raise ValueError('Incomplete polynomial block for selected challenge')
    symbols = struct.unpack(f'<{len(raw)//2}H', raw)
    blocks = [decode_block(symbols[i:i+2*N], N,K,T,SHIFT) for i in range(0,len(symbols),2*N)]
    payload = b''.join(b for b,e in blocks)
    hlen = struct.unpack_from('<H',payload)[0]
    if 4+hlen>len(payload): raise ValueError('Invalid header length')
    header = json.loads(payload[2:2+hlen])
    tlen = struct.unpack_from('<H',payload,2+hlen)[0]
    if tlen%8 or 4+hlen+tlen>len(payload): raise ValueError('Invalid trace length')
    trace = payload[4+hlen:4+hlen+tlen]
    padding = payload[4+hlen+tlen:]
    if any(padding): raise ValueError('Nonzero padding')
    groups = {}
    for ident,seq,step,value in struct.iter_unpack('<4H',trace):
        groups.setdefault(ident,[]).append({'sequence':seq,'step':step,'value':value})
    for g in groups.values(): g.sort(key=lambda r:r['sequence'])
    selected,reason = select_id(header,challenge)
    selected &= 0xffff
    reason['header_selection_verified'] = True
    spacing_matches = sorted(groups) == sorted((selected+i*7919) & 0xffff for i in range(4))
    if not spacing_matches:
        raise ValueError('Unexpected trace-group spacing')
    if selected not in groups: raise ValueError('Computed identifier does not match a trace group')
    records = groups[selected]
    diagnosis = diagnose(records)
    answer = '{family} {final_tick} {impact}'.format(**diagnosis)
    return {'challenge':challenge, 'profile':{'modulus':P,'evaluation_points':N,'coefficient_bytes':K,'correctable_errors':T,'left_rotation':SHIFT},
            'header':header,'selected_id':selected,'selected_id_hex':hex(selected),'selection':reason,
            'selected_trace':records, 'selected_values_le_hex':b''.join(struct.pack('<H',r['value']) for r in records).hex(),
            'diagnosis':diagnosis, 'answer':answer,
            'trace_groups':{hex(i):groups[i] for i in sorted(groups)},
            'decoy_spacing_matches':spacing_matches,
            'selected_trace_hex':b''.join(struct.pack('<4H',selected,r['sequence'],r['step'],r['value']) for r in records).hex(),
            'payload_hex':payload[:4+hlen+tlen].hex(),
            'corrected_errors_per_block':[e for b,e in blocks], 'padding_bytes':len(padding),
            'key_derivation_verified':True, 'submission_verified':False}


def live(host, port, challenge=None, timeout=10):
    """Decode and submit once on the same connection; never retry silently."""
    def receive_until(connection, predicate, stage):
        data = bytearray()
        deadline = time.monotonic() + timeout
        while not predicate(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Timed out waiting for ' + stage)
            connection.settimeout(remaining)
            chunk = connection.recv(4096)
            if not chunk:
                raise ValueError('Connection closed before ' + stage)
            data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise ValueError('Response exceeds size limit')
        return bytes(data).decode('utf-8')

    with socket.create_connection((host, port), timeout=timeout) as connection:
        transcript = receive_until(connection, lambda b: re.search(rb'(?:^|\n)>\r?\n', b), 'challenge prompt')
        advertised = [name for name in PROFILES if name.replace('-', ' ') in transcript.lower()]
        if challenge is not None and advertised != [challenge]:
            raise ValueError('Server challenge does not match --challenge; nothing submitted')
        result = decode(transcript, challenge)
        print('Submitting: ' + result['answer'], file=sys.stderr, flush=True)
        connection.sendall((result['answer'] + '\n').encode('ascii'))
        reply = receive_until(connection, lambda b: b'\n' in b, 'submission reply').splitlines()[0].strip()
        if not re.fullmatch(r'RAIJIN\{[^\r\n]+\}', reply):
            raise ValueError(reply or 'No flag received')
        print(reply)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--challenge', choices=PROFILES)
    parser.add_argument('--answer', action='store_true', help='Print only the receipt for each saved SPOOL')
    parser.add_argument('--connect', nargs=2, metavar=('HOST', 'PORT'), help='Decode and submit a fresh SPOOL on one connection')
    parser.add_argument('paths',nargs='*')
    args=parser.parse_args()
    if args.connect:
        if args.paths or args.answer:
            parser.error('--connect cannot be combined with files or --answer')
        try:
            port = int(args.connect[1])
            if not 1 <= port <= 65535:
                raise ValueError('Port must be in 1..65535')
            live(args.connect[0], port, args.challenge)
        except (OSError, ValueError) as error:
            parser.exit(1, str(error) + '\n')
        return
    results=[]
    for name in args.paths:
        path=Path(name)
        if path.suffix.lower()=='.zip':
            with zipfile.ZipFile(path) as archive:
                for member in sorted(archive.namelist()):
                    if re.search(r'(?:^|/)spool_\d+\.txt$', member, re.I) and (not any('/samples/' in n for n in archive.namelist()) or '/samples/' in member):
                        text=archive.read(member).decode('utf-8')
                        if 'SPOOL' in text:
                            result=decode(text,args.challenge); result['capture']=member; results.append(result)
        else:
            result=decode(path.read_text(),args.challenge); result['capture']=path.name; results.append(result)
    if not args.paths: results.append(decode(sys.stdin.read(),args.challenge))
    if not results: parser.error('No SPOOL records found')
    if args.answer:
        for result in results:
            print(result['answer'])
    else:
        print(json.dumps(results[0] if len(results)==1 else results,indent=2))

if __name__=='__main__':
    main()
