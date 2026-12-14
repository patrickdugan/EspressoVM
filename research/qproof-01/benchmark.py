#!/usr/bin/env python3
"""Synthetic signature microbenchmark; requires OpenSSL >=3.5. No Bitcoin keys."""
import json, os, pathlib, platform, statistics, subprocess, tempfile, time

ALGORITHMS = ['SLH-DSA-SHA2-128f', 'SLH-DSA-SHA2-128s', 'ML-DSA-65']
N = 20

def cmd(*args):
    t = time.perf_counter_ns()
    subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return (time.perf_counter_ns() - t) / 1e6

def stats(xs):
    return {'median_ms': round(statistics.median(xs), 3), 'min_ms': round(min(xs), 3), 'max_ms': round(max(xs), 3)}

def main():
    report = {'openssl': subprocess.check_output(['openssl', 'version'], text=True).strip(), 'platform': platform.platform(), 'cpu': next((s.split(':', 1)[1].strip() for s in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')), 'unknown') if pathlib.Path('/proc/cpuinfo').exists() else platform.processor(), 'trials': N, 'process_overhead': stats([cmd('version') for _ in range(N)]), 'algorithms': {}}
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp); msg = p / 'msg'; msg.write_bytes(b'QPROOF-01 synthetic receipt benchmark')
        sk, pk, sig = (str(p / n) for n in ['sk.pem', 'pk.pem', 'sig'])
        for alg in ALGORITHMS:
            keygen = cmd('genpkey', '-algorithm', alg, '-out', sk)
            cmd('pkey', '-in', sk, '-pubout', '-out', pk)
            sign = ['pkeyutl', '-sign', '-rawin', '-inkey', sk, '-in', str(msg), '-out', sig]
            verify = ['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', pk, '-in', str(msg), '-sigfile', sig]
            for _ in range(2): cmd(*sign); cmd(*verify)
            ss, vs = [], []
            for _ in range(N): ss.append(cmd(*sign)); vs.append(cmd(*verify))
            size = os.path.getsize(sig)
            original = msg.read_bytes(); msg.write_bytes(original + b'!')
            rejected = subprocess.run(['openssl', *verify], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0
            msg.write_bytes(original)
            assert rejected
            report['algorithms'][alg] = {'signature_bytes': size, 'single_keygen_ms': round(keygen, 3), 'sign': stats(ss), 'verify': stats(vs), 'mutated_message_rejected': rejected}
    print(json.dumps(report, indent=2, sort_keys=True))

if __name__ == '__main__': main()
