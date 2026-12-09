"""One low-cost honest-only upstream control on an isolated disposable regtest node."""
import contextlib
import io
import json
import sys
from pathlib import Path
from verify_upstream import verify


def main(upstream):
    verify(upstream)  # fail closed on upstream and baseline pins
    from qsb2 import check, cli
    original = check.Node
    observed = {}

    class Isolated(original):
        def __init__(self, port=18765, extra=()):
            if extra or observed:
                raise RuntimeError('unexpected node request')
            super().__init__(port=port,extra=('-connect=0','-networkactive=0','-acceptnonstdtxn=0'))
            try:
                chain=self.call('getblockchaininfo')['chain']
                network=self.call('getnetworkinfo')
                if chain!='regtest' or network['networkactive'] is not False or network['version']!=310100:
                    raise RuntimeError('wrong node environment')
                observed.update(chain=chain,network_active=False,core_version=network['version'],standard_policy=True)
            except BaseException:
                self.stop()
                raise

    check.Node=Isolated
    captured=io.StringIO()
    try:
        with contextlib.redirect_stdout(captured):
            cli.main(['p2wsh','demo','--level','64','--real','--python'])
    finally:
        check.Node=original
    output=captured.getvalue()
    checks={'model':'model: accepted' in output,
            'mempool':'mempool under default relay rules: accepted' in output,
            'confirmed':'mined: True' in output,
            'level64_geometry':'2,686 bytes, 201 operations' in output}
    if not observed or not all(checks.values()):
        raise RuntimeError('honest control failed: '+json.dumps(checks,sort_keys=True))
    # Never publish upstream raw output, keys, locks, witness bytes or transaction data.
    return {'profile':'L64 grouped tags; low-cost experimental control',
            'checks':checks,'node':observed,'native_executions':1,
            'scope':'single standalone positive regtest control; no dispute composition or security proof'}


if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1])),indent=2,sort_keys=True))
