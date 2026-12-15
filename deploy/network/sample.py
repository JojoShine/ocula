"""Collect aggregate NIC counters only. The web container consumes the directory read-only."""
import datetime
import json
import os
import sys
import time
from pathlib import Path

FIELDS = ('rx_bytes', 'tx_bytes', 'rx_dropped', 'tx_dropped', 'rx_errors', 'tx_errors')


def record(dev, out, ms, boot):
    day = datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).date()
    counters = [int((dev / 'statistics' / key).read_text()) for key in FIELDS]
    row = [ms, boot, dev.name, int((dev / 'ifindex').read_text()), *counters]
    with (out / f'{day}.jsonl').open('a') as fp:
        fp.write(json.dumps(row) + '\n')
    cutoff = (day - datetime.timedelta(days=7)).isoformat()
    for old in out.glob('????-??-??.jsonl'):
        if old.stem < cutoff:
            old.unlink()


if __name__ == '__main__':
    record(Path('/sys/class/net') / sys.argv[1], Path(os.environ['STATE_DIRECTORY']),
           time.time_ns() // 1_000_000, Path('/proc/sys/kernel/random/boot_id').read_text().strip())
