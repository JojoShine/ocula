"""Offline smoke fixtures. No outbound requests."""
import json
import struct
import sys

if sys.argv[1] == 'pcap':
    sys.stdout.buffer.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    frame = bytes(12) + b'\x88\xb5' + bytes(46)
    sys.stdout.buffer.write(struct.pack('<IIII', 1767225600, 0, len(frame), len(frame)) + frame)
elif sys.argv[1] == 'har':
    entry = dict(startedDateTime='2026-01-01T00:00:00Z', time=10, cache={},
                 timings=dict(send=0, wait=10, receive=0))
    common = dict(httpVersion='HTTP/1.1', cookies=[], headersSize=-1)
    entry['request'] = dict(common, method='GET', url='https://example.test/abc', queryString=[],
                            headers=[dict(name='Host', value='example.test')], bodySize=0)
    entry['response'] = dict(common, status=200, statusText='OK', redirectURL='',
                             headers=[dict(name='Content-Type', value='text/plain')],
                             bodySize=2, content=dict(size=2, mimeType='text/plain', text='ok'))
    print(json.dumps(dict(log=dict(version='1.2', creator=dict(name='QA', version='1'), entries=[entry]))))
else:
    print(json.dumps([dict(at='2026-01-01T00:00:00Z', host='example.test', port=443,
                           method='GET', path='/item%d' % i, status=404, ip='192.0.2.10',
                           id=str(i), bytes=0) for i in range(20)]))
