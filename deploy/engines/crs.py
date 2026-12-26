"""ModSecurity v3 audit-only adapter. No socket, proxy, intervention or replay."""
import ctypes as c
import hashlib
import json
import re
from urllib.parse import urlsplit


def inspect(har):
    lib = c.CDLL('libmodsecurity.so.3')
    ptr, string, num = c.c_void_p, c.c_char_p, c.c_int
    callback = c.CFUNCTYPE(None,ptr,ptr)

    def bind(name, result, *args):
        fn = getattr(lib, 'msc_'+name)
        fn.restype, fn.argtypes = result, args
        return fn

    hits = {}

    @callback
    def collect(_, message):
        text = c.string_at(message)
        rule = re.search(rb'\[id "(9\d{5})"\]',text)
        if not rule:
            return
        code = rule[1].decode()
        # Do not flag missing headers, protocol anomalies or summary scores on projections.
        if code.startswith(('949','959','980')) or (har['log'].get('_filtered') and
                not code.startswith(('93','94','95'))):
            return
        severity = re.search(rb'\[severity "([0-7])"\]',text)
        # Keep the variable location only. Do not forward the log message or any value.
        variable = re.search(rb'found within ([A-Z_]+)(?::([a-zA-Z0-9_.-]{1,128}))?: ', text)
        if not variable:
            variable = re.search(rb"against variable `([A-Z_]+)(?::([a-zA-Z0-9_.-]{1,128}))?'", text)
        details = dict(ruleId=code, severity=severity[1].decode() if severity else '4')
        if variable:
            kind = variable[1].decode()
            field = (variable[2] or b'').decode().split('.')[-1]
            safe = 'page pageNo pageSize pageIndex size count total status type sort order name title text keyword search content description message comment category id code action value query path url file filename lang language city region address district area state mode unit platform sortBy sortField orderBy orderType direction sortOrder menuName productName categoryName label displayText operationName'.split()
            details['variable'] = kind + (':' + field if kind in ('ARGS', 'ARGS_NAMES') and field in safe else '')
        hits[code] = dict(details=details)

    engine = bind('init',ptr)()
    rules = bind('create_rules_set',ptr)()
    bind('set_log_cb',None,ptr,callback)(engine,collect)
    error = string()
    config = b"""SecRuleEngine DetectionOnly
SecAuditEngine Off
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html application/json
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9._+-]+[+])?json(?:[ ;]|$)" "id:100001,phase:1,pass,nolog,t:lowercase,ctl:requestBodyProcessor=JSON"
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
"""
    count = bind('rules_add',num,ptr,string,c.POINTER(string))(rules,config,c.byref(error))
    if count<100:
        raise RuntimeError('CRS failed to initialize')
    for item in har['log']['entries']:
        req, res = item['request'],item['response']
        url = urlsplit(req['url'])
        if url.scheme not in ('http','https') or not url.hostname or url.username or url.password:
            raise ValueError('Invalid archive origin')
        hits.clear()
        tx = bind('new_transaction',ptr,ptr,ptr,ptr)(engine,rules,None)
        if not tx:
            raise RuntimeError('Cannot allocate transaction')

        def call(name, types=(), *values):
            if bind(name,num,ptr,*types)(tx,*values)<0:
                raise RuntimeError(name)

        try:
            target = url.path+('?' + url.query if url.query else '')
            call('process_connection',(string,num,string,num),b'192.0.2.1',1,b'192.0.2.2',url.port or 80)
            call('process_uri',(string,string,string),target.encode(),req['method'].encode(),b'1.1')
            for side, record, data in [('request',req,req.get('postData',{})),('response',res,res['content'])]:
                for h in record['headers']:
                    if h['name'].lower() in ('content-length','transfer-encoding','content-encoding'):
                        continue
                    call('add_'+side+'_header',(string,string),h['name'].encode(),h['value'].encode())
                body = data.get('text','').encode() if not data.get('encoding') else b''
                if body:
                    call('add_'+side+'_header',(string,string),b'Content-Length',str(len(body)).encode())
                if side=='request':
                    call('process_request_headers')
                else:
                    call('process_response_headers',(num,string),res['status'],b'HTTP/1.1')
                if body:
                    call('append_'+side+'_body',(string,c.c_size_t),body,len(body))
                call('process_'+side+'_body')
            call('process_logging')
        finally:
            bind('transaction_cleanup',None,ptr)(tx)
        if hits:
            ident = hashlib.sha256(json.dumps(item,sort_keys=True).encode()).hexdigest()
            for detail in hits.values():
                yield dict(transaction=dict(unique_id=ident,time_stamp=item['startedDateTime'],
                    request=dict(method=req['method'],uri=url.path,headers={'Host':url.netloc}),
                    response=dict(http_code=res['status']),messages=[detail]))
    bind('rules_cleanup',num,ptr)(rules)
    bind('cleanup',None,ptr)(engine)
