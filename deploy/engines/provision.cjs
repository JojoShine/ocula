// Run inside the Web container. Redirect stdout only to a private file on the host.
const key = process.argv[2];
const base = 'http://127.0.0.1:3200/api/v1/';
async function provision() {
  if (process.stdout.isTTY || !['crowdsec','sigma','crs','zap','suricata'].includes(key)) throw Error();
  let cookie = '';
  async function api(path,method='GET',data) {
    const res = await fetch(base+path,{method,headers:{cookie,'content-type':'application/json'},
      body:data && JSON.stringify(data),redirect:'error',signal:AbortSignal.timeout(12000)});
    if (!res.ok) throw Error();
    if (path==='auth/login') cookie=res.headers.get('set-cookie').split(';')[0];
    return res;
  }
  await api('auth/login','POST',{username:process.env.OCULA_ADMIN_USERNAME,password:process.env.OCULA_ADMIN_PASSWORD});
  try {
    const {feed}=await (await api('external-alerts?provider='+key)).json();
    if(feed.enabled) throw Error('Already provisioned');
    const {token}=await (await api('external-alerts','PATCH',{action:'rotate',provider:key,revision:feed.revision})).json();
    if(!/^ocula_feed_[0-9a-f]{64}$/.test(token))throw Error();
    process.stdout.write(token);
  } finally {
    await api('auth/logout','POST',{});
  }
}
provision().catch(()=>{console.error('Provisioning failed, verify feed state');process.exitCode=1});
