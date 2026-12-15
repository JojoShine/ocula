type Sample = [number, string, string, number, number, number, number, number, number, number];

export function parseSamples(text: string): Sample[] {
  const rows: Sample[] = [];
  for (const line of text.split("\n")) {
    if (!line) continue;
    try {
      const r = JSON.parse(line);
      if (Array.isArray(r) && r.length === 10 && typeof r[1] === "string" && typeof r[2] === "string"
          && [r[0], ...r.slice(3)].every(n => Number.isSafeInteger(n) && n >= 0)
          && (!rows.length || r[0] > rows[rows.length-1][0])) rows.push(r as Sample);
    } catch { /* A concurrent append can leave the final line incomplete. */ }
  }
  return rows;
}

export function summarize(rows: Sample[], start: number, end: number, count: number) {
  const width = (end - start) / count;
  const buckets = Array.from({length:count}, (_,i) => ({ time:start+i*width, rx:0, tx:0, ms:0 }));
  let latest: {rxBps:number; txBps:number; at:number} | null = null;
  let drops = 0, errors = 0;
  for (let i = 1; i < rows.length; i++) {
    const a = rows[i-1], b = rows[i];
    if (b[0] <= start || b[0] > end) continue;
    const elapsed = b[0] - a[0];
    latest = null;
    if (elapsed <= 0 || elapsed > 150000 || a[1] !== b[1] || a[2] !== b[2] || a[3] !== b[3]
        || [4,5,6,7,8,9].some(k => b[k] < a[k])) continue;
    const rx = b[4] - a[4], tx = b[5] - a[5];
    latest = {rxBps:rx*8000/elapsed, txBps:tx*8000/elapsed, at:b[0]};
    drops += b[6]-a[6]+b[7]-a[7];
    errors += b[8]-a[8]+b[9]-a[9];
    // Share a measured interval across time buckets in proportion to its overlap.
    for (let j = Math.max(0, Math.floor((a[0]-start)/width)); j < count && buckets[j].time < b[0]; j++) {
      const p = buckets[j];
      const ms = Math.min(b[0], p.time + width) - Math.max(a[0], p.time);
      p.ms += ms;
      p.rx += rx * ms / elapsed;
      p.tx += tx * ms / elapsed;
    }
  }
  const seconds = buckets.reduce((n,b)=>n+b.ms,0)/1000;
  const points = buckets.map(b => ({time:b.time, rxBps:b.ms ? b.rx*8000/b.ms : null, txBps:b.ms ? b.tx*8000/b.ms : null}));
  return { latest: latest && end-latest.at <= 150000 ? latest : null, points, seconds, drops, errors,
    rx:Math.round(buckets.reduce((n,b)=>n+b.rx,0)), tx:Math.round(buckets.reduce((n,b)=>n+b.tx,0)) };
}
