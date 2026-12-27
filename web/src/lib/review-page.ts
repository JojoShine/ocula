import {buildPaginationMeta,parsePaginationParams} from "./pagination";
import {stages,type Review} from "./review";

export function reviewPage(rows:Review[],params:URLSearchParams){
  const term=params.get("q")?.trim().toLowerCase();
  const domain=params.get("domain"),stage=params.get("stage");
  const results=term?rows.filter(r=>[r.target,r.title,...r.origins,...(r.webSources??[]).map(s=>s.ip),
    ...r.sources,...r.details].some(text=>text.toLowerCase().includes(term))):rows;
  const list=domain?results.filter(r=>r.domain===domain):results;
  const stageCounts:Record<string,number>={};
  for(const r of list)stageCounts[r.state]=(stageCounts[r.state]??0)+1;
  const selected=stage==="auto"?(stageCounts.pending?"pending":list[0]?.state??"pending"):
    stage&&Object.hasOwn(stages,stage)?stage:"pending";
  const domainCounts:Record<string,number>={"":0};
  for(const r of results)if(r.state===selected){
    domainCounts[""]++;
    domainCounts[r.domain]=(domainCounts[r.domain]??0)+1;
  }
  const matches=list.filter(r=>r.state===selected);
  const {page,pageSize}=parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const pagination=buildPaginationMeta(matches.length,page,pageSize);
  const start=(pagination.page-1)*pageSize;
  return {rows:matches.slice(start,start+pageSize),pagination,stageCounts,domainCounts,selected};
}
