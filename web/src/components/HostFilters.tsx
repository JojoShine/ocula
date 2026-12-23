"use client";

import { Search } from "lucide-react";
import { hostFilters } from "@/lib/host-filters";
import { HostTagSelect } from "./HostTags";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";

const systemNames = new Map([
  ["kylin","银河麒麟"], ["ubuntu","Ubuntu"], ["centos","CentOS"], ["rocky","Rocky Linux"],
  ["debian","Debian"], ["rhel","Red Hat Enterprise Linux"], ["unknown","系统未识别"],
]);

export const emptyFilters = { q:"", os:"", minCores:"", maxCores:"", minMemory:"", maxMemory:"", tag:"" };
type Filters = typeof emptyFilters;

export function hostFilterQuery({tag,...fields}:Filters) {
  const params=new URLSearchParams();
  for (const [key,value] of Object.entries(fields)) if(value.trim()) params.set(key,value.trim());
  if (tag==="-") params.set("untagged","1");
  else if (tag) params.set("tag",tag.slice(1));
  return hostFilters.safeParse(Object.fromEntries(params)).success ? params.toString() : null;
}

export function HostFilters({value,options,systems,onChange,invalid}:{
  value: Filters; options:string[]; systems:string[]; onChange:(f:Filters)=>void; invalid:boolean;
}) {
  return <div className="flex flex-wrap items-center gap-3 text-sm">
    <Input type="search" aria-label="搜索主机名称或 IP" placeholder="搜索主机名称或 IP" leftIcon={<Search size={16}/>}
      maxLength={253} containerClassName="min-w-0 flex-1 basis-56" value={value.q} onChange={e=>onChange({...value,q:e.target.value})}/>
    {(["Cores","Memory"] as const).map(key=>{
      const cpu=key==="Cores", label=cpu?"CPU 核数":"内存 (GiB)";
      return <div key={key} className="flex min-w-0 items-center gap-2">
        <span className="whitespace-nowrap">{label}</span>
        {(["min","max"] as const).map(bound=>{
          const field=`${bound}${key}` as const;
          const placeholder=bound==="min"?"最小":"最大";
          return <div key={field} className="flex min-w-0 items-center gap-2">
            {bound==="max" && <span className="text-slate-400">–</span>}
            <Input type="number" aria-label={placeholder+label} placeholder={placeholder}
              className="max-w-24" min={cpu?1:0} step={cpu?1:0.1} value={value[field]}
              onChange={e=>onChange({...value,[field]:e.target.value})}/>
          </div>;
        })}
      </div>;
    })}
    <Select ariaLabel="操作系统" className="w-40 max-w-full" value={value.os} onChange={os=>onChange({...value,os})}
      options={[{value:"",label:"全部操作系统"}, ...Array.from(new Set([...systems,value.os].filter(Boolean)),
        id=>({value:id,label:systemNames.get(id)??id}))]}/>
    <HostTagSelect value={value.tag} options={options} onChange={tag=>onChange({...value,tag})}/>
    <button type="button" className="px-2 py-2 text-cyan-700 hover:underline disabled:text-slate-500 disabled:no-underline dark:text-cyan-300"
      disabled={!Object.values(value).some(Boolean)} onClick={()=>onChange(emptyFilters)}>重置</button>
    {invalid && <p className="w-full text-amber-600 dark:text-amber-400" role="alert">
      CPU 核数须为正整数，内存按 GiB 最多保留一位小数，最小值不能大于最大值。
    </p>}
  </div>;
}
