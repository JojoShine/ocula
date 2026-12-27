import {useCallback,useEffect,useRef,useState} from "react";
import {apiFetch} from "@/lib/ui-types";

export function useEngineStatus<T>(url:string,interval:number,active=true){
  const [data,setData]=useState<T>();
  const [refreshError,setError]=useState("");
  const request=useRef<AbortController|undefined>(undefined);
  const load=useCallback(async()=>{
    request.current?.abort();
    const controller=new AbortController();
    request.current=controller;
    const timeout=setTimeout(()=>controller.abort("timeout"),12000);
    try{
      const next=await apiFetch<T>(url,{cache:"no-store",signal:controller.signal});
      if(!controller.signal.aborted){setData(next);setError("")}
    }catch{
      if(!controller.signal.aborted||controller.signal.reason==="timeout")setError("刷新失败，将自动重试");
    }finally{
      clearTimeout(timeout);
      if(request.current===controller)request.current=undefined;
    }
  },[url]);

  useEffect(()=>{
    if(!active)return;
    function refresh(){
      if(!document.hidden&&!request.current)void load();
    }
    refresh();
    const timer=setInterval(refresh,interval);
    document.addEventListener("visibilitychange",refresh);
    window.addEventListener("focus",refresh);
    return ()=>{
      clearInterval(timer);
      document.removeEventListener("visibilitychange",refresh);
      window.removeEventListener("focus",refresh);
      request.current?.abort();
      request.current=undefined;
    };
  },[active,interval,load]);
  return {data,load,refreshError};
}
