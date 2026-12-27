import type {Review} from "./review";

type Build=()=>Promise<Review[]>;
// Next can load instrumentation and API routes in different bundles. Keep one
// builder (and therefore one catalog and inventory cache) per server process.
const state=globalThis as typeof globalThis & {oculaVersionReview?:{read:Build;schedule:()=>void}};

export function startVersionReview(build:Build){
  if(state.oculaVersionReview)return;
  let scheduled=false,dirty=false,ready=false;
  let running:Promise<void>|undefined;
  function schedule(){
    if(running){dirty=true;return}
    if(scheduled)return;
    scheduled=true;
    setTimeout(()=>{
      scheduled=false;
      const started=Date.now();
      running=build().then(rows=>{
        if(!ready)console.info("[ocula] version review ready",rows.length,"groups in",Date.now()-started,"ms");
        ready=true;
      },()=>{
        console.warn("[ocula] version review precompute unavailable");
      }).finally(()=>{
        running=undefined;
        if(dirty){dirty=false;schedule()}
      });
    },1000).unref();
  }
  state.oculaVersionReview={
    schedule,
    async read(){
      if(running)await running;
      // Recheck inputs and assemble new mutable rows for every reader.
      return build();
    },
  };
  schedule();
}

export function scheduleVersionReview(){
  state.oculaVersionReview?.schedule();
}

export function readVersionReview(fallback:Build){
  return state.oculaVersionReview?.read()??fallback();
}
