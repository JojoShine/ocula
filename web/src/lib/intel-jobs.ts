import {correlate} from "./intel-match";
import {syncDue} from "./intel-sync";

const state=globalThis as typeof globalThis & {intelTimer?:NodeJS.Timeout};
export function startIntel(){
  if(state.intelTimer)return;
  let working=false,checking=false;
  const run=()=>{
    if(!working){
      working=true;
      void correlate().catch(()=>console.warn("[ocula] intelligence matching failed")).finally(()=>{working=false});
    }
    if(!checking){
      checking=true;
      void syncDue().catch(()=>console.warn("[ocula] intelligence check failed")).finally(()=>{checking=false});
    }
  };
  state.intelTimer=setInterval(run,60000);
  state.intelTimer.unref();
  setTimeout(run,12000).unref();
}
