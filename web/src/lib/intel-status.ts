type Source={id:string;name:string;hours:number;feed:boolean;inactive:boolean;enabled:boolean;count:number;version?:string;previous?:string;
  checked?:string;success?:string;failures:number;error?:string;next?:string;busy:boolean;stale:boolean};
export type CveSyncDetails = {
  nvd: { keyUsed?: boolean; completed: number; total: number; rules: number };
  osv: { queried: number; rules: number; error: string | null };
  cisa: { version: string; entries: number; error: string | null };
};
export type CveSyncStatus = {
  lastSyncAt: string | null;
  lastSyncStatus: string | null;
  lastSyncError: string | null;
  lastSyncDetails: CveSyncDetails | null;
  syncIntervalHours: number;
  autoSync: boolean;
};
export type IntelState={mirror?:string|null;admin:boolean;configured:boolean;publicKey?:string;sources:Source[];
  scans:{landing?:{watched:number;scanned:number;skipped:number;errors:number;at:number};name:string;at:string;files:number;skipped:number;errors:number;yara:boolean;scanned:number}[];
  subscriptions:{name:string;checkedAt:string;enabled:boolean;failed:boolean;version:number}[];
  cve:CveSyncStatus|null};

export function sourceStatus(s:Source,configured:boolean){
  return s.inactive?"已停用或未纳管":
    !s.enabled?"同步暂停":s.busy?"正在检查":s.feed&&!configured?"待配置密钥":
    s.error?"检查失败":s.stale?"已过期":s.success?s.feed?"已同步":"已检查":"待检查";
}
