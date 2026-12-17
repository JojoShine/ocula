export const providers=["crowdsec","crs","zap","suricata","sigma"] as const;
export type Provider=typeof providers[number];
export const feedNames:Record<Provider,string>={
  crowdsec:"CrowdSec",crs:"OWASP CRS",zap:"ZAP",suricata:"Suricata",sigma:"Sigma / SIEM",
};
