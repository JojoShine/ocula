import { z } from "zod";

const stages = {
  config:"接入配置", network:"网络连接", handshake:"SSH 握手", auth:"身份认证", metrics:"指标采集", save:"保存配置",
};
const reasons = {
  timeout:"等待超时。", refused:"目标端口拒绝连接。", unreachable:"无法到达目标网络或主机。",
  dns:"无法解析主机地址。", reset:"连接被重置。", closed:"连接已中断。", disconnect:"SSH 服务端主动断开连接。",
  rejected:"SSH 认证失败，请核对账号、凭据和服务器允许的认证方式。",
  fingerprint:"主机指纹不匹配，已停止认证。", negotiation:"SSH 协议协商失败。",
  decrypt:"无法解密凭据，请核对设备密钥并重新录入。", invalid:"SSH 参数或密钥格式无效。",
  exec:"无法执行只读采集命令。", output:"读取系统指标失败。", limit:"指标输出超出限制。",
  exit:"采集命令未成功完成，请核对 Linux 环境。", parse:"未读到有效的 Linux 指标，请检查只读权限。",
  key:"控制台未配置设备加密密钥。", duplicate:"该 SSH 地址和端口已经接入。", missing:"设备不存在。",
  failed:"操作失败，请检查此阶段的服务状态。",
};

export type Stage = keyof typeof stages;
export type Reason = keyof typeof reasons;
export const diagnostic = z.object({
  stage:z.string().refine((s):s is Stage=>Object.hasOwn(stages,s)),
  code:z.string().refine((s):s is Reason=>Object.hasOwn(reasons,s)),
  durationMs:z.number().int().nonnegative(),port:z.number().int().min(1).max(65535),
});
export type SshDiagnostic = z.infer<typeof diagnostic>;
export function describeFailure(stage:Stage,code:Reason){
  return stages[stage]+" · "+reasons[code];
}
export function describeDuration(ms:number){
  return ms<1000?ms+" 毫秒":(ms/1000).toFixed(1)+" 秒";
}
