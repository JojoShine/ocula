type Block = {
  name: string;
  key: string;
  parents: string[];
  type: string;
  size: number;
  fs: string;
  mount: string;
};

export type StorageRow = Block & { depth: number; state: string; parentNames: string[] };

// lsblk --pairs escapes unsafe bytes, including spaces and UTF-8 on C locales.
function unescapeField(text: string) {
  return text.replace(/(?:\\x[0-9a-fA-F]{2})+/g, bytes =>
    new TextDecoder().decode(Uint8Array.from(bytes.split("\\x").slice(1), hex=>parseInt(hex,16))));
}

function state(block: Block, children: Block[]) {
  const partitions = children.filter(child=>child.type==="part").length;
  if (block.mount==="[SWAP]") return "交换空间";
  if (block.mount) return block.type==="disk" ? "整盘挂载" : "已挂载";
  if (partitions) return partitions+" 个分区";
  if (block.fs==="LVM2_member") return "LVM 物理卷";
  if (block.fs==="linux_raid_member") return "RAID 成员";
  if (block.fs==="swap") return "交换分区";
  if (children.length) return "下接卷设备";
  return block.type==="disk" ? "未见分区或挂载" : "未挂载";
}

export function storageRows(raw?: string): StorageRow[] {
  if (!raw || raw.length>16384) return [];
  const blocks = new Map<string,Block>();
  for (const line of raw.trim().split("\n")) {
    const match = /^NAME="([^"]+)" KNAME="([^"]+)" PKNAME="([^"]*)" TYPE="([^"]+)" SIZE="(\d+)" FSTYPE="([^"]*)" MOUNTPOINT="([^"]*)"$/.exec(line);
    if (!match) return [];
    const [,name,key,parent,type,bytes,fs,mount] = match.map(unescapeField);
    const size = Number(bytes);
    if (!Number.isSafeInteger(size) || (mount && mount!=="[SWAP]" && !mount.startsWith("/"))) return [];
    if (!size || ["loop","rom","ram"].includes(type) || /^zram\d+$/.test(key)) continue;
    const existing = blocks.get(key);
    if (existing) {
      // A logical volume spanning multiple physical volumes appears under each parent.
      if (parent && !existing.parents.includes(parent)) existing.parents.push(parent);
    } else {
      blocks.set(key,{name,key,parents:parent?[parent]:[],type,size,fs,mount});
    }
  }
  const rows: StorageRow[] = [];
  const visited = new Set<string>();
  const all = [...blocks.values()];
  function visit(b: Block, depth: number) {
    if (visited.has(b.key)) return;
    visited.add(b.key);
    const children = all.filter(child=>child.parents.includes(b.key));
    rows.push({...b,depth,state:state(b,children),parentNames:b.parents.map(k=>blocks.get(k)?.name ?? k)});
    children.forEach(child=>visit(child,depth+1));
  }
  all.filter(b=>!b.parents.length).forEach(b=>visit(b,0));
  all.forEach(b=>visit(b,0));
  return rows;
}
