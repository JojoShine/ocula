import { expect,it } from "vitest";
import { storageRows } from "../host-storage";

const row=(name:string,type:string,parent="",mount="",fs="",key=name)=>
  `NAME="${name}" KNAME="${key}" PKNAME="${parent}" TYPE="${type}" SIZE="1073741824" FSTYPE="${fs}" MOUNTPOINT="${mount}"`;

it("distinguishes mounted disks, partitions without a mount and disks without partitions",()=>{
  const rows=storageRows([
    row("vda","disk"),row("vda1","part","vda"),row("vda2","part","vda","/","ext4"),
    row("vdb","disk","","/data\\x20disk","xfs"),row("vdc","disk"),row("loop0","loop")
  ].join("\n"));
  expect(rows.map(r=>[r.name,r.depth,r.state,r.mount])).toEqual([
    ["vda",0,"2 个分区",""],["vda1",1,"未挂载",""],["vda2",1,"已挂载","/"],
    ["vdb",0,"整盘挂载","/data disk"],["vdc",0,"未见分区或挂载",""]
  ]);
});

it("preserves all LVM parents without counting a shared volume twice",()=>{
  const rows=storageRows([
    row("sda","disk"),row("sda1","part","sda","","LVM2_member"),
    row("vg-data","lvm","sda1","/data","xfs","dm-0"),
    row("sdb","disk"),row("sdb1","part","sdb","","LVM2_member"),
    row("vg-data","lvm","sdb1","/data","xfs","dm-0")
  ].join("\n"));
  expect(rows.filter(r=>r.state==="LVM 物理卷")).toHaveLength(2);
  expect(rows.filter(r=>r.type==="lvm")).toMatchObject([{name:"vg-data",depth:2,parentNames:["sda1","sdb1"],mount:"/data"}]);
});

it("does not infer an unused disk when the layout is unavailable or incomplete",()=>{
  expect(storageRows()).toEqual([]);
  expect(storageRows(row("sda","disk")+"\npartial")).toEqual([]);
});
