import { Unzip, UnzipInflate, strFromU8 } from "fflate";
import { inventoryRows, type SheetRow } from "./host-inventory";

// Only inflate workbook metadata, shared strings and worksheets, with a cumulative output limit.
export async function readInventory(file: File) {
  if (!/\.xlsx$/i.test(file.name) || file.size>4*1024*1024) throw new Error("请选择 4 MB 以内的 .xlsx 文件。");
  const files=new Map<string,Uint8Array[]>();
  let bytes=0, count=0;
  const zip=new Unzip(entry=>{
    if(++count>512) throw new Error("工作簿包含太多文件。");
    if(!/^xl\/(workbook|_rels\/workbook\.xml\.rels|sharedStrings|worksheets\/sheet\d+)(\.xml)?$/.test(entry.name)) return;
    if(files.has(entry.name)) throw new Error("工作簿结构重复。");
    const chunks:Uint8Array[]=[];
    files.set(entry.name,chunks);
    entry.ondata=(error,chunk)=>{
      if(error) throw error;
      bytes+=chunk.length;
      if(bytes>12*1024*1024) throw new Error("工作表解压后超过 12 MB，请精简后导入。");
      chunks.push(chunk.slice());
    };
    entry.start();
  });
  zip.register(UnzipInflate);
  const data=new Uint8Array(await file.arrayBuffer());
  for(let i=0;i<data.length;i+=8192) zip.push(data.subarray(i,i+8192),i+8192>=data.length);
  function xml(path:string){
    const chunks=files.get(path);
    if(!chunks) throw new Error("文件格式不完整，请另存为标准 .xlsx 文件。");
    const raw=new Uint8Array(chunks.reduce((n,c)=>n+c.length,0));
    let offset=0;
    for(const part of chunks){raw.set(part,offset);offset+=part.length;}
    const text=strFromU8(raw);
    if(/<!DOCTYPE|<!ENTITY/i.test(text)) throw new Error("不支持包含外部实体的文件。");
    const doc=new DOMParser().parseFromString(text,"application/xml");
    if(doc.querySelector("parsererror")) throw new Error("无法解析工作表。");
    return doc;
  }
  const first=xml("xl/workbook.xml").querySelector("sheet");
  const id=first?.getAttribute("r:id");
  const target=Array.from(xml("xl/_rels/workbook.xml.rels").querySelectorAll("Relationship"))
    .find(r=>r.getAttribute("Id")===id)?.getAttribute("Target")?.replace(/^\/?xl\//,"");
  if(!target || !/^worksheets\/sheet\d+\.xml$/.test(target) || (first?.hasAttribute("state") && first.getAttribute("state")!=="visible"))
    throw new Error("请把待导入的可见工作表放在首位。");
  const content=(node:Element)=>Array.from(node.querySelectorAll("t"),t=>t.textContent??"").join("").trim();
  const strings=files.has("xl/sharedStrings.xml")?Array.from(xml("xl/sharedStrings.xml").querySelectorAll("si"),content):[];
  const rows:SheetRow[]=[];
  for(const r of Array.from(xml("xl/"+target).querySelectorAll("sheetData > row"))){
    const cells:Record<string,string>={};
    for(const cell of Array.from(r.querySelectorAll("c"))){
      const key=cell.getAttribute("r")?.match(/^[A-Z]{1,3}/)?.[0];
      if(!key) continue;
      const kind=cell.getAttribute("t"), v=cell.querySelector("v")?.textContent?.trim()??"";
      cells[key]=cell.querySelector("f")?"\u0000":kind==="s"?(strings[Number(v)]??""):kind==="inlineStr"?content(cell):v;
    }
    rows.push({row:Number(r.getAttribute("r"))||rows.length+1,cells});
  }
  return inventoryRows(rows);
}
