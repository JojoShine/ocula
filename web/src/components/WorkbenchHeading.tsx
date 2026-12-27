import React from "react";

export const workbenchPurpose = "查看业务运行状态、请求趋势和待办，定位异常业务。";

export function WorkbenchHeading({title,children,description=workbenchPurpose}:{
  title:string;children:React.ReactNode;description?:string;
}) {
  return <div className="flex-col !items-start !gap-0.5">
    <div className="flex items-center gap-2"><h1>{title}</h1>{children}</div>
    <p className="text-xs leading-5 text-slate-600 dark:text-slate-400">{description}</p>
  </div>;
}
