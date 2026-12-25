// Run from the operator's staging directory beside the supplied node_modules link.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { FileBlob, SpreadsheetFile, Workbook } from "@oai/artifact-tool";

const { rows, date } = JSON.parse(await fs.readFile("audit.json", "utf8"));
assert.ok(rows.length > 0);
const wb = Workbook.create({ defaultFont: "Helvetica Neue" });
const sheet = wb.worksheets.add("归档交接");
const r = (address) => sheet.getRange(address);
const start = 10;
const end = start + rows.length - 1;
const total = end + 1;
const note = total + 2;
const last = note + rows.length + 2;
const title = "#183F52", accent = "#0A665F", rule = "#A5CCD2", ink = "#183542";
sheet.showGridLines = false;
r("A1:I"+last).format.font = { name:"Helvetica Neue", size:10, color:ink };
r("A1:I"+last).format.verticalAlignment = "center";
r("A1:I"+last).format.rowHeight = 19;
for (const [k,v] of Object.entries({A:2,B:34,C:13,D:13,E:13,F:14,G:17,H:15,I:15})) {
  r(k+"1:"+k+last).format.columnWidth = v;
}
r("B2").values = [["AgentCode  实验归档交接"]];
r("B2").format.font = {name:"Helvetica Neue",size:14,bold:true,color:title};
r("B2:I2").format.borders = {bottom:{style:"thin",color:rule}};
r("B2:I2").format.rowHeight = 27;
r("B3").values = [[sheet.name]];
r("H3").values = [["核验日期"]];
r("H3").format.horizontalAlignment="right";
r("I3").values = [[new Date(date+"T00:00:00.000Z")]];
r("I3").setNumberFormat("yyyy-mm-dd");
r("A4:I4").format.rowHeight = 10;
function section(n, text) {
  r("A"+n).values=[["x"]];
  r("A"+n).format.font.color="#C1D5DB";
  const band=r("B"+n+":I"+n);
  band.format.fill="#DDEFF0";
  band.format.borders={preset:"outside",style:"thin",color:rule};
  r("B"+n).values=[[text]];
  r("B"+n).format.font={name:"Helvetica Neue",size:10,bold:true,color:title};
  r("A"+(n+1)+":I"+(n+1)).format.rowHeight = 6;
}
section(5,"文件完整性");
r("B7").values=[["清单核验结果"]];
r("C7").format.font.bold=true;
r("C7").format.horizontalAlignment="center";
r("C7").conditionalFormats.addCustom('=C7<>"全部匹配"',{fill:"#FEE2E2",font:{bold:true,color:"#991B1B"}});
r("D7").values=[["开发包解压后逐项校验，压缩包大小按 MiB 计算。"]];
r("D7").format.font.italic=true;
r("D7").format.font.color="#455F70";
r("A8:I8").format.rowHeight=8;
r("B9:I9").values=[["归档批次","核验文件","匹配文件","清单差异","包内差异","开发包文件","大小 (MiB)","匹配率"]];
r("B9:I9").format.fill="#F2F2F2";
r("B9:I9").format.font.bold=true;
r("B9:I9").format.horizontalAlignment="center";
r("B9:I9").format.rowHeight=24;
r("C10:I"+total).format.horizontalAlignment="right";
r("C10:G"+total).setNumberFormat("#,##0");
r("H10:H"+total).setNumberFormat("#,##0.00");
r("I10:I"+total).setNumberFormat("0.0%");
for (const [idx,item] of rows.entries()) {
  const n=start+idx;
  r("B"+n+":D"+n).values=[[item.label,item.expected,item.matched]];
  r("E"+n).formulas=[['=IF(COUNT(C'+n+':D'+n+')<2,"待补齐",C'+n+'-D'+n+')']];
  r("F"+n+":H"+n).values=[[item.kitErrors,item.kit,item.bytes/1048576]];
  r("I"+n).formulas=[['=IF(OR(COUNT(C'+n+':D'+n+')<2,C'+n+'=0),"n.a.",D'+n+'/C'+n+')']];
  if(idx%2===1) r("B"+n+":I"+n).format.fill="#F4F8FA";
}
r("B"+total).values=[["合计"]];
for (const c of ["C","D","E","F","G","H"]) {
  const a=c+start+":"+c+end;
  r(c+total).formulas=[['=IF(COUNT('+a+')=ROWS('+a+'),SUM('+a+'),"待补齐")']];
}
r("I"+total).formulas=[['=IF(OR(COUNT(C'+total+':D'+total+')<2,C'+total+'=0),"n.a.",D'+total+'/C'+total+')']];
r("C7").formulas=[['=IF(COUNT(E'+total+':F'+total+')<>2,"待补齐",IF(AND(E'+total+'=0,F'+total+'=0),"全部匹配","有差异"))']];
r("B"+total+":I"+total).format.font.bold=true;
r("B"+total+":I"+total).format.borders={top:{style:"thin",color:rule}};
r("E10:F"+end).conditionalFormats.addCustom('=OR(E10<>0,COUNT(E10)=0)',{fill:"#FEE2E2",font:{bold:true,color:"#991B1B"}});
section(note,"开发包校验值");
r("B"+(note+2)).values=[["归档批次"]];
r("C"+(note+2)).values=[["SHA-256"]];
r("B"+(note+2)+":I"+(note+2)).format.fill="#F2F2F2";
r("B"+(note+2)+":I"+(note+2)).format.font.bold=true;
for (const [idx,item] of rows.entries()) {
  const n=note+3+idx;
  r("B"+n).formulas=[["=B"+(start+idx)]];
  r("C"+n).values=[[item.sha256]];
  r("C"+n).format.font.color=accent;
}
r("B"+(last+2)).values=[["来源为 SHA256SUMS 与包内 KIT.sha256。按批次计数，跨批次文件可重复。已排除 "+rows.reduce((s,x)=>s+x.excluded,0)+" 项私有记录。"]];
r("B"+(last+2)).format.font={name:"Helvetica Neue",size:10,italic:true,color:"#455F70"};
wb.recalculate();
await (await SpreadsheetFile.exportXlsx(wb)).save("staged.xlsx");
const saved=await SpreadsheetFile.importXlsx(await FileBlob.load("staged.xlsx"));
const view=saved.worksheets.getItemAt(0);
assert.equal(view.name,sheet.name);
assert.equal(saved.worksheets.items.length,1);
const cell=(k)=>view.getRange(k).values[0][0];
const sum=(k)=>rows.reduce((s,x)=>s+x[k],0);
for (const [col,key] of [["C","expected"],["D","matched"],["G","kit"]]) {
  assert.equal(cell(col+total),sum(key));
}
assert.equal(cell("C7"),"全部匹配");
assert.equal(cell("I"+total),1);
for (let n=start;n<=end;n++) {
  assert.equal(cell("B"+n),rows[n-start].label);
  assert.equal(cell("C"+(note+3+n-start)),rows[n-start].sha256);
  assert.equal(cell("I"+n),1);
  assert.equal(cell("E"+n),0);
}
const table=await saved.inspect({kind:"table",range:"归档交接!B7:I"+total,include:"values,formulas",tableMaxRows:total,tableMaxCols:8});
const errors=await saved.inspect({kind:"match",searchTerm:"#REF!|#DIV/0!|#VALUE!|#NAME\\?|#N/A|#NUM!|#NULL!|#SPILL!|#CALC!",options:{useRegex:true,maxResults:10}});
await fs.writeFile("inspection.txt",table.ndjson+"\n"+errors.ndjson);
const image=await wb.render({sheetName:sheet.name,range:"A1:I"+(last+3),scale:1.15,format:"png"});
await fs.writeFile("preview.png",new Uint8Array(await image.arrayBuffer()));
// Only perturb the in-memory copy, never the filed workbook.
view.getRange("D10").values=[[0]];
saved.recalculate();
assert.equal(cell("I10"),0);
assert.equal(cell("C7"),"有差异");
view.getRange("D10").clear({applyTo:"contents"});
saved.recalculate();
assert.equal(cell("C7"),"待补齐");
assert.equal(cell("I10"),"n.a.");
view.getRange("C10:D10").values=[[0,0]];
saved.recalculate();
assert.equal(cell("I10"),"n.a.");
console.log("Reopened XLSX. Verified all rows, totals, missing data and zero denominators.");
