// Compare only the observed prefix, including the delay-slot argument.
const fs=require("fs"),path=require("path"),dir=process.argv[2];
const ram=fs.readFileSync(path.join(dir,"ee.bin"));
const cases=JSON.parse(fs.readFileSync(path.join(dir,"dispatch","cases.json")));
const binary=new WebAssembly.Module(fs.readFileSync(process.argv[3]));
let trace,fields,writes;
const callbacks=JSON.parse(fs.readFileSync(path.join(dir,"dispatch","callbacks.json")));
const base=0x2100000;
const env={
  read32(a){
    if(a===base+4||a===base+8)return fields[(a-base)/4-1];
    if(a%4||a<4096||a>ram.length-4)throw Error("invalid read");
    return ram.readUInt32LE(a);
  },
  write32(a,x){
    if(a===base+4||a===base+8)fields[(a-base)/4-1]=x>>>0;
    else {writes.push([a,4,x>>>0]);ram.writeUInt32LE(x>>>0,a);}
  },
  write8(a,x){writes.push([a,1,x&255]);ram.writeUInt8(x&255,a);},
  identify(slot,pc,arg){
    trace.push([slot,pc>>>0,arg>>>0]);
    return callbacks[pc]||0;
  }
};
const code=new WebAssembly.Instance(binary,{env}).exports;
for(const [i,row] of cases.entries()){
  fields=[row.old,0];trace=[];writes=[];
  const stop=code.transition(base,row.next);
  if(stop!==row.stop||JSON.stringify([trace,fields,writes])!==JSON.stringify([row.trace,row.fields,row.writes]))
    throw Error("dispatch mismatch at case "+i);
  for(const [addr,hex] of row.restore)Buffer.from(hex,"hex").copy(ram,addr);
}
