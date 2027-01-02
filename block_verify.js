const fs=require("fs"), path=require("path"), dir=process.argv[2];
const file=name=>path.join(dir,name);
const binary=new WebAssembly.Module(fs.readFileSync(process.argv[3]||file("linked.wasm")));
let seed,ram,events,sites;
const env={
    cacheEvent:(op,index)=>events.push(5,op>>>0,index>>>0),
    result:(v,f)=>events.push(4,v>>>0,f>>>0),
    observe:site=>{
        if(events.length>100000)throw new WebAssembly.RuntimeError("trace limit");
        sites.add(site);events.push(3,site);
    }
};
for(const n of [1,2,4]){
    env["read"+(8*n)]=a=>{
        let value=0;
        for(let i=0;i<n;i++){
            const word=0x1000000+(Math.imul(((a+i)>>>2)+seed*37,0x9e3779b1)&0xfffff8);
            const byte=ram.get(a+i)??(word>>>(8*((a+i)&3))&255);
            value|=byte<<(8*i);
        }
        events.push(1,n,a,value>>>0);
        return value;
    };
    env["write"+(8*n)]=(a,v)=>{
        for(let i=0;i<n;i++)ram.set(a+i,(v>>>(8*i))&255);
        events.push(2,n,a,(v&(n===4?-1:(1<<(n*8))-1))>>>0);
    };
}
for(const imp of WebAssembly.Module.imports(binary)){
    if(imp.module!=="env"||!Object.hasOwn(env,imp.name))throw Error("unknown dependency");
}
const compiled=new WebAssembly.Instance(binary,{env}).exports;
const rows=["id,status,cases,sites,mult,distinct0,distinct811"];
const stats={};
const diagnostics={};
async function verify(){
    const lines=require("readline").createInterface({input:fs.createReadStream(file("original.jsonl"))});
    for await(const line of lines){
        const [id,cases,required,mult,seedBase=0]=JSON.parse(line);
        if(cases.length!==256||!required.length)throw Error("missing cases or calls");
        let status="pass",count=0;
        const absent=[];
        const distinct=[new Set(),new Set()];
        for(let i=0;i<256;i++){
            const side=i>>7;
            if(i%128===0)sites=new Set();
            const [args,original,initial={}]=cases[i];
            seed=seedBase+(side?811:0)+i%128;
            events=[];ram=new Map();
            for(const [addr,v] of Object.entries(initial)){
                for(let b=0;b<4;b++)ram.set(Number(addr)+b,(v>>>(b*8))&255);
            }
            try{compiled["unit"+id](...args);}
            catch(e){if(!(e instanceof WebAssembly.RuntimeError))throw e;status="trap";diagnostics[id]={seed,error:e.message};break;}
            if(events.length!==original.length||events.some((x,j)=>x!==original[j])){
                let at=0;
                while(at<Math.min(events.length,original.length)&&events[at]===original[at])at++;
                diagnostics[id]={seed,at,expected:original.slice(Math.max(0,at-6),at+6),got:events.slice(Math.max(0,at-6),at+6)};
                status="mismatch";break;
            }
            let effects=[];
            for(let j=0;j<events.length;){
                const tag=events[j],len=tag===3?2:(tag===4||tag===5)?3:4;
                if(tag===2||tag===4)effects.push(...events.slice(j,j+len));
                j+=len;
            }
            distinct[side].add(effects.join(","));
            count++;
            if(i%128===127){
                absent.push(required.filter(site=>!sites.has(site)));
                if(absent[side].length)status="partial";
            }
        }
        if(status==="pass"&&distinct.some(s=>s.size<2))status="constant";
        if(status==="partial")diagnostics[id]={absent};
        rows.push([id,status,count,required.length,mult,...distinct.map(s=>s.size)].join(","));
        stats[status]=(stats[status]||0)+1;
    }
    fs.writeFileSync(file("chains.csv"),rows.join("\n")+"\n");
    fs.writeFileSync(file("diagnostics.json"),JSON.stringify(diagnostics,null,2));
    console.log(stats);
}
verify();
