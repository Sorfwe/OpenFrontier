const fs=require("fs");
const [trace,file,num]=process.argv.slice(2);
const n=Number(num);
let expected,p,fp,effects,called;
function eq(x) {
    if ((x>>>0)!==expected[p++]) throw Error("mismatch");
}
const env={
    invoke(...args) {
        called++;
        eq(3);
        args.forEach(eq);
        effects.push(3,...args);
        const v=expected[p++];
        fp=expected[p++];
        return v;
    },
    floatResult(){ return fp; },
    result(v,f){eq(4);eq(v);eq(f);effects.push(4,v,f);}
};
for (const width of [8,16,32]){
    env["read"+width]=a=>{eq(1);eq(width/8);eq(a);return expected[p++];};
    env["write"+width]=(a,v)=>{
        v=v&(width===32?-1:(1<<width)-1);
        eq(2);eq(width/8);eq(a);eq(v);
        effects.push(2,width,a,v);
    };
}
const wasm=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(file)),{env}).exports;
function test(fn,args,trace){
    expected=trace;p=0;effects=[];fp=0;
    fn(...args);
    if(p!==expected.length) throw Error("tail");
    return effects.join(",");
}
const out=fs.openSync(trace+".csv","w");
const counts={};
async function check(){
    for await(const line of require("readline").createInterface({input:fs.createReadStream(trace)})){
        const [idx,records]=JSON.parse(line), fn=wasm["unit"+idx];
        if(records.length!==2*n || !fn) throw Error("missing");
        let sets=[new Set(),new Set()],status="pass", maxCalls=[0,0];
        try {
            records.forEach(([a,t],i)=>{
                const j=Math.floor(i/n);
                called=0;
                sets[j].add(test(fn,a,t));
                maxCalls[j]=Math.max(maxCalls[j],called);
            });
            if(sets.some(s=>s.size<2)) status="constant";
        }catch(e){status=e.message;}
        if(status==="pass"){
            const [a,t]=records[0];
            let caught=false;
            t[t.length-2]^=1;
            try{test(fn,a,t);}catch(e){caught=e.message==="mismatch";}
            if(!caught)throw Error("negative control failed");
        }
        fs.writeSync(out,[idx,status,...sets.map(s=>s.size),...maxCalls].join(",")+"\n");
        counts[status]=(counts[status]||0)+1;
    }
    fs.closeSync(out);
    console.log(JSON.stringify(counts));
}
check();
