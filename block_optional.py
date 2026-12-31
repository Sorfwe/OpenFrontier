"""Specialize two guarded indirect calls only for provably null callbacks."""
from functools import lru_cache
from hashlib import sha256
from struct import iter_unpack,pack
from collections import deque,defaultdict

# Both layouts save the optional argument in s2. All JALR instructions
# lie behind a zero test of s2. Ignore only direct destinations and the
# immediate halves of one relocated address unrelated to the guard.
LAYOUTS={
  144:('f82f786948c94fb8bdefb7d0c68c791ba37f48990ee6efe00c569567a6c85ed5',6),
  356:('264610ea5b8950a08b32ee82accb75517e08fa0db7213d4753bae087b1c7075d',5)
}

def callback(body):
    if len(body) not in LAYOUTS:return None
    expected,reg=LAYOUTS[len(body)]
    normalized=bytearray()
    for i,(w,) in enumerate(iter_unpack('<I',body)):
        if w>>26==3:w=0x0c000000
        elif len(body)==144 and i in (22,24):w&=0xffff0000
        normalized+=pack('<I',w)
    return reg if sha256(normalized).hexdigest()==expected else None


def arguments(body,start):
    """Map call arguments to incoming registers, zero, or unknown (-1)."""
    from wide_c import h
    ops=h.decode(body,start)
    words=[w for w, in iter_unpack('<I',body)]
    pending=deque([(0,tuple(range(32)))])
    seen={}
    result={}
    def update(i,state):
        w=words[i]
        op=ops[i]
        values=list(state)
        rs,rt,rd=w>>21&31,w>>16&31,w>>11&31
        if op.modifiesRd():values[rd]=-1
        if op.modifiesRt():values[rt]=-1
        if op.modifiesRs():values[rs]=-1
        if w>>26==0 and w&63 in (33,37,45):
            if rt==0:values[rd]=state[rs]
            elif rs==0:values[rd]=state[rt]
        values[0]=0
        return tuple(values)
    while pending:
        i,state=pending.popleft()
        if not 0<=i<len(words):continue
        if i in seen:
            state=tuple(a if a==b else -1 for a,b in zip(state,seen[i]))
            if state==seen[i]:continue
        seen[i]=state
        op=ops[i]
        if op.getOpcodeName()=='jr':
            if not op.isJrRa():return {}
            continue
        if op.isFunctionCall():
            passed=update(i+1,state)
            result[i]=passed
            pending.append((i+2,tuple(v if r==0 or 16<=r<=23 or r in (29,30) else -1
                                      for r,v in enumerate(passed))))
        elif op.isBranch():
            branch=update(i+1,state)
            pending.append(((op.getBranchVramGeneric()-start)//4,branch))
            pending.append((i+2,state if op.isBranchLikely() else branch))
        else:pending.append((i+1,update(i,state)))
    return result


def restrict(roots,nodes,graph,closed):
    """Propagate required zero inputs backwards to the frozen caller."""
    inbound=defaultdict(list)
    for k in closed:
        for site,t in graph[k].items():inbound[t].append((k,site))
    @lru_cache(None)
    def incoming(k):return arguments(nodes[k][1],k[1])
    pending=[(k,reg) for k in closed if (reg:=callback(nodes[k][1])) is not None]
    seen=set()
    denied=set()
    while pending:
        k,reg=pending.pop()
        if (k,reg) in seen:continue
        seen.add((k,reg))
        if k in roots:denied.add(k)
        for parent,j in inbound[k]:
            state=incoming(parent).get(j) if reg>0 else None
            requirement=state[reg] if state else -1
            if requirement:pending.append((parent,requirement))
    return closed-denied
