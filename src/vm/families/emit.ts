/**
 * Lua emitters. Dispatch shape is part of the ISA:
 *   stack        handler table
 *   accumulator  nibble bank inside repeat/until
 *   hybrid       numeric fence, register file AND operand stack
 *   custom       trigger port, then latch / FIRE / branch
 */
import { BR, FIRE, PORT, profileOf } from "./model.js";
import type { LoweredProto, WireMap } from "./model.js";
import { accWires, customWires, encodeLiteral, hybridWires, luaOpen, stackWires } from "./bytecode.js";
import { extraBackends } from "./registry.js";

const PRELUDE = `local unpack=unpack or table.unpack
local _E
if type(getfenv)=="function" then _E=getfenv() elseif _ENV~=nil then _E=_ENV else _E=_G end
local function packn(...) return {n=select("#",...),...} end
local function asstr(v)
 local t=type(v)
 if t=="string" then return v end
 if t=="number" then return tostring(v) end
 error("concat",2)
end
local function lmod(x,y) return x-math.floor(x/y)*y end
local function lidiv(x,y) return math.floor(x/y) end
local function llen(v)
 if type(v)=="string" then return #v end
 local n=0
 while v[n+1]~=nil do n=n+1 end
 return n
end
local function uget(c) if c.o then return c.f[c.r] else return c.v end end
local function uset(c,v) if c.o then c.f[c.r]=v else c.v=v end end
local function closeu(open,L,a)
 local ks={}
 for r in pairs(open) do ks[#ks+1]=r end
 for i=1,#ks do
  local r=ks[i]
  if r>=a then local cell=open[r]; cell.v=L[r]; cell.o=false; open[r]=nil end
 end
end
`;

function emitStack(proto: LoweredProto, seed: number): string {
    const W: WireMap = stackWires(seed ^ 0x57ac);
    const open = luaOpen(profileOf("stack"), seed);
    const src = `function(proto,args,ups)
 local K,C,L=proto.k,proto.c,{}
 ${open}
 local n=proto.np
 for i=1,n do L[i-1]=args[i] end
 local va={n=0}
 local an=args.n or 0
 for i=n+1,an do va.n=va.n+1; va[va.n]=args[i] end
 local top,open,stk,sp,pc=n,{},{},0,1
 local function push(v) sp=sp+1; stk[sp]=v end
 local function pop() local v=stk[sp]; stk[sp]=nil; sp=sp-1; return v end
 local function take(base,b,openFlag)
  local cnt=openFlag and (top-base) or math.max(0,b-1)
  local r={n=cnt}
  for i=1,cnt do r[i]=L[base+i-1] end
  return r
 end
 local function callfn(fn,a)
  if type(fn)=="table" and fn.p then return run(fn.p,a,fn.u) end
  return packn(fn(unpack(a,1,a.n)))
 end
 local function callAt(base,b,c)
  local nargs=b==0 and (top-base-1) or (b-1)
  local a={n=nargs}
  for i=1,nargs do a[i]=L[base+i] end
  local rets=callfn(L[base],a)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for i=1,cnt do L[base+i-1]=rets[i] end
  top=base+cnt
 end
 local function cap(index)
  local child=proto.ch[index+1]
  local nu={}
  local desc=child.u
  for i=1,#desc do
   local d=desc[i]
   if d[1]==1 then
    local r=d[2]
    local cell=open[r]
    if not cell then cell={o=true,r=r,f=L}; open[r]=cell end
    nu[i]=cell
   else nu[i]=ups[d[2]+1] end
  end
  return function(...)
   local a=packn(...)
   local r=enter(child.id,a,nu)
   return unpack(r,1,r.n)
  end
 end
 local H={}
 H[${W.S_PUSHK}]=function() local i=C[pc]; push(K[i[2]+1]); pc=pc+1 end
 H[${W.S_PUSHNIL}]=function() push(nil); pc=pc+1 end
 H[${W.S_PUSHB}]=function() local i=C[pc]; push(i[2]~=0); pc=pc+1 end
 H[${W.S_PUSHI}]=function() local i=C[pc]; push(i[2]); pc=pc+1 end
 H[${W.S_PUSHT}]=function() push({}); pc=pc+1 end
 H[${W.S_LOAD}]=function() local i=C[pc]; push(L[i[2]]); pc=pc+1 end
 H[${W.S_STORE}]=function() local i=C[pc]; L[i[2]]=pop(); pc=pc+1 end
 H[${W.S_ADD}]=function() local r=pop(); push(pop()+r); pc=pc+1 end
 H[${W.S_SUB}]=function() local r=pop(); push(pop()-r); pc=pc+1 end
 H[${W.S_MUL}]=function() local r=pop(); push(pop()*r); pc=pc+1 end
 H[${W.S_DIV}]=function() local r=pop(); push(pop()/r); pc=pc+1 end
 H[${W.S_MOD}]=function() local r=pop(); push(lmod(pop(),r)); pc=pc+1 end
 H[${W.S_POW}]=function() local r=pop(); push(pop()^r); pc=pc+1 end
 H[${W.S_IDIV}]=function() local r=pop(); push(lidiv(pop(),r)); pc=pc+1 end
 H[${W.S_UNM}]=function() push(-pop()); pc=pc+1 end
 H[${W.S_NOT}]=function() push(not pop()); pc=pc+1 end
 H[${W.S_LEN}]=function() push(llen(pop())); pc=pc+1 end
 H[${W.S_CAT}]=function()
  local n=C[pc][2]; local parts={}
  for i=1,n do parts[n-i+1]=pop() end
  local s=asstr(parts[1])
  for i=2,n do s=s..asstr(parts[i]) end
  push(s); pc=pc+1
 end
 H[${W.S_EQ}]=function() local r=pop(); push(pop()==r); pc=pc+1 end
 H[${W.S_LT}]=function() local r=pop(); push(pop()<r); pc=pc+1 end
 H[${W.S_LE}]=function() local r=pop(); push(pop()<=r); pc=pc+1 end
 H[${W.S_JMP}]=function() pc=pc+1+C[pc][2] end
 H[${W.S_JMPT}]=function() local i=C[pc]; local v=pop(); if v then pc=pc+1+i[2] else pc=pc+1 end end
 H[${W.S_JMPF}]=function() local i=C[pc]; local v=pop(); if not v then pc=pc+1+i[2] else pc=pc+1 end end
 H[${W.S_GETG}]=function() push(_E[pop()]); pc=pc+1 end
 H[${W.S_SETG}]=function() local name=pop(); _E[name]=pop(); pc=pc+1 end
 H[${W.S_GETT}]=function() local k=pop(); push(pop()[k]); pc=pc+1 end
 H[${W.S_SETT}]=function() local v=pop(); local k=pop(); pop()[k]=v; pc=pc+1 end
 H[${W.S_CALLN}]=function()
  local i=C[pc]; local dest,nargs,c=i[2],i[3],i[4]
  local a={n=nargs}
  for j=nargs,1,-1 do a[j]=pop() end
  local fn=pop()
  local rets=callfn(fn,a)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for j=1,cnt do L[dest+j-1]=rets[j] end
  top=dest+cnt; pc=pc+1
 end
 H[${W.S_CALLV}]=function() local i=C[pc]; callAt(i[2],0,i[3]); pc=pc+1 end
 H[${W.S_RET}]=function() local i=C[pc]; return take(i[2],i[3],false) end
 H[${W.S_RETV}]=function() local i=C[pc]; return take(i[2],0,true) end
 H[${W.S_GETU}]=function() local i=C[pc]; push(uget(ups[i[2]+1])); pc=pc+1 end
 H[${W.S_SETU}]=function() local i=C[pc]; uset(ups[i[2]+1],pop()); pc=pc+1 end
 H[${W.S_CLSR}]=function() local i=C[pc]; push(cap(i[2])); pc=pc+1 end
 H[${W.S_CLOSE}]=function() local i=C[pc]; closeu(open,L,i[2]); pc=pc+1 end
 H[${W.S_VARG}]=function()
  local i=C[pc]; local dest,b=i[2],i[3]
  local cnt=b==0 and va.n or math.max(0,b-1)
  for j=1,cnt do L[dest+j-1]=va[j] end
  top=dest+cnt; pc=pc+1
 end
 H[${W.S_SETL}]=function()
  local i=C[pc]; local t,start,mode=L[i[2]],i[3],i[4]
  local from=i[2]+1
  local cnt=mode==0 and (top-from) or mode
  for j=1,cnt do t[start+j-1]=L[from+j-1] end
  pc=pc+1
 end
 H[${W.S_TFOR}]=function()
  local i=C[pc]; local base,nv=i[2],i[3]
  local rets=callfn(L[base],{n=2,L[base+1],L[base+2]})
  for j=1,nv do L[base+2+j]=rets[j] end
  if rets[1]~=nil then L[base+2]=rets[1]; pc=pc+1+i[4] else pc=pc+1 end
 end
 H[${W.S_IPREP}]=function()
  local i=C[pc]; local it=L[i[2]]; local ty=type(it)
  if ty=="function" or (ty=="table" and it.p) then
  elseif ty=="table" then L[i[2]]=next; L[i[2]+1]=it; L[i[2]+2]=nil end
  pc=pc+1
 end
 while true do
  if pc<1 or pc>#C then return {n=0} end
  local out=H[C[pc][1]]()
  if out then return out end
 end
end
`;
    return src;
}

function emitAcc(proto: LoweredProto, seed: number): string {
    const W: WireMap = accWires(seed);
    const w = (n: string) => W[n];
    const open = luaOpen(profileOf("accumulator"), seed);
    const src = `function(proto,args,ups)
 local K,C,L=proto.k,proto.c,{}
 ${open}
 local n=proto.np
 for i=1,n do L[i-1]=args[i] end
 local va={n=0}
 local an=args.n or 0
 for i=n+1,an do va.n=va.n+1; va[va.n]=args[i] end
 local top,open,acc,pc=n,{},nil,1
 local function take(base,b,openFlag)
  local cnt=openFlag and (top-base) or math.max(0,b-1)
  local r={n=cnt}
  for i=1,cnt do r[i]=L[base+i-1] end
  return r
 end
 local function callfn(fn,a)
  if type(fn)=="table" and fn.p then return run(fn.p,a,fn.u) end
  return packn(fn(unpack(a,1,a.n)))
 end
 local function callAt(base,b,c)
  local nargs=b==0 and (top-base-1) or (b-1)
  local a={n=nargs}
  for i=1,nargs do a[i]=L[base+i] end
  local rets=callfn(L[base],a)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for i=1,cnt do L[base+i-1]=rets[i] end
  top=base+cnt
 end
 local function cap(index)
  local child=proto.ch[index+1]
  local nu={}
  for i=1,#child.u do
   local d=child.u[i]
   if d[1]==1 then
    local r=d[2]
    local cell=open[r]
    if not cell then cell={o=true,r=r,f=L}; open[r]=cell end
    nu[i]=cell
   else nu[i]=ups[d[2]+1] end
  end
  return function(...)
   local a=packn(...)
   local r=enter(child.id,a,nu)
   return unpack(r,1,r.n)
  end
 end
 repeat
  if pc<1 or pc>#C then return {n=0} end
  local ins=C[pc]
  local op=ins[1]
  local band=math.floor(op/16)
  if band==0 then
   if op==${w("A_LD")} then acc=L[ins[2]]
   elseif op==${w("A_ST")} then L[ins[2]]=acc
   elseif op==${w("A_LDI")} then acc=K[ins[2]+1]
   elseif op==${w("A_LDNIL")} then acc=nil
   elseif op==${w("A_LDB")} then acc=ins[2]~=0
   elseif op==${w("A_LDT")} then acc={}
   elseif op==${w("A_IMM")} then acc=ins[2]
   else error("acc",0) end
   pc=pc+1
  elseif band==1 then
   if op==${w("A_ADD")} then acc=acc+L[ins[2]]
   elseif op==${w("A_ADDK")} then acc=acc+K[ins[2]+1]
   elseif op==${w("A_SUB")} then acc=acc-L[ins[2]]
   elseif op==${w("A_SUBK")} then acc=acc-K[ins[2]+1]
   elseif op==${w("A_MUL")} then acc=acc*L[ins[2]]
   elseif op==${w("A_MULK")} then acc=acc*K[ins[2]+1]
   elseif op==${w("A_DIV")} then acc=acc/L[ins[2]]
   elseif op==${w("A_DIVK")} then acc=acc/K[ins[2]+1]
   elseif op==${w("A_MOD")} then acc=lmod(acc,L[ins[2]])
   elseif op==${w("A_MODK")} then acc=lmod(acc,K[ins[2]+1])
   elseif op==${w("A_POW")} then acc=acc^L[ins[2]]
   elseif op==${w("A_POWK")} then acc=acc^K[ins[2]+1]
   elseif op==${w("A_IDIV")} then acc=lidiv(acc,L[ins[2]])
   elseif op==${w("A_IDIVK")} then acc=lidiv(acc,K[ins[2]+1])
   elseif op==${w("A_UNM")} then acc=-acc
   elseif op==${w("A_NOT")} then acc=not acc
   else error("acc",0) end
   pc=pc+1
  elseif band==2 then
   if op==${w("A_JMP")} then pc=pc+1+ins[2]
   elseif op==${w("A_JMPT")} then if acc then pc=pc+1+ins[2] else pc=pc+1 end
   elseif op==${w("A_JMPF")} then if not acc then pc=pc+1+ins[2] else pc=pc+1 end
   elseif op==${w("A_CMPEQ")} then acc=acc==L[ins[2]] ; pc=pc+1
   elseif op==${w("A_CMPEQK")} then acc=acc==K[ins[2]+1] ; pc=pc+1
   elseif op==${w("A_CMPLT")} then acc=acc<L[ins[2]] ; pc=pc+1
   elseif op==${w("A_CMPLTK")} then acc=acc<K[ins[2]+1] ; pc=pc+1
   elseif op==${w("A_CMPLE")} then acc=acc<=L[ins[2]] ; pc=pc+1
   elseif op==${w("A_CMPLEK")} then acc=acc<=K[ins[2]+1] ; pc=pc+1
   elseif op==${w("A_CMPLTI")} then acc=acc<ins[2] ; pc=pc+1
   elseif op==${w("A_LEN")} then acc=llen(acc) ; pc=pc+1
   elseif op==${w("A_CAT")} then acc=asstr(acc)..asstr(L[ins[2]]) ; pc=pc+1
   elseif op==${w("A_CATK")} then acc=asstr(acc)..asstr(K[ins[2]+1]) ; pc=pc+1
   else error("acc",0) end
  else
   if op==${w("A_RET")} then return take(ins[2],ins[3],false) end
   if op==${w("A_RETV")} then return take(ins[2],0,true) end
   if op==${w("A_CALL")} then callAt(ins[2],ins[3],ins[4]); pc=pc+1
   elseif op==${w("A_CALLV")} then callAt(ins[2],0,ins[4]); pc=pc+1
   elseif op==${w("A_GETG")} then acc=_E[acc]; pc=pc+1
   elseif op==${w("A_SETG")} then _E[K[ins[2]+1]]=acc; pc=pc+1
   elseif op==${w("A_GETT")} then acc=L[ins[2]][L[ins[3]]]; pc=pc+1
   elseif op==${w("A_GETTK")} then acc=L[ins[2]][K[ins[3]+1]]; pc=pc+1
   elseif op==${w("A_SETT")} then L[ins[2]][L[ins[3]]]=acc; pc=pc+1
   elseif op==${w("A_SETTK")} then L[ins[2]][K[ins[3]+1]]=acc; pc=pc+1
   elseif op==${w("A_GETU")} then acc=uget(ups[ins[2]+1]); pc=pc+1
   elseif op==${w("A_SETU")} then uset(ups[ins[2]+1],acc); pc=pc+1
   elseif op==${w("A_CLSR")} then acc=cap(ins[2]); pc=pc+1
   elseif op==${w("A_CLOSE")} then closeu(open,L,ins[2]); pc=pc+1
   elseif op==${w("A_VARG")} then
    local dest,b=ins[2],ins[3]
    local cnt=b==0 and va.n or math.max(0,b-1)
    for j=1,cnt do L[dest+j-1]=va[j] end
    top=dest+cnt; pc=pc+1
   elseif op==${w("A_SETL")} then
    local t,start,mode=L[ins[2]],ins[3],ins[4]
    local from=ins[2]+1
    local cnt=mode==0 and (top-from) or mode
    for j=1,cnt do t[start+j-1]=L[from+j-1] end
    pc=pc+1
   elseif op==${w("A_TFOR")} then
    local base,nv=ins[2],ins[3]
    local rets=callfn(L[base],{n=2,L[base+1],L[base+2]})
    for j=1,nv do L[base+2+j]=rets[j] end
    if rets[1]~=nil then L[base+2]=rets[1]; pc=pc+1+ins[4] else pc=pc+1 end
   elseif op==${w("A_IPREP")} then
    local it=L[ins[2]]; local ty=type(it)
    if ty=="function" or (ty=="table" and it.p) then
    elseif ty=="table" then L[ins[2]]=next; L[ins[2]+1]=it; L[ins[2]+2]=nil end
    pc=pc+1
   else error("acc",0) end
  end
 until false
end
`;
    return src;
}

function emitHybrid(proto: LoweredProto, seed: number): string {
    const W: WireMap = hybridWires(seed);
    const w = (n: string) => W[n];
    const open = luaOpen(profileOf("hybrid"), seed);
    const src = `function(proto,args,ups)
 local K,C=proto.k,proto.c
 ${open}
 local R={}
 local n=proto.np
 for i=1,n do R[i-1]=args[i] end
 local va={n=0}
 local an=args.n or 0
 for i=n+1,an do va.n=va.n+1; va[va.n]=args[i] end
 local top,open,stk,sp,pc=n,{},{},0,1
 local function push(v) sp=sp+1; stk[sp]=v end
 local function pop() local v=stk[sp]; stk[sp]=nil; sp=sp-1; return v end
 local function take(base,b,openFlag)
  local cnt=openFlag and (top-base) or math.max(0,b-1)
  local r={n=cnt}
  for i=1,cnt do r[i]=R[base+i-1] end
  return r
 end
 local function callfn(fn,a)
  if type(fn)=="table" and fn.p then return run(fn.p,a,fn.u) end
  return packn(fn(unpack(a,1,a.n)))
 end
 local function callAt(base,b,c)
  local nargs=b==0 and (top-base-1) or (b-1)
  local a={n=nargs}
  for i=1,nargs do a[i]=R[base+i] end
  local rets=callfn(R[base],a)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for i=1,cnt do R[base+i-1]=rets[i] end
  top=base+cnt
 end
 local function cap(index)
  local child=proto.ch[index+1]
  local nu={}
  for i=1,#child.u do
   local d=child.u[i]
   if d[1]==1 then
    local r=d[2]
    local cell=open[r]
    if not cell then cell={o=true,r=r,f=R}; open[r]=cell end
    nu[i]=cell
   else nu[i]=ups[d[2]+1] end
  end
  return function(...)
   local a=packn(...)
   local r=enter(child.id,a,nu)
   return unpack(r,1,r.n)
  end
 end
 while pc>0 do
  if pc>#C then return {n=0} end
  local ins=C[pc]
  local op=ins[1]
  if op>=64 then
   if op==${w("H_SPUSH")} then push(R[ins[2]])
   elseif op==${w("H_SPUSHK")} then push(K[ins[2]+1])
   elseif op==${w("H_SPUSHI")} then push(ins[2])
   elseif op==${w("H_SPUSHB")} then push(ins[2]~=0)
   elseif op==${w("H_SPUSHT")} then push({})
   elseif op==${w("H_SPOP")} then R[ins[2]]=pop()
   elseif op==${w("H_SADD")} then local r=pop(); push(pop()+r)
   elseif op==${w("H_SSUB")} then local r=pop(); push(pop()-r)
   elseif op==${w("H_SMUL")} then local r=pop(); push(pop()*r)
   elseif op==${w("H_SDIV")} then local r=pop(); push(pop()/r)
   elseif op==${w("H_SMOD")} then local r=pop(); push(lmod(pop(),r))
   elseif op==${w("H_SPOW")} then local r=pop(); push(pop()^r)
   elseif op==${w("H_SIDIV")} then local r=pop(); push(lidiv(pop(),r))
   elseif op==${w("H_SUNM")} then push(-pop())
   elseif op==${w("H_SNOT")} then push(not pop())
   elseif op==${w("H_SLEN")} then push(llen(pop()))
   elseif op==${w("H_SCAT")} then
    local n=ins[2]; local parts={}
    for i=1,n do parts[n-i+1]=pop() end
    local s=asstr(parts[1])
    for i=2,n do s=s..asstr(parts[i]) end
    push(s)
   elseif op==${w("H_SEQ")} then local r=pop(); push(pop()==r)
   elseif op==${w("H_SLT")} then local r=pop(); push(pop()<r)
   elseif op==${w("H_SLE")} then local r=pop(); push(pop()<=r)
   elseif op==${w("H_SGETT")} then local k=pop(); push(pop()[k])
   elseif op==${w("H_SSETT")} then local v=pop(); local k=pop(); pop()[k]=v
   else error("hyb",0) end
   pc=pc+1
  elseif op>=32 then
   if op==${w("H_JMP")} then pc=pc+1+ins[2]
   elseif op==${w("H_JMPT")} then local v=pop(); if v then pc=pc+1+ins[2] else pc=pc+1 end
   elseif op==${w("H_JMPF")} then local v=pop(); if not v then pc=pc+1+ins[2] else pc=pc+1 end
   else error("hyb",0) end
  else
   if op==${w("H_RRET")} then return take(ins[2],ins[3],false) end
   if op==${w("H_RRETV")} then return take(ins[2],0,true) end
   if op==${w("H_RMOVE")} then R[ins[2]]=R[ins[3]]
   elseif op==${w("H_RLOADK")} then R[ins[2]]=K[ins[3]+1]
   elseif op==${w("H_RLOADN")} then R[ins[2]]=nil
   elseif op==${w("H_RLOADB")} then R[ins[2]]=ins[3]~=0
   elseif op==${w("H_RGETG")} then R[ins[2]]=_E[K[ins[3]+1]]
   elseif op==${w("H_RSETG")} then _E[K[ins[3]+1]]=R[ins[2]]
   elseif op==${w("H_RGETU")} then R[ins[2]]=uget(ups[ins[3]+1])
   elseif op==${w("H_RSETU")} then uset(ups[ins[3]+1],R[ins[2]])
   elseif op==${w("H_RCLSR")} then R[ins[2]]=cap(ins[3])
   elseif op==${w("H_RCALL")} then callAt(ins[2],ins[3],ins[4])
   elseif op==${w("H_RCALLV")} then callAt(ins[2],0,ins[4])
   elseif op==${w("H_RVARG")} then
    local dest,b=ins[2],ins[3]
    local cnt=b==0 and va.n or math.max(0,b-1)
    for j=1,cnt do R[dest+j-1]=va[j] end
    top=dest+cnt
   elseif op==${w("H_RSETL")} then
    local t,start,mode=R[ins[2]],ins[3],ins[4]
    local from=ins[2]+1
    local cnt=mode==0 and (top-from) or mode
    for j=1,cnt do t[start+j-1]=R[from+j-1] end
   elseif op==${w("H_RCLOSE")} then closeu(open,R,ins[2])
   elseif op==${w("H_RTFOR")} then
    local base,nv=ins[2],ins[3]
    local rets=callfn(R[base],{n=2,R[base+1],R[base+2]})
    for j=1,nv do R[base+2+j]=rets[j] end
    if rets[1]~=nil then R[base+2]=rets[1]; pc=pc+1+ins[4] else pc=pc+1 end
    pc=pc-1
   elseif op==${w("H_RIPREP")} then
    local it=R[ins[2]]; local ty=type(it)
    if ty=="function" or (ty=="table" and it.p) then
    elseif ty=="table" then R[ins[2]]=next; R[ins[2]+1]=it; R[ins[2]+2]=nil end
   else error("hyb",0) end
   pc=pc+1
  end
 end
 return {n=0}
end
`;
    return src;
}

function emitCustom(proto: LoweredProto, seed: number): string {
    const W: WireMap = customWires(seed);
    const w = (n: string) => W[n];
    const P = PORT;
    const F = FIRE;
    const B = BR;
    const open = luaOpen(profileOf("custom"), seed);
    const src = `function(proto,args,ups)
 local K,C,L=proto.k,proto.c,{}
 ${open}
 local n=proto.np
 for i=1,n do L[i-1]=args[i] end
 local va={n=0}
 local an=args.n or 0
 for i=n+1,an do va.n=va.n+1; va[va.n]=args[i] end
 local top,open=n,{}
 local LA,LB,LV,RES,P=nil,nil,nil,nil,false
 local pc=1
 local function take(base,b,openFlag)
  local cnt=openFlag and (top-base) or math.max(0,b-1)
  local r={n=cnt}
  for i=1,cnt do r[i]=L[base+i-1] end
  return r
 end
 local function callfn(fn,a)
  if type(fn)=="table" and fn.p then return run(fn.p,a,fn.u) end
  return packn(fn(unpack(a,1,a.n)))
 end
 local function callAt(base,b,c)
  local nargs=b==0 and (top-base-1) or (b-1)
  local a={n=nargs}
  for i=1,nargs do a[i]=L[base+i] end
  local rets=callfn(L[base],a)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for i=1,cnt do L[base+i-1]=rets[i] end
  top=base+cnt
 end
 local function cap(index)
  local child=proto.ch[index+1]
  local nu={}
  for i=1,#child.u do
   local d=child.u[i]
   if d[1]==1 then
    local r=d[2]
    local cell=open[r]
    if not cell then cell={o=true,r=r,f=L}; open[r]=cell end
    nu[i]=cell
   else nu[i]=ups[d[2]+1] end
  end
  return function(...)
   local a=packn(...)
   local r=enter(child.id,a,nu)
   return unpack(r,1,r.n)
  end
 end
 while true do
  if pc<1 or pc>#C then return {n=0} end
  local ins=C[pc]
  local trig=ins[1]
  if trig==${w("T_MOV")} then
   local port,pay=ins[2],ins[3]
   if port==${P.LA_L} then LA=L[pay]
   elseif port==${P.LA_K} then LA=K[pay+1]
   elseif port==${P.LB_L} then LB=L[pay]
   elseif port==${P.LB_K} then LB=K[pay+1]
   elseif port==${P.LV_L} then LV=L[pay]
   elseif port==${P.LV_K} then LV=K[pay+1]
   elseif port==${P.L_RES} then L[pay]=RES
   elseif port==${P.P_RES} then P=not not RES
   elseif port==${P.LA_IMM} then LA=pay
   elseif port==${P.LB_IMM} then LB=pay
   elseif port==${P.LA_NIL} then LA=nil
   elseif port==${P.LA_BOOL} then LA=pay~=0
   elseif port==${P.LA_TBL} then LA={}
   elseif port==${P.L_LA} then L[pay]=LA
   elseif port==${P.LA_RES} then LA=RES
   else error("port",0) end
   pc=pc+1
  elseif trig==${w("T_FIRE")} then
   local unit=ins[2]
   if unit==${F.ADD} then RES=LA+LB
   elseif unit==${F.SUB} then RES=LA-LB
   elseif unit==${F.MUL} then RES=LA*LB
   elseif unit==${F.DIV} then RES=LA/LB
   elseif unit==${F.MOD} then RES=lmod(LA,LB)
   elseif unit==${F.POW} then RES=LA^LB
   elseif unit==${F.IDIV} then RES=lidiv(LA,LB)
   elseif unit==${F.UNM} then RES=-LA
   elseif unit==${F.NOT} then RES=not LA
   elseif unit==${F.LEN} then RES=llen(LA)
   elseif unit==${F.CAT} then RES=asstr(LA)..asstr(LB)
   elseif unit==${F.EQ} then RES=LA==LB
   elseif unit==${F.LT} then RES=LA<LB
   elseif unit==${F.LE} then RES=LA<=LB
   elseif unit==${F.GETT} then RES=LA[LB]
   elseif unit==${F.SETT} then LA[LB]=LV
   elseif unit==${F.GETG} then RES=_E[LA]
   elseif unit==${F.SETG} then _E[LA]=LV
   elseif unit==${F.TRUTH} then RES=not not LA
   else error("fire",0) end
   pc=pc+1
  elseif trig==${w("T_BR")} then
   local cond,rel=ins[2],ins[3]
   local take=cond==${B.ALWAYS} or (cond==${B.P} and P) or (cond==${B.NP} and not P)
   if take then pc=pc+1+rel else pc=pc+1 end
  elseif trig==${w("T_CALL")} then callAt(ins[2],ins[3],ins[4]); pc=pc+1
  elseif trig==${w("T_CALLV")} then callAt(ins[2],0,ins[4]); pc=pc+1
  elseif trig==${w("T_RET")} then return take(ins[2],ins[3],false)
  elseif trig==${w("T_RETV")} then return take(ins[2],0,true)
  elseif trig==${w("T_CLSR")} then RES=cap(ins[2]); pc=pc+1
  elseif trig==${w("T_CLOSE")} then closeu(open,L,ins[2]); pc=pc+1
  elseif trig==${w("T_VARG")} then
   local dest,b=ins[2],ins[3]
   local cnt=b==0 and va.n or math.max(0,b-1)
   for j=1,cnt do L[dest+j-1]=va[j] end
   top=dest+cnt; pc=pc+1
  elseif trig==${w("T_SETL")} then
   local t,start,mode=L[ins[2]],ins[3],ins[4]
   local from=ins[2]+1
   local cnt=mode==0 and (top-from) or mode
   for j=1,cnt do t[start+j-1]=L[from+j-1] end
   pc=pc+1
  elseif trig==${w("T_TFOR")} then
   local base,nv=ins[2],ins[3]
   local rets=callfn(L[base],{n=2,L[base+1],L[base+2]})
   for j=1,nv do L[base+2+j]=rets[j] end
   if rets[1]~=nil then L[base+2]=rets[1]; pc=pc+1+ins[4] else pc=pc+1 end
  elseif trig==${w("T_IPREP")} then
   local it=L[ins[2]]; local ty=type(it)
   if ty=="function" or (ty=="table" and it.p) then
   elseif ty=="table" then L[ins[2]]=next; L[ins[2]+1]=it; L[ins[2]+2]=nil end
   pc=pc+1
  elseif trig==${w("T_GETU")} then RES=uget(ups[ins[2]+1]); pc=pc+1
  elseif trig==${w("T_SETU")} then uset(ups[ins[2]+1],LA); pc=pc+1
  else error("trig",0) end
 end
end
`;
    return src;
}

function registerFn(seed: number): string {
    const open = luaOpen(profileOf("register"), seed >>> 0);
    return `function(proto,args,ups)
 local K,C,L=proto.k,proto.c,{}
 ${open}
 local n=proto.np
 for i=1,n do L[i-1]=args[i] end
 local va={n=0}
 local an=args.n or 0
 for i=n+1,an do va.n=va.n+1; va[va.n]=args[i] end
 local top,open,pc=n,{},1
 local function take(base,b,openFlag)
  local cnt=openFlag and math.max(0,top-base) or math.max(0,b-1)
  local r={n=cnt}
  for i=1,cnt do r[i]=L[base+i-1] end
  return r
 end
 local function callfn(fn,a)
  return packn(fn(unpack(a,1,a.n)))
 end
 local function callAt(base,b,c)
  local nargs=b==0 and math.max(0,top-base-1) or math.max(0,b-1)
  local aargs={n=nargs}
  for i=1,nargs do aargs[i]=L[base+i] end
  local rets=callfn(L[base],aargs)
  local cnt=c==0 and rets.n or math.max(0,c-1)
  for i=1,cnt do L[base+i-1]=rets[i] end
  if c==0 then top=base+rets.n end
 end
 local function cap(index)
  local child=proto.ch[index+1]
  local nu={}
  for i=1,#child.u do
   local d=child.u[i]
   if d[1]==1 then
    local r=d[2]
    local cell=open[r]
    if not cell then cell={o=true,r=r,f=L}; open[r]=cell end
    nu[i]=cell
   else nu[i]=ups[d[2]+1] end
  end
  return function(...)
   local a=packn(...)
   local r=enter(child.id,a,nu)
   return unpack(r,1,r.n)
  end
 end
 local function rk(x)
  if x>=256 then return K[x-256+1] else return L[x] end
 end
 while pc>=1 and pc<=#C do
  local ins=C[pc]
  local op,a,b,c=ins[1],ins[2],ins[3],ins[4]
  if op==0 then pc=pc+1
  elseif op==1 then L[a]=K[b+1]; pc=pc+1
  elseif op==2 then for j=0,b do L[a+j]=nil end; pc=pc+1
  elseif op==3 then L[a]=b~=0; if c~=0 then pc=pc+2 else pc=pc+1 end
  elseif op==4 then L[a]=L[b]; pc=pc+1
  elseif op==5 then L[a]=_E[K[b+1]]; pc=pc+1
  elseif op==6 then _E[K[b+1]]=L[a]; pc=pc+1
  elseif op==7 then L[a]=L[b][rk(c)]; pc=pc+1
  elseif op==8 then L[a][rk(b)]=rk(c); pc=pc+1
  elseif op==9 then L[a]={}; pc=pc+1
  elseif op==10 then L[a]=rk(b)+rk(c); pc=pc+1
  elseif op==11 then L[a]=rk(b)-rk(c); pc=pc+1
  elseif op==12 then L[a]=rk(b)*rk(c); pc=pc+1
  elseif op==13 then L[a]=rk(b)/rk(c); pc=pc+1
  elseif op==14 then L[a]=lmod(rk(b),rk(c)); pc=pc+1
  elseif op==15 then L[a]=rk(b)^rk(c); pc=pc+1
  elseif op==16 then L[a]=lidiv(rk(b),rk(c)); pc=pc+1
  elseif op==17 then L[a]=-L[b]; pc=pc+1
  elseif op==18 then L[a]=not L[b]; pc=pc+1
  elseif op==19 then L[a]=llen(L[b]); pc=pc+1
  elseif op==20 then
   local s=asstr(L[b])
   for r=b+1,c do s=s..asstr(L[r]) end
   L[a]=s; pc=pc+1
  elseif op==21 then pc=pc+1+b
  elseif op==22 or op==23 or op==24 then
   local x,y=rk(b),rk(c)
   local hit=op==22 and x==y or op==23 and x<y or op==24 and x<=y
   if (a==0)==hit then pc=pc+2 else pc=pc+1 end
  elseif op==25 then
   local hit=L[a]~=nil and L[a]~=false
   if (c==0 and hit) or (c~=0 and not hit) then pc=pc+2 else pc=pc+1 end
  elseif op==26 then
   local falsy=L[b]==nil or L[b]==false
   if falsy~=(c~=0) then pc=pc+1 else L[a]=L[b]; pc=pc+2 end
  elseif op==27 or op==28 then callAt(a,b,c); pc=pc+1
  elseif op==29 then return take(a,b,b==0)
  elseif op==30 then L[a]=L[a]-L[a+2]; pc=pc+1+b
  elseif op==31 then
   local step=L[a+2]
   local idx=L[a]+step
   L[a]=idx
   local lim=L[a+1]
   if (step>=0 and idx<=lim) or (step<0 and idx>=lim) then L[a+3]=idx; pc=pc+1+b else pc=pc+1 end
  elseif op==32 then
   local rets=callfn(L[a],{n=2,L[a+1],L[a+2]})
   for j=1,c do L[a+2+j]=rets[j] end
   if rets[1]~=nil then L[a+2]=rets[1]; pc=pc+2 else pc=pc+1 end
  elseif op==33 then
   local t=L[a]
   local from=a+1
   local n=b==0 and math.max(0,top-from) or b
   for i=1,n do t[c+i-1]=L[from+i-1] end
   pc=pc+1
  elseif op==34 then L[a]=cap(b); pc=pc+1
  elseif op==35 then
   local cnt=b==0 and va.n or math.max(0,b-1)
   for j=1,cnt do L[a+j-1]=va[j] end
   if b==0 then top=a+cnt end
   pc=pc+1
  elseif op==36 then
   local o=L[b]
   L[a+1]=o
   L[a]=o[rk(c)]
   pc=pc+1
  elseif op==37 then L[a]=uget(ups[b+1]); pc=pc+1
  elseif op==38 then uset(ups[b+1],L[a]); pc=pc+1
  elseif op==39 then closeu(open,L,a); pc=pc+1
  elseif op==42 then
   local it=L[a]; local ty=type(it)
   if ty=="function" then
   elseif ty=="table" then L[a]=next; L[a+1]=it; L[a+2]=nil end
   pc=pc+1
  else error("reg",0) end
 end
 return {n=0}
end
`;
}

function ensureIds(p: LoweredProto, box: { i: number } = { i: 0 }): void {
    if (typeof p.id !== "number") p.id = box.i++;
    else box.i = Math.max(box.i, (p.id | 0) + 1);
    for (const c of p.protos || []) ensureIds(c, box);
}

export function emitLinked(root: LoweredProto, seed: number): string {
    const s = seed >>> 0;
    ensureIds(root);
    const list: LoweredProto[] = [];
    (function walk(p: LoweredProto) {
        list.push(p);
        for (const c of p.protos || []) walk(c);
    })(root);
    const lits = list.map((p) => encodeLiteral(p, s)).join(",");
    const extraSrc: string[] = [];
    const extraArm: string[] = [];
    const used = new Set(list.map((p) => p.family));
    for (const spec of extraBackends()) {
        if (!used.has(spec.name))
            continue;
        if (typeof spec.emit !== "function")
            throw new Error(`backend ${spec.name} has no Lua runtime`);
        extraSrc.push(`local runX${spec.tag}=${spec.emit(s)}`);
        extraArm.push(` elseif f==${spec.tag} then return runX${spec.tag}(p,args,ups)`);
    }
    return PRELUDE + `local enter
local P={${lits}}
local runReg=${registerFn(s)}
local runStack=${emitStack(root, s)}
local runAcc=${emitAcc(root, s)}
local runHyb=${emitHybrid(root, s)}
local runCus=${emitCustom(root, s)}
${extraSrc.join("\n")}
enter=function(id,args,ups)
 local p=P[id+1]
 local f=p.f
 if f==0 then return runReg(p,args,ups)
 elseif f==1 then return runStack(p,args,ups)
 elseif f==2 then return runAcc(p,args,ups)
 elseif f==3 then return runHyb(p,args,ups)
 elseif f==4 then return runCus(p,args,ups)${extraArm.join("")}
 else error("family",0) end
end
local _r=enter(${root.id! | 0},{n=0},{})
return unpack(_r,1,_r.n)
`;
}

export function emitFamily(proto: LoweredProto, seed: number): string {
    return emitLinked(proto, seed >>> 0);
}
