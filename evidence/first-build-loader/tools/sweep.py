import sys,pefile,capstone,struct,re
pe=pefile.PE(sys.argv[1]); img=pe.OPTIONAL_HEADER.ImageBase
lo=int(sys.argv[2],16); hi=int(sys.argv[3],16)
t=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
code=t.get_data()[lo-t.VirtualAddress:hi-t.VirtualAddress]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.skipdata=True
q=[]
for a,sz,mn,op in md.disasm_lite(code,img+lo):
    m=re.search(r'(0x[0-9a-f]{9,})$',op)
    if m and (mn=='movabs' or (mn=='mov' and op.startswith('qword ptr'))):
        q.append((a-img,int(m.group(1),16)&(2**64-1)))
def P(b): return all(32<=c<127 for c in b.rstrip(b'\0')) and len(b.rstrip(b'\0'))>=3 and b'\0' not in b.rstrip(b'\0')
def rawp(v): return sum(32<=c<127 for c in struct.pack('<Q',v))>=6
hits={}
for i in range(len(q)):
    if rawp(q[i][1]): continue
    for j in range(i+1,min(len(q),i+34)):
        if q[j][0]-q[i][0]>900: break
        if rawp(q[j][1]): continue
        b=struct.pack('<Q',q[i][1]^q[j][1])
        if P(b) and sum(c>=65 for c in b)>=2:
            hits.setdefault(q[i][0],b.rstrip(b'\0')); break
# merge
line=[];last=-999;out=[]
for a in sorted(hits):
    if a-last>60 and line: out.append(line);line=[]
    line.append((a,hits[a]));last=a
if line: out.append(line)
for l in out:
    print(hex(l[0][0]), ' '.join(b.decode() for _,b in l))
