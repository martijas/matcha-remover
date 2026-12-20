import sys,pefile,capstone,struct,re,itertools
pe=pefile.PE(sys.argv[1]); img=pe.OPTIONAL_HEADER.ImageBase
start=int(sys.argv[2],16); n=int(sys.argv[3],16)
t=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
code=t.get_data()[start-t.VirtualAddress:start-t.VirtualAddress+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
vals=[]
for i in md.disasm(code,img+start):
    m=re.search(r'(0x[0-9a-f]{6,})$',i.op_str)
    if m and (i.mnemonic=='movabs' or (i.mnemonic=='mov' and 'ptr' in i.op_str)):
        w=4 if 'dword' in i.op_str else 8
        vals.append((i.address-img,w,int(m.group(1),16)&((1<<(8*w))-1)))
q=[(a,v) for a,w,v in vals if w==8]; d4=[(a,v) for a,w,v in vals if w==4]
for arr,w in ((q,8),(d4,4)):
  for i in range(len(arr)):
    for j in range(i+1,min(len(arr),i+40)):
      b=struct.pack('<Q' if w==8 else '<I',arr[i][1]^arr[j][1])
      if sum(32<=c<127 for c in b)>=w-1 and sum(32<=c<127 for c in struct.pack('<Q' if w==8 else '<I',arr[i][1]))<w-2:
        print(hex(arr[i][0]),j-i,b)
