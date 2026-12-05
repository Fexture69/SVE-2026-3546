import struct
lk=open('lk_stock.bin','rb').read()
BASE=0xf4800000
def cstr(a):
    o=a-BASE
    if not (0<=o<len(lk)): return None
    e=lk.find(b'\0',o); s=lk[o:e]
    return s.decode('latin1') if s else None
for a in (0xf497352d,0xf4970df6,0xf4973a9d,0xf4973f00,0xf4973000):
    print(hex(a),repr(cstr(a)))
# scan 0xf4973000..0xf4974000 for strings
o=0xf4973000-BASE
end=o+0x1000
while o<end:
    e=lk.find(b'\0',o)
    s=lk[o:e]
    if len(s)>=4 and all(32<=c<127 or c in (9,10,13) for c in s):
        print('%#x %r'%(o+BASE,s.decode('latin1')))
    o=e+1
