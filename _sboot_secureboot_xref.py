import struct
sb = open('sboot_full.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', sb, o)[0]
def signed(v,b):
    s=1<<(b-1); return (v^s)-s
def adrp_add(o):
    x=u32(o)
    if x&0x9F000000!=0x90000000: return None
    imm=((x>>29)&3)|(((x>>5)&0x7FFFF)<<2)
    page=(o&~0xFFF)+(signed(imm,21)<<12)
    for d in range(4,17,4):
        add=u32(o+d)
        if add&0xFF000000==0x91000000 and (add>>5)&31==x&31:
            return page+(((add>>10)&0xFFF)<<(12 if add&0x400000 else 0))
    return None
regions=[('EPBL',0x0,0x16000),('BL2',0x96000,0x16b000),('DTB',0x215000,0x217000),('LK',0x219000,0x619000),('EL3',0x619000,0x699000)]
def region(o):
    for n,a,b in regions:
        if a<=o<b: return n
    return 'other'

for needle in (b'Secure boot is enabled (secure chip)', b'Secure boot is disabled (non-secure chip)', b'Secure boot is enabled (test key)', b'[BLDP] secure_boot = 0x%x'):
    i = sb.find(needle)
    print('=== %r @ %#x (%s) ===' % (needle, i, region(i) if i>=0 else '-'))
    if i < 0: continue
    for fo in range(0, len(sb)-8, 4):
        if adrp_add(fo) == i:
            print('  xref %#x (%s)' % (fo, region(fo)))
