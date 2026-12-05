import re
d = open('el3_mon.bin','rb').read()
print('size', hex(len(d)))
for m in re.finditer(rb'[\x20-\x7e]{4,}', d):
    s = m.group().decode('latin1')
    if re.search(r'(?i)key2|key_2|otp|efuse|secure.?boot|rom_sec|use_rom|selector|smc', s):
        print('%#07x %s' % (m.start(), s))
