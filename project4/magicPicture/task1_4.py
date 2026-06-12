#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import io
import gzip

def main():

    file_path = "./challenge.zip"

    try:
        # 讀取整個檔案的二進位資料
        with open(file_path, "rb") as f:
            full_data = f.read()

        # 尋找標準 Gzip 檔案的標頭特徵碼 (\x1F\x8B\x08)
        gzip_start_magic = b"\x1F\x8B\x08"
        start_index = full_data.find(gzip_start_magic)

        if start_index == -1:
            import re
            found = re.findall(rb'FLAG\{[a-zA-Z0-9_\-\+\=\!\@\#\$]+\}', full_data)
            if found:
                print(found[0].decode('utf-8', errors='ignore'))
                sys.exit(0)
            print(f"[-] Could not find Gzip magic bytes in {file_path}", file=sys.stderr)
            sys.exit(1)

        # 精準切出屬於 Gzip 的二進位數據
        gzip_data = full_data[start_index:]

        # 使用 gzip 模組在記憶體中解壓縮並讀取裡面的文字內容
        with gzip.GzipFile(fileobj=io.BytesIO(gzip_data)) as g:
            flag_content = g.read().decode('utf-8', errors='ignore').strip()
            
            print(flag_content)
            sys.exit(0)

    except Exception as e:
        print(f"[-] Error occurred: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()