# Fixtures

`eicar.com` is the 68-byte EICAR anti-malware test string. It is not a virus.
Scanners are supposed to detect it. See https://www.eicar.org/download-anti-malware-testfile/

`clean.txt` is ordinary text.

`broken.json` is JSON with a trailing comma so the parser has a line and column to report.

`macro.docx` is a tiny Office Open XML package that contains `word/vbaProject.bin`.
The binary is an OLE header stub, not a macro that does anything. File Doctor
should flag the macro part and must not open the file in Office.
