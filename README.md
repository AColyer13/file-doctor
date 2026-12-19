# File Doctor

File Doctor looks at a file or a folder and does three things:

1. **Debug.** It identifies the type from magic bytes, then parses the formats it knows. Errors include a line, a column, or a byte offset when the parser has one.
2. **Estimate.** Before that parsing, and before ClamAV or YARA run, it prints what a local scan costs (nothing, plus a CPU-time estimate) and what a cloud write-up would cost (configured model token prices, plus a VirusTotal hash-lookup price).
3. **Malware check.** ClamAV, YARA, SHA-256, and risky structural traits. An optional VirusTotal lookup sends the hash only.

Built for Adam Colyer. It runs on your machine, or in the same Docker image on a cloud VM. This build does not upload file contents to a model or to a scanner.

## Local and cloud

**Local** means the parsers, ClamAV, and YARA run here. The dollar cost is `$0`. The CPU figure is a planning model from `config/pricing.yaml` (`local.cpu_ms`), not a measured benchmark. `clamd` is used when its socket exists; otherwise `clamscan` starts a new process per file and is much slower.

**Cloud**, in this project, means two different things:

- Running this same app on a VM or container host. Use the Dockerfile. The scan still happens inside that container.
- The `--cloud` flag (and the web checkbox). That selects the cloud column as the headline price. It does **not** call an LLM and it does **not** upload bytes. The number is what the configured model would charge for the token estimate, plus the configured scanner lookup price.

Token math, also from the config:

- Text-like files: about 4 characters per token, plus a fixed prompt and a fixed output allowance per file.
- Binary files: a flat structural-summary token count, not the raw bytes. A real cloud job that uploaded a PDF or a disk image would cost more than this sheet, and this app will not do that upload.
- Cache discounts, batch rates, regional uplifts, and search-grounding fees are not included.
- Gemini output prices include thinking tokens. The estimate does not add thinking tokens beyond `output_tokens_per_file`.

Prices were read on **2026-11-11** from the provider pages named in `config/pricing.yaml`. Edit that file when a rate changes. File Doctor does not fetch prices itself. Gemini 4 Argon has a second tier that starts on 2026-12-01, and Gemini 3.8 Flash has one that starts on 2027-01-01, because those pages published both rates. Claude Haiku 5.5 switches to the higher rate above 100,000 input tokens.

VirusTotal's public API has no per-lookup fee (`usd_per_lookup: "0"`). It is limited to 500 requests per day and 4 per minute, and the public terms forbid commercial use. Premium plans are subscriptions; VirusTotal does not publish a per-hash price. If you have a contracted rate, put it in `usd_per_lookup`.

## What a scan will and will not trust

Binary types (PDF, images, ZIP, Office packages, PE, ELF, Mach-O, OLE, gzip) come from magic bytes. The extension never overrides that. Text formats share one signature, so JSON, YAML, XML, CSV, and source are classified from the content. The extension is only a hint after the bytes have been read: a file named `notes.json` is validated as JSON, and a file named `photo.jpg` whose bytes are a PE executable is reported as a PE.

| Format | How it is checked |
| --- | --- |
| JSON | `json.loads`, with line, column, and offset |
| YAML | PyYAML safe loader, aliases rejected |
| XML | defusedxml (entities that expand are rejected) |
| CSV | column counts, with the row number |
| Python | `ast.parse` (this compiles nothing and runs nothing) |
| JS, C-like source | brace and quote balance only |
| PDF | pypdf, plus a byte scan for JavaScript, launch, and open actions |
| Images | Pillow, with a pixel cap |
| Office / ZIP | central directory only until sizes look safe; then small XML parts |
| OLE | olefile stream list, plus a search for a VBA project |
| gzip | inflate with a hard output cap |
| RAR, 7z | recognized, not unpacked |

Risky traits, which make the verdict **suspicious** even when no signature matches:

- Office macros (`vbaProject.bin` or an OLE `_VBA_PROJECT` stream). The macro is not run.
- Executables whose extension is not an executable extension.
- Double extensions such as `invoice.pdf.exe`.
- JavaScript or a launch action inside a PDF. The script is not run.
- Archive or image bombs (compression ratio, claimed uncompressed size, member count, pixel cap).

Verdicts:

- **malicious** — ClamAV reported a signature, a YARA rule in the malware class matched, or VirusTotal's report has a malicious count.
- **suspicious** — a high-severity trait, and no signature hit.
- **clean** — neither of the above. Read the limits below before you treat that as permission to open the file.

## Limits that are true

Signature scanners miss malware they have not seen. A clean result means these signatures did not match. It does not mean the file is safe to run, and File Doctor will not run it to find out.

The parser sandbox is a child process with a timeout and a CPU rlimit. It is not a virtual machine. A bug in a parser could still crash that child; the parent kills it when the timeout fires. Native apps (Office, Acrobat, image viewers, shells) are never launched.

Default caps live in `config/limits.yaml`: 25 MB per file, 500 files, 100 MB claimed uncompressed data in a ZIP, compression ratio over 100:1 on members larger than 1 MB, 8 MB per extracted XML part, 20 megapixels. Symlinks discovered while walking a directory are skipped. Encrypted PDFs and ZIP members are reported and not decrypted.

The web UI has no authentication. Bind it to localhost unless you actually want other hosts to upload files to it.

## Run it locally

You need Python 3.11+, and system packages for the scanners:

```bash
sudo apt-get install -y yara libyara-dev clamav clamav-daemon
sudo freshclam
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Start `clamd` if you can. Scans then use `clamdscan` instead of reloading the database for every file. The socket default is `/var/run/clamav/clamd.ctl` (`FILEDOCTOR_CLAMD_SOCKET` overrides it).

```bash
filedoctor scan tests/fixtures
filedoctor scan ./some-directory --cloud
filedoctor scan ./drop --json
filedoctor scan ./drop --vt --model gpt-4o-mini
filedoctor serve
```

`--vt` looks up each SHA-256 at `GET https://www.virustotal.com/api/v3/files/{sha256}`. Set `VIRUSTOTAL_API_KEY` in the environment. There is no request body. See `.env.example`.

The web UI is [http://127.0.0.1:8847](http://127.0.0.1:8847) unless `PORT` is set. The server listens on `0.0.0.0` so a container platform can route traffic to it. Drag a file or a folder. The estimate is streamed back before each file's parse and signature results. Uploads are stored under a temp directory and deleted when the response finishes.

Exit codes: `0` when nothing is malicious or suspicious, `1` when something is, `2` when the path or the config is wrong.

## Docker

The image matches the local tool: Python, YARA, ClamAV, the price sheet, and the bundled EICAR rule. The entrypoint runs `freshclam` if the database is missing, starts `clamd`, then drops to the `filedoctor` user.

```bash
docker build -t filedoctor .
docker run --rm -p 8847:8847 filedoctor
docker run --rm -v "$PWD:/data:ro" filedoctor scan /data/tests/fixtures
docker run --rm -e PORT=8847 -p 8847:8847 filedoctor serve --host 0.0.0.0
```

`--cloud` on a VM is still a local scan plus a price. Putting the container on a cloud host does not send files to a model provider.

## YARA rules

The bundled rule is `MALW_Eicar.yar` from [Yara-Rules/rules](https://github.com/Yara-Rules/rules), GPL-2.0, copied verbatim. The license is in `filedoctor/rules/LICENSE.GPL-2.0`. File Doctor's own code is MIT.

ClamAV is the broad signature set (after `freshclam`). For the rest of the community rules:

```bash
scripts/fetch-yara-rules.sh
```

That clones the ruleset into `third_party/yara-rules`. File Doctor compiles each `.yar` it can and skips rules that need includes or externals it does not have. `FILEDOCTOR_YARA_RULES` adds another directory. Rules with meta `filedoctor_class = "trait"` are traits; everything else in a loaded ruleset counts as a malware-class match.

## Tests

```bash
pytest -q
```

The suite includes the EICAR test string (YARA, and ClamAV when the daemon or `clamscan` and the signature database are installed), `tests/fixtures/clean.txt`, `tests/fixtures/broken.json` (line 4), and `tests/fixtures/macro.docx` (a `vbaProject.bin` stub, not a macro that does anything). It also checks that a Python file and a shell script are not executed, that a ZIP bomb is not inflated, that PDF JavaScript is flagged, and that a VirusTotal request is a GET of the hash with an empty body.

CI installs YARA and runs pytest. It does not download the ClamAV database.

## Known gaps

- No behavioral detonation. New malware with no signature and none of the structural traits above is reported clean.
- The full Yara-Rules tree is not vendored. Many of those rules do not compile alone, and some are noisy. Fetch them if you want the extra coverage.
- There is no JavaScript or C parser beyond brace balance, and no unpacker for RAR or 7z.
- Macro detection does not decompile VBA and does not decide whether a macro is malicious. Plenty of ordinary office files contain macros; those are marked suspicious on purpose.
- The cloud figure is an estimate, not an invoice. It will drift when providers change prices and you have not edited the config. It will also miss tokenizer differences and thinking tokens.
- VirusTotal cannot see a file it has never been given. This app will not upload the file to create that report.
- The CPU estimate is not calibrated against your machine.
- The web UI is a single local page. It is not a multi-user service and it does not keep scan history.
