#!/usr/bin/env node
"use strict";

/**
 * Zero-dependency static site builder for File Doctor.
 * Reads an allowlist of repository files and writes _site/.
 * Uses only Node.js built-in modules.
 */

const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const SITE_SRC = path.join(ROOT, "site");
const OUT = path.join(ROOT, "_site");

const SOURCE_ALLOWLIST = [
  "README.md",
  "LICENSE",
  "pyproject.toml",
  "Dockerfile",
  "docker/entrypoint.sh",
  "scripts/fetch-yara-rules.sh",
  "config/limits.yaml",
  "config/pricing.yaml",
  "filedoctor/__init__.py",
  "filedoctor/cli.py",
  "filedoctor/engine.py",
  "filedoctor/identify.py",
  "filedoctor/parsers.py",
  "filedoctor/malware.py",
  "filedoctor/pricing.py",
  "filedoctor/traits.py",
  "filedoctor/sandbox.py",
  "filedoctor/webapp.py",
  "filedoctor/web/index.html",
  "filedoctor/rules/README.md",
  "filedoctor/rules/MALW_Eicar.yar",
  "tests/fixtures/README.md",
  "tests/test_scan.py",
  "tests/test_web.py",
  "third_party/yara-rules/README.md",
  ".github/workflows/test.yml",
];

const SITE_ALLOWLIST = ["index.html", "favicon.svg", "assets/styles.css", "assets/app.js"];

function readSource(rel) {
  if (!SOURCE_ALLOWLIST.includes(rel)) {
    throw new Error("Refusing to read path outside the allowlist: " + rel);
  }
  const abs = path.join(ROOT, rel);
  if (!abs.startsWith(ROOT + path.sep) && abs !== ROOT) {
    throw new Error("Path escaped the repository root: " + rel);
  }
  return fs.readFileSync(abs, "utf8");
}

function rmrf(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

function mkdirp(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function writeOut(rel, contents) {
  const abs = path.join(OUT, rel);
  mkdirp(path.dirname(abs));
  fs.writeFileSync(abs, contents);
}

function copySiteFile(rel) {
  if (!SITE_ALLOWLIST.includes(rel)) {
    throw new Error("Refusing to copy site path outside the allowlist: " + rel);
  }
  const from = path.join(SITE_SRC, rel);
  const to = path.join(OUT, rel);
  mkdirp(path.dirname(to));
  fs.copyFileSync(from, to);
}

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) return line.slice(0, i).replace(/\s+$/, "");
    }
  }
  return line.replace(/\s+$/, "");
}

function parseScalar(raw) {
  const value = raw.trim();
  if (value === "") return "";
  if (value === "true") return true;
  if (value === "false") return false;
  if (value === "null" || value === "~") return null;
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    return value.slice(1, -1);
  }
  if (/^-?\d+$/.test(value)) return Number(value);
  if (/^-?\d+\.\d+$/.test(value)) return Number(value);
  return value;
}

function indentOf(line) {
  const match = line.match(/^ */);
  return match ? match[0].length : 0;
}

function parseYaml(text) {
  const rawLines = text.replace(/\r\n/g, "\n").split("\n");
  const lines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const original = rawLines[i];
    const stripped = stripComment(original);
    if (stripped.trim() === "") continue;
    lines.push({ indent: indentOf(stripped), text: stripped.trim(), raw: original, index: i });
  }

  function parseBlock(start, minIndent) {
    if (start >= lines.length) return { value: null, next: start };
    const first = lines[start];
    if (first.indent < minIndent) return { value: null, next: start };
    if (first.text.startsWith("- ")) return parseList(start, first.indent);
    return parseMap(start, first.indent);
  }

  function readFolded(start, parentIndent) {
    const parts = [];
    let i = start;
    while (i < lines.length && lines[i].indent > parentIndent) {
      parts.push(lines[i].text);
      i += 1;
    }
    return { value: parts.join(" ").replace(/\s+/g, " ").trim(), next: i };
  }

  function parseMap(start, indent) {
    const obj = {};
    let i = start;
    while (i < lines.length) {
      const line = lines[i];
      if (line.indent < indent) break;
      if (line.indent > indent) {
        throw new Error("Unexpected indent in YAML map at line " + (line.index + 1));
      }
      if (line.text.startsWith("- ")) break;
      const colon = line.text.indexOf(":");
      if (colon === -1) {
        throw new Error("Expected key at YAML line " + (line.index + 1));
      }
      const key = line.text.slice(0, colon).trim();
      const rest = line.text.slice(colon + 1).trim();
      i += 1;
      if (rest === ">" || rest === ">-" || rest === "|" || rest === "|-") {
        const folded = readFolded(i, indent);
        obj[key] = folded.value;
        i = folded.next;
      } else if (rest === "") {
        if (i < lines.length && lines[i].indent > indent) {
          const nested = parseBlock(i, indent + 1);
          obj[key] = nested.value;
          i = nested.next;
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseScalar(rest);
      }
    }
    return { value: obj, next: i };
  }

  function parseList(start, indent) {
    const arr = [];
    let i = start;
    while (i < lines.length) {
      const line = lines[i];
      if (line.indent < indent) break;
      if (line.indent > indent) {
        throw new Error("Unexpected indent in YAML list at line " + (line.index + 1));
      }
      if (!line.text.startsWith("- ")) break;
      const rest = line.text.slice(2).trim();
      i += 1;
      if (rest === "") {
        const nested = parseBlock(i, indent + 1);
        arr.push(nested.value);
        i = nested.next;
      } else if (rest.includes(":")) {
        const fake = [{ indent: indent + 2, text: rest, raw: rest, index: line.index }];
        let j = i;
        while (j < lines.length && lines[j].indent > indent) {
          fake.push(lines[j]);
          j += 1;
        }
        const saved = lines.splice(i, j - i, ...fake.slice(1));
        const nested = parseMap(i - 1 + 0, indent + 2);
        // Rebuild by parsing the synthetic item as a map from the "- key:" line.
        const itemLinesStart = i;
        // The splice above is messy; parse the item directly instead.
        void nested;
        void saved;
        void itemLinesStart;
        const item = {};
        const colon = rest.indexOf(":");
        const key = rest.slice(0, colon).trim();
        const valueRest = rest.slice(colon + 1).trim();
        if (valueRest === ">" || valueRest === ">-" || valueRest === "|" || valueRest === "|-") {
          const folded = readFolded(i, indent);
          item[key] = folded.value;
          i = folded.next;
        } else if (valueRest === "") {
          if (i < lines.length && lines[i].indent > indent) {
            const child = parseBlock(i, indent + 1);
            item[key] = child.value;
            i = child.next;
          } else {
            item[key] = null;
          }
        } else {
          item[key] = parseScalar(valueRest);
        }
        while (i < lines.length && lines[i].indent > indent) {
          const childLine = lines[i];
          if (childLine.text.startsWith("- ") && childLine.indent === indent + 2) {
            // list nested under a list item key is handled by parseMap via remaining keys
          }
          const childColon = childLine.text.indexOf(":");
          if (childColon === -1) {
            throw new Error("Expected key in list item at YAML line " + (childLine.index + 1));
          }
          const childKey = childLine.text.slice(0, childColon).trim();
          const childRest = childLine.text.slice(childColon + 1).trim();
          const childIndent = childLine.indent;
          i += 1;
          if (childRest === ">" || childRest === ">-" || childRest === "|" || childRest === "|-") {
            const folded = readFolded(i, childIndent);
            item[childKey] = folded.value;
            i = folded.next;
          } else if (childRest === "") {
            if (i < lines.length && lines[i].indent > childIndent) {
              const child = parseBlock(i, childIndent + 1);
              item[childKey] = child.value;
              i = child.next;
            } else {
              item[childKey] = null;
            }
          } else {
            item[childKey] = parseScalar(childRest);
          }
        }
        arr.push(item);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return { value: arr, next: i };
  }

  const parsed = parseBlock(0, 0);
  return parsed.value;
}

function parseTomlLite(text) {
  const result = { project: { dependencies: [], optionalDev: [], scripts: {} } };
  let section = "";
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  for (const raw of lines) {
    const line = stripComment(raw).trim();
    if (!line) continue;
    const sectionMatch = line.match(/^\[(.+)\]$/);
    if (sectionMatch) {
      section = sectionMatch[1];
      continue;
    }
    if (section === "project" && line.startsWith("dependencies")) continue;
    if (section === "project" && /^["']/.test(line)) {
      const dep = line.replace(/,$/, "").replace(/^["']|["']$/g, "");
      result.project.dependencies.push(dep);
      continue;
    }
    if (section === "project.optional-dependencies" && line.startsWith("dev")) {
      const inner = line.slice(line.indexOf("[") + 1, line.lastIndexOf("]"));
      result.project.optionalDev = inner.split(",").map((part) => part.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
      continue;
    }
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (value.startsWith("[") && value.includes("{")) {
      const nameMatch = value.match(/name\s*=\s*"([^"]+)"/);
      result.project[key] = nameMatch ? [{ name: nameMatch[1] }] : value;
      continue;
    }
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (section === "project") result.project[key] = value;
    else if (section === "project.scripts") result.project.scripts[key] = value;
    else result[section + "." + key] = value;
  }
  return result;
}

function extractCli(cliSource) {
  const commands = [];
  const commandHelp = [...cliSource.matchAll(/sub\.add_parser\("([^"]+)",\s*help="([^"]+)"\)/g)];
  for (const match of commandHelp) {
    commands.push({ name: match[1], help: match[2] });
  }

  function flagsFrom(block) {
    const flags = [];
    const re = /\.add_argument\(\s*([\s\S]*?)\)\s*(?=\n\s*(?:scan\.|serve\.|sub\.|return|def |$))/g;
    let match;
    while ((match = re.exec(block))) {
      const body = match[1];
      const names = [...body.matchAll(/"([^"]+)"/g)].map((item) => item[1]).filter((name) => name.startsWith("-") || name === "path");
      if (!names.length) continue;
      const helpMatch = body.match(/help="([^"]+)"/);
      const defaultMatch = body.match(/default=([^,\n]+)/);
      flags.push({
        flag: names[0],
        help: helpMatch ? helpMatch[1] : "",
        default: defaultMatch ? defaultMatch[1].trim() : null,
      });
    }
    return flags;
  }

  const scanSrc = (cliSource.split('scan = sub.add_parser("scan"')[1] || "").split("serve = sub.add_parser")[0];
  const serveSrc = (cliSource.split('serve = sub.add_parser("serve"')[1] || "").split("sub.add_parser")[0];
  return {
    description:
      (cliSource.match(/description="([^"]+)"/) || [])[1] ||
      "Debug files, estimate local versus cloud analysis cost, and scan for malware.",
    commands,
    scanFlags: flagsFrom(scanSrc),
    serveFlags: flagsFrom(serveSrc),
    scanPath: /scan\.add_argument\("path"/.test(cliSource),
  };
}

function extractEnv(files) {
  const names = new Set();
  const blob = Object.values(files).join("\n");
  for (const match of blob.matchAll(/\b(FILEDOCTOR_[A-Z0-9_]+|VIRUSTOTAL_API_KEY|PORT)\b/g)) {
    names.add(match[1]);
  }
  const docs = {
    FILEDOCTOR_CONFIG: "Directory that holds pricing.yaml and limits.yaml. Defaults to the project config/ directory.",
    FILEDOCTOR_YARA_RULES: "Extra directory of .yar / .yara files loaded after the bundled rule and third_party/yara-rules.",
    FILEDOCTOR_CLAMD_SOCKET: "ClamAV daemon socket. Default /var/run/clamav/clamd.ctl.",
    FILEDOCTOR_PARSE_TIMEOUT: "Set by the parser sandbox for the child process CPU cap. Not a user-facing switch.",
    VIRUSTOTAL_API_KEY: "Required for --vt and the web checkbox. Lookups send the SHA-256 only.",
    PORT: "Web UI port. Default 8847. The server listens on 0.0.0.0 so a container platform can route traffic.",
  };
  return [...names].sort().map((name) => ({ name, detail: docs[name] || "Referenced by File Doctor." }));
}

function splitReadme(readme) {
  const sections = [];
  const lines = readme.replace(/\r\n/g, "\n").split("\n");
  let current = { id: "overview", title: "Overview", body: [] };
  for (const line of lines) {
    const heading = line.match(/^##\s+(.+)$/);
    if (heading) {
      sections.push({ id: slug(current.title), title: current.title, markdown: current.body.join("\n").trim() });
      current = { title: heading[1], body: [] };
    } else if (line.startsWith("# ")) {
      current.body.push(line);
    } else {
      current.body.push(line);
    }
  }
  sections.push({ id: slug(current.title), title: current.title, markdown: current.body.join("\n").trim() });
  return sections.filter((section) => section.markdown);
}

function slug(title) {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}

function formatBytes(n) {
  if (n >= 1048576 && n % 1048576 === 0) return n / 1048576 + " MB";
  if (n >= 1024 && n % 1024 === 0) return n / 1024 + " KB";
  return String(n) + " bytes";
}

function limitsTable(limits) {
  const labels = {
    max_file_bytes: "Maximum bytes per file. Larger files are not opened.",
    max_files: "Maximum files collected from a directory walk.",
    max_archive_members: "Maximum ZIP members before the archive is treated as unsafe.",
    max_archive_uncompressed_bytes: "Maximum claimed uncompressed ZIP size.",
    max_compression_ratio: "Compression ratio cap on ZIP members larger than 1 MB.",
    max_member_bytes: "Maximum extracted XML part, and gzip expansion cap together with the archive cap.",
    max_image_pixels: "Pillow pixel cap.",
    parse_timeout_seconds: "Parser child-process timeout.",
    max_csv_rows: "CSV rows read before the parser stops.",
    yara_timeout_seconds: "YARA match timeout.",
    clam_timeout_seconds: "ClamAV timeout.",
    vt_timeout_seconds: "VirusTotal HTTP timeout.",
  };
  return Object.keys(limits).map((key) => {
    const value = limits[key];
    let display = String(value);
    if (key.endsWith("_bytes")) display = value + " (" + formatBytes(value) + ")";
    if (key === "max_image_pixels") display = value.toLocaleString("en-US") + " pixels";
    if (key.endsWith("_seconds")) display = value + " seconds";
    return { key, value, display, detail: labels[key] || "" };
  });
}

function assertRelativeAssets(html) {
  const bad = [];
  const attrRe = /\s(?:href|src)=["']([^"']+)["']/g;
  let match;
  while ((match = attrRe.exec(html))) {
    const url = match[1];
    if (url.startsWith("#") || url.startsWith("https://") || url.startsWith("http://") || url.startsWith("mailto:")) {
      continue;
    }
    if (url.startsWith("./") || url === ".") continue;
    bad.push(url);
  }
  if (bad.length) {
    throw new Error("Non-relative asset paths in index.html: " + bad.join(", "));
  }
}

function build() {
  for (const rel of SOURCE_ALLOWLIST) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) throw new Error("Allowlisted source is missing: " + rel);
  }
  for (const rel of SITE_ALLOWLIST) {
    const abs = path.join(SITE_SRC, rel);
    if (!fs.existsSync(abs)) throw new Error("Allowlisted site file is missing: " + rel);
  }

  const sources = {};
  for (const rel of SOURCE_ALLOWLIST) sources[rel] = readSource(rel);

  const limits = parseYaml(sources["config/limits.yaml"]);
  const pricing = parseYaml(sources["config/pricing.yaml"]);
  if (!limits || typeof limits.max_file_bytes !== "number") {
    throw new Error("Failed to compile config/limits.yaml");
  }
  if (!pricing || !Array.isArray(pricing.models) || !pricing.models.length) {
    throw new Error("Failed to compile config/pricing.yaml");
  }

  const pyproject = parseTomlLite(sources["pyproject.toml"]);
  const versionMatch = sources["filedoctor/__init__.py"].match(/__version__\s*=\s*"([^"]+)"/);
  const version = (versionMatch && versionMatch[1]) || pyproject.project.version;
  const cli = extractCli(sources["filedoctor/cli.py"]);
  const readmeSections = splitReadme(sources["README.md"]);

  const data = {
    generatedFrom: SOURCE_ALLOWLIST,
    name: "File Doctor",
    package: pyproject.project.name,
    version,
    description: pyproject.project.description,
    license: pyproject.project.license,
    requiresPython: pyproject.project["requires-python"],
    author: (pyproject.project.authors && pyproject.project.authors[0] && pyproject.project.authors[0].name) || "Adam Colyer",
    dependencies: pyproject.project.dependencies,
    optionalDev: pyproject.project.optionalDev,
    cli,
    env: extractEnv(sources),
    limits,
    limitsTable: limitsTable(limits),
    pricing,
    readme: sources["README.md"],
    readmeSections,
    licenseText: sources["LICENSE"],
    dockerfile: sources["Dockerfile"],
    entrypoint: sources["docker/entrypoint.sh"],
    fetchYara: sources["scripts/fetch-yara-rules.sh"],
    limitsYaml: sources["config/limits.yaml"],
    pricingYaml: sources["config/pricing.yaml"],
    yaraRule: sources["filedoctor/rules/MALW_Eicar.yar"],
    yaraReadme: sources["filedoctor/rules/README.md"],
    fixturesReadme: sources["tests/fixtures/README.md"],
    testWorkflow: sources[".github/workflows/test.yml"],
    pagesUrl: "https://acolyer13.github.io/file-doctor/",
    repoUrl: "https://github.com/AColyer13/file-doctor",
  };

  rmrf(OUT);
  mkdirp(OUT);
  for (const rel of SITE_ALLOWLIST) copySiteFile(rel);
  writeOut("data.json", JSON.stringify(data, null, 2) + "\n");
  writeOut(".nojekyll", "");

  const indexHtml = fs.readFileSync(path.join(OUT, "index.html"), "utf8");
  assertRelativeAssets(indexHtml);
  if (!indexHtml.includes('href="./assets/styles.css"') || !indexHtml.includes('src="./assets/app.js"')) {
    throw new Error("index.html must reference ./assets/styles.css and ./assets/app.js");
  }
  if (!fs.existsSync(path.join(OUT, ".nojekyll"))) {
    throw new Error("Missing _site/.nojekyll");
  }

  const files = [];
  function walk(dir, prefix) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix ? prefix + "/" + entry.name : entry.name;
      if (entry.isDirectory()) walk(path.join(dir, entry.name), rel);
      else files.push(rel);
    }
  }
  walk(OUT, "");
  console.log("Built File Doctor site " + version + " into _site/ (" + files.length + " files)");
  for (const file of files.sort()) console.log("  " + file);
}

try {
  build();
} catch (err) {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
}
