(function () {
  "use strict";

  const app = document.getElementById("app");
  const searchInput = document.getElementById("search");
  const searchPanel = document.getElementById("search-panel");
  const themeToggle = document.getElementById("theme-toggle");
  const navToggle = document.querySelector(".nav-toggle");
  const topbar = document.querySelector(".topbar");
  const footerMeta = document.getElementById("footer-meta");

  const DOC_PAGES = [
    { id: "docs", hash: "#/docs", title: "Documentation", blurb: "Index of File Doctor guides compiled from the repository." },
    { id: "quick-start", hash: "#/docs/quick-start", title: "Quick start", blurb: "Local Python install and the Docker image." },
    { id: "cli", hash: "#/docs/cli", title: "CLI", blurb: "scan, serve, health, exit codes, and flags." },
    { id: "web", hash: "#/docs/web", title: "Web UI", blurb: "Local FastAPI page, streamed estimates, and upload handling." },
    { id: "config", hash: "#/docs/config", title: "Configuration", blurb: "limits.yaml, pricing.yaml, and environment variables." },
    { id: "security", hash: "#/docs/security", title: "Security and privacy", blurb: "Local-first scanning, hash-only VirusTotal lookups, and limits." },
    { id: "license", hash: "#/docs/license", title: "License and testing", blurb: "MIT license, YARA GPL-2.0 rules, fixtures, and CI." },
  ];

  let DATA = null;
  let pipelineStep = 0;

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function currentRoute() {
    const raw = (location.hash || "#/").replace(/^#/, "");
    const path = raw.startsWith("/") ? raw : "/" + raw;
    return path.replace(/\/+$/, "") || "/";
  }

  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("filedoctor-theme", theme);
    themeToggle.textContent = theme === "dark" ? "Light" : "Dark";
  }

  function initTheme() {
    const saved = localStorage.getItem("filedoctor-theme");
    const preferred = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    setTheme(saved || preferred);
  }

  function markNav() {
    const route = currentRoute();
    document.querySelectorAll("[data-nav]").forEach(function (link) {
      const href = link.getAttribute("href").replace(/^#/, "") || "/";
      const active = href === route || (href !== "/" && route.startsWith(href));
      link.classList.toggle("active", active);
    });
  }

  function codeBlock(text) {
    return "<pre><code>" + escapeHtml(text) + "</code></pre>";
  }

  function defaultModel() {
    return (DATA.pricing.models || []).find(function (model) { return model.default; }) || DATA.pricing.models[0];
  }

  function formatTable() {
    return [
      ["JSON", "json.loads, with line, column, and offset"],
      ["YAML", "PyYAML safe loader, aliases rejected"],
      ["XML", "defusedxml (entities that expand are rejected)"],
      ["CSV", "column counts, with the row number"],
      ["Python", "ast.parse (this compiles nothing and runs nothing)"],
      ["JS, C-like source", "brace and quote balance only"],
      ["PDF", "pypdf, plus a byte scan for JavaScript, launch, and open actions"],
      ["Images", "Pillow, with a pixel cap"],
      ["Office / ZIP", "central directory only until sizes look safe; then small XML parts"],
      ["OLE", "olefile stream list, plus a search for a VBA project"],
      ["gzip", "inflate with a hard output cap"],
      ["RAR, 7z", "recognized, not unpacked"],
    ];
  }

  function pipelineSteps() {
    const limits = DATA.limits;
    return [
      {
        id: "01 collect",
        title: "Collect files",
        module: "filedoctor/engine.py · collect_files",
        body: "A path is a single file or a directory walk with followlinks=False. Symlinks are skipped and reported as notices. Collection stops at max_files (" + limits.max_files + ").",
      },
      {
        id: "02 prepare",
        title: "Header sniff and size cap",
        module: "filedoctor/engine.py · prepare_file",
        body: "Each file is stated, then at most 8192 header bytes are read. Files over max_file_bytes (" + limits.max_file_bytes + ") are skipped and not opened. This pass does not parse, scan, or inflate archives.",
      },
      {
        id: "03 estimate",
        title: "Cost estimate before engines",
        module: "filedoctor/pricing.py · build_estimate",
        body: "The estimate is printed before parsers, YARA, or ClamAV run. Local dollar cost is " + DATA.pricing.local.usd + ". CPU time is a planning model from config/pricing.yaml, not a measured benchmark. Cloud figures use token math and the selected model. --cloud only highlights that column.",
      },
      {
        id: "04 identify",
        title: "Identify from magic bytes",
        module: "filedoctor/identify.py · identify",
        body: "Binary types come from magic bytes. The extension never overrides that. Text formats share one signature, so JSON, YAML, XML, CSV, and source are classified from content. A file named photo.jpg whose bytes are a PE executable is reported as a PE.",
      },
      {
        id: "05 traits",
        title: "Structural traits",
        module: "filedoctor/traits.py · collect_traits",
        body: "High-severity traits include Office macros, disguised executables, double extensions such as invoice.pdf.exe, PDF JavaScript or /Launch, and archive or image bombs. Macros and scripts are not run.",
      },
      {
        id: "06 parse",
        title: "Parser sandbox",
        module: "filedoctor/sandbox.py · run_parser",
        body: "Format checks run in a child process with a timeout of " + limits.parse_timeout_seconds + " seconds and a CPU rlimit. This is not a virtual machine. Native apps are never launched. Errors include a line, a column, or a byte offset when the parser has one.",
      },
      {
        id: "07 yara",
        title: "YARA",
        module: "filedoctor/malware.py · yara_scan",
        body: "Rules load from filedoctor/rules, third_party/yara-rules, and FILEDOCTOR_YARA_RULES. The bundled rule is MALW_Eicar.yar. Rules with meta filedoctor_class = \"trait\" are traits; everything else in a loaded ruleset counts as a malware-class match. Timeout: " + limits.yara_timeout_seconds + " seconds.",
      },
      {
        id: "08 clamav",
        title: "ClamAV",
        module: "filedoctor/malware.py · clam_scan",
        body: "clamdscan is used when the socket exists and clamdscan is on PATH. Otherwise clamscan starts a new process per file. Timeout: " + limits.clam_timeout_seconds + " seconds. Signature scanners miss malware they have not seen.",
      },
      {
        id: "09 vt",
        title: "Optional VirusTotal hash lookup",
        module: "filedoctor/malware.py · virustotal_lookup",
        body: "Off unless --vt or the web checkbox is set. The request is GET https://www.virustotal.com/api/v3/files/{sha256} with VIRUSTOTAL_API_KEY. There is no request body. File bytes are never uploaded. Timeout: " + limits.vt_timeout_seconds + " seconds.",
      },
      {
        id: "10 verdict",
        title: "Verdict",
        module: "filedoctor/engine.py · _verdict",
        body: "malicious: ClamAV signature, malware-class YARA match, or VirusTotal malicious count. suspicious: a high-severity trait, or a VirusTotal suspicious count, and no signature hit. clean: neither of the above. Clean is not permission to open the file.",
      },
    ];
  }

  function searchIndex() {
    const pages = [
      { hash: "#/", title: "Overview", text: DATA.description + " debug estimate malware ClamAV YARA SHA-256 VirusTotal" },
      { hash: "#/pipeline", title: "Pipeline", text: pipelineSteps().map(function (step) { return step.title + " " + step.body; }).join(" ") },
    ];
    DOC_PAGES.forEach(function (page) {
      pages.push({ hash: page.hash, title: page.title, text: page.blurb + " " + page.title });
    });
    pages.push({ hash: "#/docs/quick-start", title: "Quick start", text: "apt-get yara clamav pip install docker build filedoctor serve pytest" });
    pages.push({ hash: "#/docs/cli", title: "CLI flags", text: JSON.stringify(DATA.cli) });
    pages.push({ hash: "#/docs/config", title: "limits.yaml", text: DATA.limitsYaml });
    pages.push({ hash: "#/docs/config", title: "pricing.yaml", text: DATA.pricingYaml });
    pages.push({ hash: "#/docs/security", title: "Security", text: "hash only VIRUSTOTAL_API_KEY localhost authentication content_uploaded sandbox" });
    pages.push({ hash: "#/docs/license", title: "License", text: DATA.licenseText + " " + DATA.yaraReadme + " " + DATA.fixturesReadme });
    DATA.readmeSections.forEach(function (section) {
      pages.push({ hash: "#/docs", title: "README · " + section.title, text: section.markdown });
    });
    return pages;
  }

  function renderSearch(query) {
    const q = query.trim().toLowerCase();
    if (!q) {
      searchPanel.hidden = true;
      searchPanel.innerHTML = "";
      return;
    }
    const hits = [];
    const seen = new Set();
    searchIndex().forEach(function (page) {
      const title = page.title.toLowerCase();
      const hay = (page.title + " " + page.text).toLowerCase();
      if (hay.indexOf(q) === -1) return;
      const key = page.hash + "|" + page.title;
      if (seen.has(key)) return;
      seen.add(key);
      let score = 10;
      if (title === q) score = 100;
      else if (title.indexOf(q) !== -1) score = 80;
      if (page.hash.indexOf("/docs") === 0 || page.hash.indexOf("#/docs") === 0) score += 8;
      hits.push({ page: page, score: score });
    });
    hits.sort(function (a, b) { return b.score - a.score; });
    searchPanel.hidden = false;
    if (!hits.length) {
      searchPanel.innerHTML = "<p class='boot'>No documentation matches.</p>";
      return;
    }
    searchPanel.innerHTML = hits.slice(0, 8).map(function (hit) {
      return "<a class='search-hit' href='" + hit.page.hash + "'><strong>" + escapeHtml(hit.page.title) + "</strong><small>" + escapeHtml(hit.page.hash) + "</small></a>";
    }).join("");
  }

  function homePage() {
    const model = defaultModel();
    const scanner = (DATA.pricing.scanners || [])[0] || {};
    return (
      "<section class='hero'>" +
        "<div>" +
          "<p class='kicker'>filedoctor " + escapeHtml(DATA.version) + " · " + escapeHtml(DATA.license) + " · python " + escapeHtml(DATA.requiresPython) + "</p>" +
          "<h1>Inspect the bytes. Price the look. Keep the file here.</h1>" +
          "<p class='lede'>" + escapeHtml(DATA.description) + " Built for " + escapeHtml(DATA.author) + ". This build does not upload file contents to a model or to a scanner.</p>" +
          "<div class='hero-actions'>" +
            "<a class='btn btn-solid' href='#/docs/quick-start'>Quick start</a>" +
            "<a class='btn' href='#/pipeline'>Walk the pipeline</a>" +
            "<a class='btn' href='#/docs'>Read the docs</a>" +
          "</div>" +
        "</div>" +
        "<aside class='readout'>" +
          "<div class='status-line'><span>local scan</span><span>content_uploaded: false</span></div>" +
          codeBlock("filedoctor scan tests/fixtures\nfiledoctor scan ./drop --json\nfiledoctor scan ./drop --vt --model gpt-4o-mini\nfiledoctor serve") +
          "<p class='lede'>The web UI defaults to http://127.0.0.1:8847. The process listens on 0.0.0.0 so a container platform can route traffic to it.</p>" +
        "</aside>" +
      "</section>" +

      "<section class='section'>" +
        "<div class='section-head'><h2>Three jobs</h2><p>Taken from the repository README. Nothing here is a hosted scanning service.</p></div>" +
        "<div class='card-grid'>" +
          "<article class='card'><div class='label'>01 debug</div><h3>Identify and parse</h3><p>Type comes from magic bytes, then known formats are parsed. Errors include a line, a column, or a byte offset when the parser has one.</p></article>" +
          "<article class='card'><div class='label'>02 estimate</div><h3>Local and cloud cost</h3><p>Before parsing, ClamAV, or YARA, File Doctor prints a local cost of $0 plus a CPU-time estimate, and what a cloud write-up would cost from configured model token prices plus a VirusTotal hash-lookup price.</p></article>" +
          "<article class='card'><div class='label'>03 malware check</div><h3>Signatures and traits</h3><p>ClamAV, YARA, SHA-256, and risky structural traits. An optional VirusTotal lookup sends the hash only.</p></article>" +
        "</div>" +
      "</section>" +

      "<section class='section'>" +
        "<div class='stat-row'>" +
          "<div class='stat'><b>$" + escapeHtml(DATA.pricing.local.usd) + "</b><span>local scan dollars</span></div>" +
          "<div class='stat'><b>" + escapeHtml(model.id) + "</b><span>default cloud headline model</span></div>" +
          "<div class='stat'><b>" + escapeHtml(String(DATA.limits.max_file_bytes)) + "</b><span>max file bytes</span></div>" +
          "<div class='stat'><b>" + escapeHtml(scanner.uploads_content === false ? "hash only" : "see config") + "</b><span>VirusTotal lookup</span></div>" +
        "</div>" +
      "</section>" +

      "<section class='section'>" +
        "<div class='section-head'><h2>What a scan will trust</h2><p>Binary types come from magic bytes. Text formats are classified from content. The extension is only a hint after the bytes have been read.</p></div>" +
        "<div class='panel table-wrap'><table><thead><tr><th>Format</th><th>How it is checked</th></tr></thead><tbody>" +
        formatTable().map(function (row) {
          return "<tr><td>" + escapeHtml(row[0]) + "</td><td>" + escapeHtml(row[1]) + "</td></tr>";
        }).join("") +
        "</tbody></table></div>" +
      "</section>" +

      "<section class='section'>" +
        "<div class='section-head'><h2>Verdicts</h2></div>" +
        "<div class='card-grid'>" +
          "<article class='card'><span class='pill bad'>malicious</span><p>ClamAV reported a signature, a YARA rule in the malware class matched, or VirusTotal's report has a malicious count.</p></article>" +
          "<article class='card'><span class='pill warn'>suspicious</span><p>A high-severity trait, and no signature hit.</p></article>" +
          "<article class='card'><span class='pill ok'>clean</span><p>Neither of the above. A clean result means these signatures did not match. It does not mean the file is safe to run.</p></article>" +
        "</div>" +
      "</section>"
    );
  }

  function pipelinePage() {
    const steps = pipelineSteps();
    if (pipelineStep >= steps.length) pipelineStep = 0;
    const step = steps[pipelineStep];
    return (
      "<section class='section-head'><p class='kicker'>architecture</p><h1>Scan pipeline</h1><p class='lede'>The cost estimate is built from a header sniff and file sizes before any parser, YARA rule, or ClamAV scan runs. File bytes are never uploaded.</p></section>" +
      "<div class='pipeline-layout'>" +
        "<div class='step-list'>" +
          steps.map(function (item, index) {
            return "<button class='step-btn" + (index === pipelineStep ? " active" : "") + "' type='button' data-step='" + index + "'><span class='step-id'>" + escapeHtml(item.id) + "</span>" + escapeHtml(item.title) + "</button>";
          }).join("") +
        "</div>" +
        "<article class='panel step-detail'>" +
          "<p class='kicker'>" + escapeHtml(step.module) + "</p>" +
          "<h2>" + escapeHtml(step.title) + "</h2>" +
          "<p>" + escapeHtml(step.body) + "</p>" +
          "<div class='hero-actions'>" +
            "<button class='btn' type='button' data-step-nav='prev'>Previous</button>" +
            "<button class='btn btn-solid' type='button' data-step-nav='next'>Next</button>" +
          "</div>" +
        "</article>" +
      "</div>"
    );
  }

  function docsNav(active) {
    return "<nav class='doc-nav' aria-label='Documentation'>" +
      DOC_PAGES.map(function (page) {
        return "<a href='" + page.hash + "' class='" + (page.id === active ? "active" : "") + "'>" + escapeHtml(page.title) + "</a>";
      }).join("") +
      "</nav>";
  }

  function docsShell(active, body) {
    return "<div class='docs-layout'>" + docsNav(active) + "<article class='doc-body'>" + body + "</article></div>";
  }

  function docsIndex() {
    return docsShell("docs",
      "<p class='kicker'>compiled from README.md and package sources</p>" +
      "<h2>Documentation</h2>" +
      "<p>Search from the header, or open a guide. Every figure on this site is taken from repository files.</p>" +
      "<div class='card-grid'>" +
        DOC_PAGES.filter(function (page) { return page.id !== "docs"; }).map(function (page) {
          return "<a class='card' href='" + page.hash + "'><h3>" + escapeHtml(page.title) + "</h3><p>" + escapeHtml(page.blurb) + "</p></a>";
        }).join("") +
      "</div>" +
      "<h3>README sections</h3><ul>" +
        DATA.readmeSections.map(function (section) {
          return "<li><strong>" + escapeHtml(section.title) + "</strong></li>";
        }).join("") +
      "</ul>"
    );
  }

  function quickStartPage() {
    return docsShell("quick-start",
      "<p class='kicker'>README.md · Dockerfile · docker/entrypoint.sh</p>" +
      "<h2>Quick start</h2>" +
      "<p>You need Python " + escapeHtml(DATA.requiresPython.replace(">=", "")) + "+, and system packages for the scanners.</p>" +
      "<h3>Local Python</h3>" +
      codeBlock("sudo apt-get install -y yara libyara-dev clamav clamav-daemon\nsudo freshclam\npython3 -m venv .venv\nsource .venv/bin/activate\npip install -e \".[dev]\"") +
      "<p>Start clamd if you can. Scans then use clamdscan instead of reloading the database for every file. The socket default is /var/run/clamav/clamd.ctl. FILEDOCTOR_CLAMD_SOCKET overrides it.</p>" +
      codeBlock("filedoctor scan tests/fixtures\nfiledoctor scan ./some-directory --cloud\nfiledoctor serve") +
      "<h3>Docker</h3>" +
      "<p>The image matches the local tool: Python, YARA, ClamAV, the price sheet, and the bundled EICAR rule. The entrypoint runs freshclam if the database is missing, starts clamd, then drops to the filedoctor user.</p>" +
      codeBlock("docker build -t filedoctor .\ndocker run --rm -p 8847:8847 filedoctor\ndocker run --rm -v \"$PWD:/data:ro\" filedoctor scan /data/tests/fixtures\ndocker run --rm -e PORT=8847 -p 8847:8847 filedoctor serve --host 0.0.0.0") +
      "<p>--cloud on a VM is still a local scan plus a price. Putting the container on a cloud host does not send files to a model provider.</p>" +
      "<h3>Dockerfile</h3>" +
      codeBlock(DATA.dockerfile) +
      "<h3>Entrypoint</h3>" +
      codeBlock(DATA.entrypoint)
    );
  }

  function cliPage() {
    const scanRows = DATA.cli.scanFlags.map(function (flag) {
      return "<tr><td class='mono'>" + escapeHtml(flag.flag) + "</td><td>" + escapeHtml(flag.help || (flag.flag === "path" ? "File or directory to scan" : "")) + "</td></tr>";
    }).join("");
    const serveRows = DATA.cli.serveFlags.map(function (flag) {
      const help = flag.help || (flag.flag === "--host" ? "Listen address. Default 0.0.0.0." : "");
      return "<tr><td class='mono'>" + escapeHtml(flag.flag) + "</td><td>" + escapeHtml(help) + "</td></tr>";
    }).join("");
    return docsShell("cli",
      "<p class='kicker'>filedoctor/cli.py</p>" +
      "<h2>CLI</h2>" +
      "<p>" + escapeHtml(DATA.cli.description) + "</p>" +
      "<div class='table-wrap'><table><thead><tr><th>Command</th><th>Help</th></tr></thead><tbody>" +
        DATA.cli.commands.map(function (cmd) {
          return "<tr><td class='mono'>" + escapeHtml(cmd.name) + "</td><td>" + escapeHtml(cmd.help) + "</td></tr>";
        }).join("") +
      "</tbody></table></div>" +
      "<h3>scan</h3>" +
      "<div class='table-wrap'><table><thead><tr><th>Argument</th><th>Help</th></tr></thead><tbody>" + scanRows + "</tbody></table></div>" +
      codeBlock("filedoctor scan tests/fixtures\nfiledoctor scan ./some-directory --cloud\nfiledoctor scan ./drop --json\nfiledoctor scan ./drop --vt --model gpt-4o-mini") +
      "<p>--cloud highlights the cloud price. It does not upload file contents or call a model. --vt looks up each SHA-256 at GET https://www.virustotal.com/api/v3/files/{sha256}. Set VIRUSTOTAL_API_KEY in the environment. There is no request body. The README points to .env.example for that variable.</p>" +
      "<h3>serve</h3>" +
      "<div class='table-wrap'><table><thead><tr><th>Argument</th><th>Help</th></tr></thead><tbody>" + serveRows + "</tbody></table></div>" +
      "<h3>health</h3>" +
      "<p>Prints JSON with version, models, max_file_bytes, YARA status, ClamAV status, whether VirusTotal is configured, and content_upload: false.</p>" +
      "<h3>Exit codes</h3>" +
      "<ul><li><span class='mono'>0</span> when nothing is malicious or suspicious</li><li><span class='mono'>1</span> when something is</li><li><span class='mono'>2</span> when the path or the config is wrong</li></ul>"
    );
  }

  function webPage() {
    return docsShell("web",
      "<p class='kicker'>filedoctor/webapp.py · filedoctor/web/</p>" +
      "<h2>Web UI</h2>" +
      "<p>filedoctor serve starts the local page. The default URL is http://127.0.0.1:8847 unless PORT is set. Drag a file or a folder. The estimate is streamed back before each file's parse and signature results.</p>" +
      "<p>Uploads are stored under a temp directory and deleted when the response finishes. The streaming endpoint is POST /api/scan/stream and returns application/x-ndjson events: estimate, file, then done.</p>" +
      "<div class='callout'><strong>No authentication.</strong> Bind the UI to localhost unless you actually want other hosts to upload files to it. The server listens on 0.0.0.0 so a container platform can route traffic to it.</div>" +
      "<h3>Page controls</h3>" +
      "<ul>" +
        "<li>Highlight the cloud plan — shows what a model write-up would cost. It does not call a model and does not upload the file.</li>" +
        "<li>Cloud model — ids from config/pricing.yaml. Default: " + escapeHtml(defaultModel().id) + ".</li>" +
        "<li>VirusTotal hash lookup — sends the SHA-256 only, and only if VIRUSTOTAL_API_KEY is set. Off by default.</li>" +
      "</ul>" +
      "<h3>Health payload</h3>" +
      "<p>GET /api/health reports ClamAV, YARA rules loaded, whether the VirusTotal key is set, content_upload false, the default model, and the file-size and file-count limits.</p>" +
      "<p>The web UI is a single local page. It is not a multi-user service and it does not keep scan history.</p>"
    );
  }

  function configPage() {
    const token = DATA.pricing.tokens;
    const cpu = DATA.pricing.local.cpu_ms;
    const models = DATA.pricing.models.map(function (model) {
      const tiers = (model.tiers || []).map(function (tier) {
        const bits = ["in $" + tier.input_usd_per_million + " / 1M", "out $" + tier.output_usd_per_million + " / 1M"];
        if (tier.max_input_tokens) bits.push("max input " + tier.max_input_tokens);
        if (tier.effective_until) bits.push("until " + tier.effective_until);
        if (tier.effective_from) bits.push("from " + tier.effective_from);
        return bits.join(" · ");
      }).join("<br>");
      return "<tr><td><strong>" + escapeHtml(model.id) + "</strong><br>" + escapeHtml(model.provider) + (model.default ? " · default" : "") + "</td><td>" + tiers + "</td><td>" + escapeHtml(model.notes || "") + "<br><a href='" + escapeHtml(model.source_url) + "'>" + escapeHtml(model.source_date) + "</a></td></tr>";
    }).join("");
    const scanner = (DATA.pricing.scanners || [])[0] || {};
    return docsShell("config",
      "<p class='kicker'>compiled from config/limits.yaml and config/pricing.yaml</p>" +
      "<h2>Configuration</h2>" +
      "<p>FILEDOCTOR_CONFIG can point at another directory that holds these files. File Doctor does not fetch prices at runtime.</p>" +
      "<h3>limits.yaml</h3>" +
      "<div class='table-wrap'><table><thead><tr><th>Key</th><th>Value</th><th>Role</th></tr></thead><tbody>" +
        DATA.limitsTable.map(function (row) {
          return "<tr><td class='mono'>" + escapeHtml(row.key) + "</td><td class='num'>" + escapeHtml(row.display) + "</td><td>" + escapeHtml(row.detail) + "</td></tr>";
        }).join("") +
      "</tbody></table></div>" +
      "<h3>Source</h3>" + codeBlock(DATA.limitsYaml) +
      "<h3>pricing.yaml token math</h3>" +
      "<ul>" +
        "<li>chars_per_token: " + escapeHtml(token.chars_per_token) + "</li>" +
        "<li>prompt_overhead_tokens: " + escapeHtml(token.prompt_overhead_tokens) + "</li>" +
        "<li>output_tokens_per_file: " + escapeHtml(token.output_tokens_per_file) + "</li>" +
        "<li>binary_summary_tokens: " + escapeHtml(token.binary_summary_tokens) + "</li>" +
      "</ul>" +
      "<p>Text-like files: about 4 characters per token, plus a fixed prompt and a fixed output allowance per file. Binary files: a flat structural-summary token count, not the raw bytes. Cache discounts, batch rates, regional uplifts, and search-grounding fees are not included.</p>" +
      "<h3>Local CPU planning model</h3>" +
      "<p>" + escapeHtml(DATA.pricing.local.notes) + "</p>" +
      "<div class='table-wrap'><table><thead><tr><th>cpu_ms key</th><th>Value</th></tr></thead><tbody>" +
        Object.keys(cpu).map(function (key) {
          return "<tr><td class='mono'>" + escapeHtml(key) + "</td><td class='num'>" + escapeHtml(cpu[key]) + "</td></tr>";
        }).join("") +
      "</tbody></table></div>" +
      "<h3>Models</h3>" +
      "<p>Prices were read on 2026-11-11 from the provider pages named in the sheet. Gemini 4 Argon has a second tier that starts on 2026-12-01, and Gemini 3.8 Flash has one that starts on 2027-01-01. Claude Haiku 5.5 switches to the higher rate above 100,000 input tokens.</p>" +
      "<div class='table-wrap'><table><thead><tr><th>Model</th><th>Tiers</th><th>Notes</th></tr></thead><tbody>" + models + "</tbody></table></div>" +
      "<h3>VirusTotal scanner row</h3>" +
      "<p>" + escapeHtml(scanner.notes || "") + "</p>" +
      "<ul>" +
        "<li>id: " + escapeHtml(scanner.id) + "</li>" +
        "<li>usd_per_lookup: " + escapeHtml(scanner.usd_per_lookup) + "</li>" +
        "<li>uploads_content: " + escapeHtml(String(scanner.uploads_content)) + "</li>" +
        "<li>rate_limit: " + escapeHtml(scanner.rate_limit) + "</li>" +
        "<li>env_var: " + escapeHtml(scanner.env_var) + "</li>" +
      "</ul>" +
      "<p>The public API has no per-lookup fee. It is limited to 500 requests per day and 4 per minute, and the public terms forbid commercial use. Premium plans are subscriptions. If you have a contracted rate, put it in usd_per_lookup.</p>" +
      "<h3>Environment</h3>" +
      "<div class='table-wrap'><table><thead><tr><th>Variable</th><th>Role</th></tr></thead><tbody>" +
        DATA.env.map(function (item) {
          return "<tr><td class='mono'>" + escapeHtml(item.name) + "</td><td>" + escapeHtml(item.detail) + "</td></tr>";
        }).join("") +
      "</tbody></table></div>" +
      "<h3>pricing.yaml source</h3>" + codeBlock(DATA.pricingYaml)
    );
  }

  function securityPage() {
    return docsShell("security",
      "<p class='kicker'>README.md · malware.py · sandbox.py · webapp.py</p>" +
      "<h2>Security and privacy</h2>" +
      "<div class='callout'><strong>Local-first.</strong> Parsers, ClamAV, and YARA run here. Reports include content_uploaded: false. The --cloud flag selects the cloud column as the headline price. It does not call an LLM and it does not upload bytes.</div>" +
      "<h3>VirusTotal</h3>" +
      "<p>Lookups run only with --vt or the web checkbox, and only when VIRUSTOTAL_API_KEY is set. The request is a GET of the SHA-256. File bytes are never placed in the URL or the body. If VirusTotal has no report, the file is not uploaded to create one.</p>" +
      "<h3>What is never launched</h3>" +
      "<p>Native apps (Office, Acrobat, image viewers, shells) are never launched. Python is checked with ast.parse. Macros are not run. PDF JavaScript is not executed.</p>" +
      "<h3>Parser sandbox</h3>" +
      "<p>The parser sandbox is a child process with a timeout and a CPU rlimit. It is not a virtual machine. A bug in a parser could still crash that child; the parent kills it when the timeout fires.</p>" +
      "<h3>Caps</h3>" +
      "<p>Default caps: 25 MB per file, 500 files, 100 MB claimed uncompressed data in a ZIP, compression ratio over 100:1 on members larger than 1 MB, 8 MB per extracted XML part, 20 megapixels. Symlinks discovered while walking a directory are skipped. Encrypted PDFs and ZIP members are reported and not decrypted.</p>" +
      "<h3>Web UI</h3>" +
      "<p>The web UI has no authentication. Bind it to localhost unless you actually want other hosts to upload files to it. Uploads live in a temp directory and are deleted when the response finishes.</p>" +
      "<h3>Limits that are true</h3>" +
      "<ul>" +
        "<li>Signature scanners miss malware they have not seen. A clean result means these signatures did not match.</li>" +
        "<li>No behavioral detonation. New malware with no signature and none of the structural traits is reported clean.</li>" +
        "<li>There is no JavaScript or C parser beyond brace balance, and no unpacker for RAR or 7z.</li>" +
        "<li>Macro detection does not decompile VBA and does not decide whether a macro is malicious.</li>" +
        "<li>The cloud figure is an estimate, not an invoice.</li>" +
        "<li>The CPU estimate is not calibrated against your machine.</li>" +
      "</ul>"
    );
  }

  function licensePage() {
    return docsShell("license",
      "<p class='kicker'>LICENSE · pyproject.toml · tests · .github/workflows/test.yml</p>" +
      "<h2>License and testing</h2>" +
      "<p>File Doctor's own code is " + escapeHtml(DATA.license) + ". Copyright 2026 " + escapeHtml(DATA.author) + ".</p>" +
      codeBlock(DATA.licenseText) +
      "<h3>YARA rules</h3>" +
      "<p>" + escapeHtml(DATA.yaraReadme.split("\n").slice(1).join(" ").replace(/\s+/g, " ").trim()) + "</p>" +
      "<p>The bundled rule is MALW_Eicar.yar from Yara-Rules/rules, GPL-2.0, copied verbatim. ClamAV is the broad signature set after freshclam.</p>" +
      codeBlock("scripts/fetch-yara-rules.sh") +
      "<p>That clones the ruleset into third_party/yara-rules. File Doctor compiles each .yar it can and skips rules that need includes or externals it does not have.</p>" +
      codeBlock(DATA.fetchYara) +
      "<h3>Tests</h3>" +
      codeBlock("pytest -q") +
      "<p>" + escapeHtml(DATA.fixturesReadme.replace(/^#.*\n/, "").trim()) + "</p>" +
      "<p>The suite includes the EICAR test string, tests/fixtures/clean.txt, tests/fixtures/broken.json (line 4), and tests/fixtures/macro.docx. It also checks that a Python file and a shell script are not executed, that a ZIP bomb is not inflated, that PDF JavaScript is flagged, and that a VirusTotal request is a GET of the hash with an empty body.</p>" +
      "<p>Package dependencies from pyproject.toml:</p>" +
      codeBlock(DATA.dependencies.join("\n") + "\n# dev\n" + DATA.optionalDev.join("\n")) +
      "<h3>CI</h3>" +
      "<p>The existing test workflow installs YARA and runs pytest. It does not download the ClamAV database.</p>" +
      codeBlock(DATA.testWorkflow)
    );
  }

  function render() {
    if (!DATA) return;
    const route = currentRoute();
    let html = "";
    if (route === "/") html = homePage();
    else if (route === "/pipeline") html = pipelinePage();
    else if (route === "/docs") html = docsIndex();
    else if (route === "/docs/quick-start") html = quickStartPage();
    else if (route === "/docs/cli") html = cliPage();
    else if (route === "/docs/web") html = webPage();
    else if (route === "/docs/config") html = configPage();
    else if (route === "/docs/security") html = securityPage();
    else if (route === "/docs/license") html = licensePage();
    else html = "<section class='panel'><h1>Page not found</h1><p><a href='#/'>Back to overview</a></p></section>";
    app.innerHTML = html;
    markNav();
    topbar.classList.remove("open");
    navToggle.setAttribute("aria-expanded", "false");
    document.title = (route === "/" ? "File Doctor" : document.querySelector("h1, h2") ? document.querySelector("h1, h2").textContent + " · File Doctor" : "File Doctor");
  }

  function bind() {
    themeToggle.addEventListener("click", function () {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      setTheme(next);
    });
    navToggle.addEventListener("click", function () {
      const open = topbar.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    searchInput.addEventListener("input", function () { renderSearch(searchInput.value); });
    searchPanel.addEventListener("click", function () {
      searchPanel.hidden = true;
      searchInput.value = "";
    });
    document.addEventListener("click", function (event) {
      const stepBtn = event.target.closest("[data-step]");
      if (stepBtn) {
        pipelineStep = Number(stepBtn.getAttribute("data-step"));
        render();
        return;
      }
      const navBtn = event.target.closest("[data-step-nav]");
      if (navBtn) {
        const steps = pipelineSteps();
        if (navBtn.getAttribute("data-step-nav") === "next") pipelineStep = (pipelineStep + 1) % steps.length;
        else pipelineStep = (pipelineStep - 1 + steps.length) % steps.length;
        render();
      }
    });
    window.addEventListener("hashchange", render);
  }

  initTheme();
  bind();
  fetch("./data.json")
    .then(function (response) {
      if (!response.ok) throw new Error("Could not load ./data.json");
      return response.json();
    })
    .then(function (payload) {
      DATA = payload;
      footerMeta.textContent = "filedoctor " + DATA.version + " · compiled from repository files · " + DATA.pagesUrl;
      render();
    })
    .catch(function (error) {
      app.innerHTML = "<p class='boot'>" + escapeHtml(error.message) + "</p>";
    });
})();
