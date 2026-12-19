const form = document.querySelector("#scan-form");
const drop = document.querySelector("#drop");
const fileInput = document.querySelector("#file-input");
const dirInput = document.querySelector("#dir-input");
const go = document.querySelector("#go");
const statusEl = document.querySelector("#status");
const errorEl = document.querySelector("#error");
const estimateEl = document.querySelector("#estimate");
const estimateBody = document.querySelector("#estimate-body");
const estimateNote = document.querySelector("#estimate-note");
const resultsEl = document.querySelector("#results");
const cardsEl = document.querySelector("#cards");
const summaryEl = document.querySelector("#summary");
const modelSelect = document.querySelector("#model");
const enginesEl = document.querySelector("#engines");
const vtHelp = document.querySelector("#vt-help");

let queue = [];

function setStatus(text) {
  statusEl.textContent = text;
}

function showError(text) {
  errorEl.hidden = !text;
  errorEl.textContent = text || "";
}

function money(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "$" + value;
  if (number === 0) return "$0.00";
  if (number < 0.01) return "$" + number.toFixed(6);
  return "$" + number.toFixed(4);
}

function addFiles(fileList, relative) {
  for (const file of fileList) {
    const name = relative ? file.webkitRelativePath || file.name : file.name;
    queue.push({ file, name });
  }
  go.disabled = queue.length === 0;
  setStatus(queue.length ? `${queue.length} file${queue.length === 1 ? "" : "s"} ready.` : "Waiting for files.");
}

fileInput.addEventListener("change", () => {
  addFiles(fileInput.files, false);
  fileInput.value = "";
});
dirInput.addEventListener("change", () => {
  addFiles(dirInput.files, true);
  dirInput.value = "";
});

["dragenter", "dragover"].forEach((name) => {
  drop.addEventListener(name, (event) => {
    event.preventDefault();
    drop.classList.add("hot");
  });
});
["dragleave", "drop"].forEach((name) => {
  drop.addEventListener(name, (event) => {
    event.preventDefault();
    drop.classList.remove("hot");
  });
});

drop.addEventListener("drop", async (event) => {
  const items = event.dataTransfer.items;
  if (items && items.length && items[0].webkitGetAsEntry) {
    const collected = [];
    const walk = async (entry, prefix) => {
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ file, name: prefix + file.name });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const readBatch = async () => {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch.length) return;
          for (const child of batch) await walk(child, prefix + entry.name + "/");
          await readBatch();
        };
        await readBatch();
      }
    };
    const jobs = [];
    for (const item of items) {
      const entry = item.webkitGetAsEntry();
      if (entry) jobs.push(walk(entry, ""));
    }
    await Promise.all(jobs);
    queue.push(...collected);
    go.disabled = queue.length === 0;
    setStatus(`${queue.length} file${queue.length === 1 ? "" : "s"} ready.`);
    return;
  }
  addFiles(event.dataTransfer.files, false);
});

drop.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") fileInput.click();
});

function pill(verdict) {
  return `<span class="pill ${verdict}">${verdict}</span>`;
}

function issueList(items, kind) {
  if (!items || !items.length) return "";
  return items.map((issue) => {
    const where = [issue.line && `line ${issue.line}`, issue.column && `col ${issue.column}`, issue.offset != null && `offset ${issue.offset}`]
      .filter(Boolean)
      .join(", ");
    return `<p class="issue ${kind}">${where ? `<span class="hash">${where}</span> — ` : ""}${escapeHtml(issue.message)}</p>`;
  }).join("");
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

function renderEstimate(estimate) {
  estimateEl.hidden = false;
  const cloud = estimate.cloud;
  const selected = cloud.models.find((model) => model.selected) || cloud.models[0];
  estimateNote.textContent = estimate.selected_plan === "cloud"
    ? "Cloud plan highlighted. The scan below still ran locally. File contents were not uploaded."
    : "Local plan highlighted. The cloud column is a price, not a scan that ran.";
  const stats = `
    <div class="stat-row">
      <div class="stat"><b>${estimate.file_count}</b><span>files priced</span></div>
      <div class="stat"><b>${money(estimate.local.usd)}</b><span>local · ${estimate.local.cpu_seconds}s CPU</span></div>
      <div class="stat"><b>${money(selected.usd)}</b><span>${escapeHtml(selected.id)} tokens</span></div>
      <div class="stat"><b>${cloud.input_tokens.toLocaleString()} / ${cloud.output_tokens.toLocaleString()}</b><span>input / output tokens</span></div>
    </div>`;
  const rows = cloud.models.map((model) => `
    <tr class="${model.selected ? "selected" : ""}">
      <td>${escapeHtml(model.provider)}<br><strong>${escapeHtml(model.id)}</strong></td>
      <td class="num">${model.input_tokens.toLocaleString()} / ${model.output_tokens.toLocaleString()}</td>
      <td class="num">$${model.input_usd_per_million} / $${model.output_usd_per_million}</td>
      <td class="num">${money(model.usd)}</td>
      <td class="source"><a href="${escapeHtml(model.source_url)}">${escapeHtml(model.source_url)}</a><br>${escapeHtml(model.source_date)}</td>
    </tr>`).join("");
  const scanners = (cloud.scanners || []).map((scanner) => `
    <p class="source"><strong>${escapeHtml(scanner.id)}</strong> · ${scanner.lookups} lookups × $${scanner.usd_per_lookup} = ${money(scanner.usd)}.
    Uploads content: ${scanner.uploads_content ? "yes" : "no"}. ${scanner.queried ? "Queried this run." : "Not queried this run."}
    <a href="${escapeHtml(scanner.source_url)}">${escapeHtml(scanner.source_date)}</a></p>`).join("");
  estimateBody.innerHTML = `${stats}
    <div class="table-wrap"><table>
      <thead><tr><th>Model</th><th>Tokens in / out</th><th>USD per 1M in / out</th><th>Estimate</th><th>Source</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>
    ${scanners}
    <p class="source">${escapeHtml(estimate.assumptions)}</p>`;
}

function renderFile(file) {
  const card = document.createElement("article");
  card.className = "card";
  const verdict = file.malware.verdict;
  const magic = file.magic;
  const debug = file.debug || { errors: [], warnings: [], details: {} };
  const traits = (file.traits || []).map((trait) => `
    <div class="trait ${trait.severity}">
      <strong>${escapeHtml(trait.title)}</strong>
      <p>${escapeHtml(trait.detail)}${trait.offset != null ? ` Offset ${trait.offset}.` : ""}</p>
    </div>`).join("");
  const clam = file.malware.clamav;
  const yara = file.malware.yara;
  const vt = file.malware.virustotal;
  const clamText = !clam.available ? `Unavailable. ${clam.error || ""}` : clam.infected ? `Detected ${clam.signature}` : "No signature";
  const yaraText = (yara.matches || []).length
    ? (yara.matches || []).map((match) => match.rule).join(", ")
    : `No matches (${yara.rules_loaded || 0} rules)`;
  const vtText = !vt.queried ? (vt.reason || "Not queried") : vt.error ? vt.error : vt.found === false ? vt.reason : `malicious ${vt.malicious}, suspicious ${vt.suspicious}`;
  const typeLine = magic
    ? `${magic.description} · ${magic.basis}${magic.signature ? ` · signature ${magic.signature}` : ""} · extension ${magic.extension || "(none)"} ${magic.extension_matches ? "matches" : "does not match"}`
    : "Not opened.";
  card.innerHTML = `
    <div class="card-top">
      <h3>${escapeHtml(file.path)}</h3>
      ${pill(verdict)}
    </div>
    <p class="meta">${escapeHtml(typeLine)}</p>
    ${file.sha256 ? `<p class="hash">${file.sha256}</p>` : ""}
    <h3>Debug</h3>
    <p class="meta">${escapeHtml(debug.format || "unknown")} · ${debug.ok ? "parsed" : "needs a look"}</p>
    ${issueList(debug.errors, "error")}
    ${issueList(debug.warnings, "warn")}
    ${traits ? `<h3>Risky traits</h3>${traits}` : `<p class="meta">No risky traits.</p>`}
    <div class="engines">
      <div class="engine"><b>ClamAV</b>${escapeHtml(clamText)}</div>
      <div class="engine"><b>YARA</b>${escapeHtml(yaraText)}</div>
      <div class="engine"><b>VirusTotal</b>${escapeHtml(vtText)}</div>
    </div>
    <p class="source">${file.cost && file.cost.basis !== "skipped" ? `${file.cost.input_tokens} input tokens, ${file.cost.output_tokens} output tokens (${file.cost.basis}). ${file.cost.selected_model} ${money(file.cost.selected_usd)}.` : ""}</p>`;
  cardsEl.appendChild(card);
}

function renderSummary(summary) {
  summaryEl.textContent = `${summary.files} files · ${summary.malicious} malicious · ${summary.suspicious} suspicious · ${summary.clean} clean · ${summary.parse_failures} parse errors`;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!queue.length) return;
  showError("");
  estimateEl.hidden = true;
  resultsEl.hidden = true;
  cardsEl.innerHTML = "";
  go.disabled = true;
  setStatus("Reading headers and pricing the scan…");
  const body = new FormData();
  for (const item of queue) body.append("files", item.file, item.name);
  body.append("cloud", document.querySelector("#cloud").checked ? "true" : "false");
  body.append("vt", document.querySelector("#vt").checked ? "true" : "false");
  body.append("model", modelSelect.value);
  try {
    const response = await fetch("/api/scan/stream", { method: "POST", body });
    if (!response.ok) {
      let message = `The scanner returned ${response.status}.`;
      try {
        const payload = await response.json();
        if (payload.error) message = payload.error;
      } catch (_) { /* keep the status */ }
      throw new Error(message);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let seen = 0;
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });
      let split;
      while ((split = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, split).trim();
        buffer = buffer.slice(split + 1);
        if (!line) continue;
        const payload = JSON.parse(line);
        if (payload.event === "estimate") {
          renderEstimate(payload.estimate);
          resultsEl.hidden = false;
          setStatus("Estimate is up. Scanning file contents locally…");
        } else if (payload.event === "file") {
          seen += 1;
          renderFile(payload.file);
          setStatus(`Scanned ${seen} file${seen === 1 ? "" : "s"}…`);
        } else if (payload.event === "done") {
          renderSummary(payload.summary);
          setStatus("Scan finished. File contents were not uploaded.");
        } else if (payload.event === "error") {
          throw new Error(payload.message);
        }
      }
    }
  } catch (error) {
    showError(error.message || "The scan failed.");
    setStatus("Scan stopped.");
  } finally {
    go.disabled = queue.length === 0;
  }
});

async function loadMeta() {
  try {
    const [health, prices] = await Promise.all([fetch("/api/health"), fetch("/api/pricing")]);
    const healthJson = await health.json();
    const priceJson = await prices.json();
    for (const model of priceJson.models) {
      const option = document.createElement("option");
      option.value = model.id;
      option.textContent = `${model.id} · ${model.provider}`;
      if (model.id === priceJson.default_model) option.selected = true;
      modelSelect.appendChild(option);
    }
    const clam = healthJson.clamav.available ? healthJson.clamav.engine : "not available";
    const rules = healthJson.yara.rules_loaded;
    enginesEl.textContent = `ClamAV: ${clam}. YARA rules loaded: ${rules}. VirusTotal key: ${healthJson.virustotal_configured ? "set" : "not set"}. Upload of file contents: off.`;
    if (!healthJson.virustotal_configured) {
      vtHelp.textContent = "No VIRUSTOTAL_API_KEY in the server environment. A lookup will be skipped until you set one. Only the hash would be sent.";
    }
  } catch (error) {
    enginesEl.textContent = "Could not reach the local scanner API.";
  }
}

loadMeta();
