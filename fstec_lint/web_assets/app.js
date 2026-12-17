"use strict";

const $ = id => document.getElementById(id);
const el = (tag, value, className) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = String(value);
  if (className) node.className = className;
  return node;
};
const storage = {
  read(key) { try { return sessionStorage.getItem(key); } catch { return null; } },
  write(key, value) { try { sessionStorage.setItem(key, value); } catch { /* необязательно */ } }
};
const labels = {critical: "Критическая", high: "Высокая", medium: "Средняя", low: "Низкая"};
const plural = {critical: "Критические", high: "Высокие", medium: "Средние", low: "Низкие"};
const targets = {
  compose: "Docker Compose", dockerfile: "Dockerfile", postgresql_conf: "PostgreSQL",
  pg_hba: "PostgreSQL HBA", sshd_config: "OpenSSH", systemd_unit: "systemd",
  dotenv: "dotenv", login_defs: "login.defs", pwquality: "pwquality",
  rsyslog: "rsyslog", nginx: "nginx", useradd_defaults: "useradd", postfix_main: "Postfix"
};
const reasons = {
  incomplete_scan: "Не удалось полностью проверить файл",
  compose_merge_unresolved: "Порядок наложения Compose-файлов не задан"
};
const filename = {
  html: "report.html", docx: "report.docx", text: "report.txt",
  "json-context": "report-context.json", json: "report.json",
  sarif: "report.sarif", passport: "passports.txt"
};
const PAGE = 20;
let key = storage.read("fstec-key");
let run = null;
let catalogue = [];
let byFile = new Map();
let rows = [];
let severity = "";
let page = 0;
let running = false;
let initialized = false;
const source = /^#key=([A-Za-z0-9_-]{43})$/.exec(location.hash);
if (source) {
  key = source[1];
  storage.write("fstec-key", key);
  history.replaceState(null, "", "/");
}

const systemTheme = matchMedia("(prefers-color-scheme: dark)");
function applyTheme() {
  const chosen = $("theme").value;
  document.documentElement.dataset.theme = chosen === "auto" ? (systemTheme.matches ? "dark" : "light") : chosen;
}
const savedTheme = storage.read("fstec-theme");
if (["light", "dark", "auto"].includes(savedTheme)) $("theme").value = savedTheme;
applyTheme();
systemTheme.addEventListener("change", applyTheme);
$("theme").addEventListener("change", () => {
  storage.write("fstec-theme", $("theme").value);
  applyTheme();
});

function error(id, message = "") {
  const node = $(id);
  node.textContent = message;
  node.hidden = !message;
}

async function call(route, data = {}) {
  let response;
  try {
    response = await fetch("/api/" + route, {
      method: "POST", cache: "no-store", credentials: "omit",
      headers: {"Content-Type": "application/json", "X-Fstec-Key": key || ""},
      body: JSON.stringify(data)
    });
  } catch {
    throw new Error("Локальный сервер недоступен. Проверьте, работает ли fstec-lint web.");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.message || "Не удалось выполнить действие.");
  }
  return response;
}

function route() {
  const hash = location.hash.slice(1);
  const finding = /^finding-([a-f0-9]{16})-([0-9]+)$/.exec(hash);
  const rule = /^rule-([A-Z][0-9]+)$/.exec(hash);
  if (hash === "main") return;
  const tab = finding ? "results" : rule ? "rules" : ["setup", "results", "rules"].includes(hash) ? hash : "setup";
  for (const id of ["setup", "results", "rules"]) {
    $(id).hidden = id !== tab;
    const link = document.querySelector('[data-tab="' + id + '"]');
    if (id === tab) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (finding && initialized) {
    const available = run && run.id === finding[1] && rows[Number(finding[2]) - 1];
    $("expired-finding").hidden = !!available;
    if (available) reveal(Number(finding[2]));
  } else {
    $("expired-finding").hidden = true;
  }
  if (rule && initialized && catalogue.length) {
    $("rule-search").value = "";
    $("rule-target").value = "";
    renderRules();
    revealEntry("rule-" + rule[1]);
  }
}
window.addEventListener("hashchange", route);

function revealEntry(id) {
  const entry = $(id);
  if (!entry) return;
  entry.open = true;
  entry.scrollIntoView({block: "start"});
  entry.querySelector("summary").focus({preventScroll: true});
}

function appendFields(container, fields) {
  const list = el("dl");
  for (const [label, value] of fields) {
    if (value === undefined || value === null || value === "") continue;
    list.append(el("dt", label), el("dd", value));
  }
  container.append(list);
}

function detail(id, item, location, fields) {
  const node = el("details", undefined, "entry");
  node.id = id;
  const title = el("span", item.title, "entry-title");
  title.append(el("span", item.rule_id || item.id, "entry-id"));
  const summary = el("summary");
  summary.append(title, el("span", labels[item.severity] || "", "badge " + (labels[item.severity] ? item.severity : "")));
  if (location) summary.append(el("span", location, "entry-place"));
  const content = el("div", undefined, "entry-content");
  appendFields(content, fields);
  node.append(summary, content);
  return [node, content];
}

function link(href, label) {
  const node = el("a", label);
  node.href = href;
  return node;
}

function place(file, line) { return line ? file + ":" + line : file; }

function buildResult(result) {
  run = result;
  $("empty-result").hidden = Boolean(run);
  for (const id of ["export-form", "result-body"]) $(id).hidden = !run;
  const notes = Array.isArray(run?.evidence_notes) ? run.evidence_notes : [];
  $("evidence").hidden = !notes.length;
  $("evidence-list").replaceChildren(...notes.map(note => el("li", note)));
  if (!run) return;
  $("result-name").textContent = run.name;
  $("file-total").textContent = run.files_checked;
  $("finding-total").textContent = run.findings.length;
  $("suppression").textContent = run.suppressed ? "Исключено комментариями: " + run.suppressed : "";
  const status = $("completeness");
  status.classList.toggle("warn", run.partial || !run.files_checked);
  status.textContent = run.partial ? "Проверка неполная" : !run.files_checked ? "Нет файлов для проверки" :
    run.findings.length ? "Проверка завершена" : "Проверка завершена · находок нет";
  $("limitation").textContent = run.limitations;
  const counts = {critical: 0, high: 0, medium: 0, low: 0};
  byFile = new Map();
  rows = run.findings.map((finding, index) => {
    counts[finding.severity]++;
    byFile.set(finding.file, (byFile.get(finding.file) || 0) + 1);
    return {finding, id: index + 1, text: [finding.title, finding.rule_id, finding.file, finding.detail,
      finding.location, finding.measure, finding.remediation].join(" ").toLocaleLowerCase("ru")};
  });
  const options = [new Option("Все файлы", "")];
  for (const name of [...byFile.keys()].sort((a,b) => a.localeCompare(b, "ru"))) {
    options.push(new Option(name + " (" + byFile.get(name) + ")", name));
  }
  const fileOptions = document.createDocumentFragment();
  for (const option of options) fileOptions.append(option);
  $("filter-file").replaceChildren(fileOptions);
  const cards = Object.keys(plural).map(level => {
    const button = el("button", undefined, "metric " + level);
    button.type = "button";
    button.dataset.level = level;
    button.disabled = !counts[level];
    button.append(el("strong", counts[level]), el("span", plural[level]));
    button.addEventListener("click", () => {
      severity = severity === level ? "" : level;
      page = 0;
      renderFindings();
    });
    return button;
  });
  $("severity-cards").replaceChildren(...cards);
  $("diagnostics").hidden = !run.errors.length;
  $("diagnostics").open = false;
  $("diagnostic-title").textContent = "Ошибки и пропуски (" + run.errors.length + ")";
  $("diagnostic-list").replaceChildren(...run.errors.slice(0, 150).map(item =>
    el("li", [item.file, reasons[item.reason] || item.message, item.rule_id].filter(Boolean).join(" · "))));
  if (run.errors.length > 150) {
    $("diagnostic-list").append(el("li", "Полный список доступен в отчёте JSON с контекстом."));
  }
  resetFilters();
}

function filtered() {
  const needle = $("search").value.toLocaleLowerCase("ru").trim();
  const file = $("filter-file").value;
  return rows.filter(({finding, text}) =>
    (!severity || finding.severity === severity) && (!file || finding.file === file) && (!needle || text.includes(needle)));
}

function renderFindings() {
  for (const card of $("severity-cards").children) card.setAttribute("aria-pressed", String(card.dataset.level === severity));
  const selected = filtered();
  const pages = Math.max(1, Math.ceil(selected.length / PAGE));
  page = Math.max(0, Math.min(page, pages - 1));
  $("list-count").textContent = selected.length + " из " + rows.length;
  const entries = selected.slice(page * PAGE, (page + 1) * PAGE).map(({id, finding: f}) => {
    const [node, body] = detail(findingAnchor(id), f, place(f.file, f.line), [
      ["Где", f.location], ["Что найдено", f.detail], ["Как исправить", f.remediation],
      ["Меры ФСТЭК", [f.measure, f.measure_title, f.submeasure, f.pdn_measure].filter(Boolean).join(" · ")],
      ["Основание", f.orders]
    ]);
    body.append(link("#rule-" + f.rule_id, "Открыть правило"), link("#" + findingAnchor(id), "Ссылка на находку"));
    return node;
  });
  if (!entries.length) {
    const note = rows.length ? "Ничего не подходит под фильтры." : run?.partial ?
      "В обработанных данных находок нет. Смотрите ошибки и пропуски." :
      "В проверенных данных находок нет.";
    entries.push(el("p", note, "list-empty"));
  }
  $("finding-list").replaceChildren(...entries);
  $("pager").hidden = pages < 2;
  $("page-label").textContent = (page + 1) + " / " + pages;
  $("previous").disabled = page <= 0;
  $("next").disabled = page >= pages - 1;
}

function findingAnchor(id) { return "finding-" + run.id + "-" + id; }

function reveal(id) {
  if (!Number.isSafeInteger(id) || !rows[id - 1]) return;
  const index = filtered().findIndex(item => item.id === id);
  if (index === -1) resetFilters();
  page = Math.floor((index < 0 ? id - 1 : index) / PAGE);
  renderFindings();
  revealEntry(findingAnchor(id));
}

function resetFilters() {
  page = 0;
  severity = "";
  $("search").value = "";
  $("filter-file").value = "";
  renderFindings();
}

$("reset-filter").addEventListener("click", resetFilters);
$("search").addEventListener("input", () => { page = 0; renderFindings(); });
$("filter-file").addEventListener("change", () => { page = 0; renderFindings(); });
$("next").addEventListener("click", () => { page++; renderFindings(); });
$("previous").addEventListener("click", () => { page--; renderFindings(); });

function renderRules() {
  const query = $("rule-search").value.toLocaleLowerCase("ru").trim();
  const target = $("rule-target").value;
  const result = catalogue.filter(item => (!target || item.target === target) &&
    (!query || [item.id, item.title, item.description, item.measure, targets[item.target]].join(" ").toLocaleLowerCase("ru").includes(query)));
  $("rule-count").textContent = result.length + " из " + catalogue.length + " правил";
  const entries = result.map(r => detail("rule-" + r.id, r, targets[r.target] || r.target, [
    ["Проверка", r.description], ["Как исправить", r.remediation],
    ["Меры ФСТЭК", [r.measure, r.measure_title, r.submeasure, r.pdn_measure].filter(Boolean).join(" · ")],
    ["Основание", r.orders]
  ])[0]);
  if (!entries.length) entries.push(el("p", "Нет правил по этим условиям.", "list-empty"));
  $("rule-list").replaceChildren(...entries);
}

$("rule-search").addEventListener("input", renderRules);
$("rule-target").addEventListener("change", renderRules);

$("scan-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (running || !initialized) return;
  running = true;
  $("submit").disabled = true;
  $("scan-status").textContent = "Выполняется проверка…";
  error("scan-error");
  const query = {};
  for (const id of ["path", "select", "ignore", "exclude", "compose", "uz", "gis"]) query[id] = $(id).value;
  for (const id of ["strict", "production", "inline"]) query[id] = $(id).checked;
  try {
    const response = await call("scan", query);
    buildResult(await response.json());
    location.hash = "results";
    route();
    $("results-title").focus();
  } catch (err) {
    error("scan-error", err.message);
  } finally {
    running = false;
    $("submit").disabled = false;
    $("scan-status").textContent = "";
  }
});

$("export-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!run) return;
  error("export-error");
  $("export-button").disabled = true;
  const format = $("format").value;
  try {
    const response = await call("export", {format, id: run.id});
    const object = URL.createObjectURL(await response.blob());
    const download = link(object, "");
    download.download = filename[format];
    document.body.append(download);
    download.click();
    download.remove();
    setTimeout(() => URL.revokeObjectURL(object), 30000);
  } catch (err) {
    error("export-error", err.message);
  } finally {
    $("export-button").disabled = false;
  }
});

async function start() {
  route();
  if (!key) {
    error("session-error", "Откройте полную ссылку, которую показывает команда fstec-lint web.");
    return;
  }
  try {
    const [stateResponse, ruleResponse] = await Promise.all([call("state"), call("rules")]);
    const [state, catalog] = await Promise.all([stateResponse.json(), ruleResponse.json()]);
    $("version").textContent = state.version;
    catalogue = catalog.rules;
    const types = new Set(catalogue.map(item => item.target));
    for (const target of [...types].sort((a,b) => (targets[a] || a).localeCompare(targets[b] || b, "ru"))) {
      $("rule-target").append(new Option(targets[target] || target, target));
    }
    renderRules();
    buildResult(state.run);
    initialized = true;
    $("submit").disabled = false;
    route();
  } catch (err) {
    error("session-error", err.message);
  }
}
start();
