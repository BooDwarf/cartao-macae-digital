import {
  assertWebCryptoAvailable,
  canonicalTapMessage,
  generateChallengeNonce,
  generateDeviceKeyPair,
  generateIdempotencyKey,
  generateValidCpf,
  signTapChallenge,
  verifyLeaseCertificateOffline,
  verifyTapChallenge,
} from "./crypto.js";
import {
  createDefaultState,
  enqueueOfflineValidation,
  getDeviceKey,
  getOfflineQueue,
  loadState,
  removeOfflineQueueItems,
  resetSimulatorStorage,
  saveDeviceKey,
  saveState,
} from "./storage.js";

const ANTI_PASSBACK_WINDOW_MS = 15 * 60 * 1000;
const DRIVER_RELEASE_TIMEOUT_SECONDS = 60;

let state = loadState();
let pendingValidation = null;
let countdownTimerId = null;
let techLogEntries = [];
let activeTab = "simulator";

// ---------------------------------------------------------------------------
// DOM Helpers & Formatting
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatShortDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
}

function formatDateOnly(iso) {
  if (!iso) return "—";
  const parts = String(iso).slice(0, 10).split("-");
  if (parts.length !== 3) return iso;
  return `${parts[2]}/${parts[1]}/${parts[0]}`;
}

function formatBRL(value) {
  const num = Number(value ?? 0);
  if (Number.isNaN(num)) return "R$ 0,00";
  return num.toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
}

function daysAgoIso(days) {
  const d = new Date();
  d.setDate(d.getDate() - days);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function updatePhoneClock() {
  const el = $("phone-clock");
  if (!el) return;
  const now = new Date();
  el.textContent = now.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
}

function toastIconSvg(type) {
  const common =
    'class="h-4 w-4 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"';
  if (type === "success") {
    return `<svg ${common}><circle cx="12" cy="12" r="10"/><polyline points="9 12 11.5 14.5 16 9.5"/></svg>`;
  }
  if (type === "error") {
    return `<svg ${common}><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`;
  }
  if (type === "warning") {
    return `<svg ${common}><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
  }
  return `<svg ${common}><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;
}

function showToast(message, type = "info") {
  const container = $("toast-container");
  const styles = {
    success: "border-emerald-200 bg-white text-slate-800 [&>svg]:text-emerald-600",
    error: "border-red-200 bg-white text-slate-800 [&>svg]:text-red-600",
    warning: "border-amber-200 bg-white text-slate-800 [&>svg]:text-amber-600",
    info: "border-slate-200 bg-white text-slate-800 [&>svg]:text-blue-700",
  };

  const el = document.createElement("div");
  el.className = `toast-item flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs font-medium shadow-md ${
    styles[type] || styles.info
  }`;
  el.innerHTML = `${toastIconSvg(type)}<span class="flex-1 leading-relaxed">${escapeHtml(
    message
  )}</span>`;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

function renderTechLogs() {
  const targets = [$("validator-tech-log"), $("audit-tech-log")].filter(Boolean);
  const colorMap = {
    info: "text-slate-300",
    ok: "text-emerald-400",
    warn: "text-amber-300",
    error: "text-red-400",
    crypto: "text-sky-300",
  };

  const html =
    techLogEntries.length === 0
      ? '<p class="text-slate-500">Aguardando eventos do terminal Prodata.</p>'
      : techLogEntries
          .map(
            (entry) =>
              `<div class="${colorMap[entry.level] || "text-slate-300"} leading-relaxed">[${escapeHtml(
                entry.time
              )}] ${escapeHtml(entry.message)}</div>`
          )
          .join("");

  for (const el of targets) {
    el.innerHTML = html;
  }
}

function appendValidatorLog(message, level = "info") {
  const time = new Date().toLocaleTimeString("pt-BR");
  techLogEntries.unshift({ time, message, level });
  if (techLogEntries.length > 80) techLogEntries.pop();
  renderTechLogs();
}

function persist() {
  saveState(state);
}

// ---------------------------------------------------------------------------
// Tab Navigation & Collapsible Tech Drawer
// ---------------------------------------------------------------------------

function switchTab(tabName) {
  activeTab = tabName;
  const tabs = ["simulator", "admin", "audit"];
  for (const name of tabs) {
    const btn = $(`tab-btn-${name}`);
    const panel = $(`tab-panel-${name}`);
    const isCurrent = name === tabName;
    if (btn) btn.setAttribute("aria-selected", String(isCurrent));
    if (panel) panel.classList.toggle("hidden", !isCurrent);
  }

  if (tabName === "admin") {
    refreshReactivationQueue();
  } else if (tabName === "audit") {
    if (!state.passengerAirplaneMode) {
      refreshResidentHistory();
    }
    refreshAuditLogs();
  }
}

function setTechDrawerOpen(open) {
  const content = $("tech-drawer-content");
  const btn = $("btn-toggle-tech-drawer");
  const chevron = $("tech-drawer-chevron");
  if (!content || !btn) return;
  content.classList.toggle("hidden", !open);
  btn.setAttribute("aria-expanded", String(open));
  if (chevron) chevron.classList.toggle("is-open", open);
}

// ---------------------------------------------------------------------------
// HTTP Client (Respects Passenger Airplane Mode & Validator Offline 4G)
// ---------------------------------------------------------------------------

async function apiFetch(path, { method = "GET", headers = {}, body = null, panel = "admin" } = {}) {
  if (panel === "passenger" && state.passengerAirplaneMode) {
    throw new Error("Modo Avião ativo no dispositivo do passageiro: chamadas HTTP bloqueadas.");
  }
  if (panel === "validator" && !state.validatorOnline) {
    throw new Error("Ônibus sem sinal 4G: religue o sinal 4G para comunicar com o servidor.");
  }

  const reqHeaders = { ...headers };
  let reqBody = undefined;
  if (body !== null && body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    reqBody = JSON.stringify(body);
  }

  const response = await fetch(path, {
    method,
    headers: reqHeaders,
    body: reqBody,
  });

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }

  return { ok: response.ok, status: response.status, data };
}

function extractApiError(data, fallback = "Erro inesperado na API.") {
  if (!data) return fallback;
  if (typeof data.display_message === "string") return data.display_message;
  if (typeof data.detail === "string") {
    return data.code ? `${data.code}: ${data.detail}` : data.detail;
  }
  if (Array.isArray(data.detail)) {
    return data.detail.map((item) => item.msg || JSON.stringify(item)).join("; ");
  }
  if (typeof data.detail === "object") {
    return JSON.stringify(data.detail);
  }
  return fallback;
}

// ---------------------------------------------------------------------------
// State Lookups & Auth
// ---------------------------------------------------------------------------

function getSelectedResident() {
  if (!state.selectedResidentId) return null;
  return state.residents.find((r) => r.id === state.selectedResidentId) || null;
}

function getLatestDigitalCard(resident) {
  if (!resident || !resident.digitalCards || resident.digitalCards.length === 0) return null;
  const active = resident.digitalCards.find((c) => c.status === "ACTIVE");
  return active || resident.digitalCards[resident.digitalCards.length - 1];
}

function getLatestPhysicalCard(resident) {
  if (!resident || !resident.physicalCards || resident.physicalCards.length === 0) return null;
  const active = resident.physicalCards.find((c) => c.status === "ACTIVE");
  return active || resident.physicalCards[resident.physicalCards.length - 1];
}

async function ensureRoleToken(role, options = {}) {
  if (role === "ADMIN" && state.auth.adminToken) return state.auth.adminToken;
  if (role === "OPERATOR" && state.auth.operatorToken) return state.auth.operatorToken;
  if (role === "RESIDENT" && options.residentId && state.auth.residentTokens[options.residentId]) {
    return state.auth.residentTokens[options.residentId];
  }

  const payload = { role };
  if (role === "ADMIN") {
    payload.identifier = "admin.sit.macae";
    payload.full_name = "Administrador SIT Macae";
  } else if (role === "OPERATOR") {
    payload.identifier = "operador.casa.cartao";
    payload.full_name = "Operador Casa do Cartao";
  } else if (role === "RESIDENT") {
    payload.identifier = options.residentId;
    payload.resident_id = options.residentId;
    payload.full_name = options.fullName || "Morador Macae";
  }

  const res = await apiFetch("/auth/login", {
    method: "POST",
    body: payload,
    panel: options.panel || "admin",
  });
  if (!res.ok) {
    throw new Error(extractApiError(res.data, `Falha ao autenticar como ${role}.`));
  }

  const token = res.data.access_token;
  if (role === "ADMIN") state.auth.adminToken = token;
  if (role === "OPERATOR") state.auth.operatorToken = token;
  if (role === "RESIDENT" && options.residentId) {
    state.auth.residentTokens[options.residentId] = token;
  }
  persist();
  return token;
}

// ---------------------------------------------------------------------------
// Prodata SVG LEDs, NFC Pulse, LCD & Driver Bar
// ---------------------------------------------------------------------------

function triggerNfcPulse() {
  const wrap = $("prodata-device-wrap");
  if (!wrap) return;
  wrap.classList.remove("is-tapping");
  void wrap.offsetWidth;
  wrap.classList.add("is-tapping");
  setTimeout(() => wrap.classList.remove("is-tapping"), 1800);
}

function setValidatorLeds(variant) {
  const green = $("led-green");
  const amber = $("led-amber");
  const red = $("led-red");
  if (!green || !amber || !red) return;

  const off = "#1E293B";
  green.setAttribute("fill", off);
  amber.setAttribute("fill", off);
  red.setAttribute("fill", off);

  if (variant === "approved") {
    green.setAttribute("fill", "#22C55E");
  } else if (variant === "awaiting") {
    amber.setAttribute("fill", "#FACC15");
  } else if (variant === "denied") {
    red.setAttribute("fill", "#EF4444");
  } else if (variant === "idle") {
    if (state.validatorOnline) {
      green.setAttribute("fill", "#15803D");
    } else {
      amber.setAttribute("fill", "#B45309");
    }
  }
}

function clearDriverCountdown() {
  if (countdownTimerId) {
    clearInterval(countdownTimerId);
    countdownTimerId = null;
  }
}

function setLcdDisplay({
  variant = "idle",
  main = "APROXIME O CARTÃO",
  sub = "Pronto para leitura",
  footerRight = "IDLE",
  countdown = "",
}) {
  const lcd = $("prodata-lcd");
  lcd.classList.remove("lcd-idle", "lcd-awaiting", "lcd-approved", "lcd-denied", "lcd-cancelled");
  lcd.classList.add(`lcd-${variant}`);
  setValidatorLeds(variant);

  const lineCode = state.selectedBusLineCode || "T11";
  $("lcd-header-line").textContent = `${lineCode} • R$ 1,00`;
  $("lcd-main-message").textContent = main;
  $("lcd-sub-message").textContent = sub;
  $("lcd-footer-left").textContent = state.validatorOnline ? "4G ONLINE" : "MODO OFFLINE";
  $("lcd-footer-right").textContent = footerRight;
  $("lcd-countdown").textContent = countdown;
}

function renderDriverBar() {
  const bar = $("driver-bar");
  const confirmBtn = $("btn-driver-confirm");
  const cancelBtn = $("btn-driver-cancel");
  const timerPill = $("driver-timer-pill");
  const progressWrap = $("driver-progress-wrap");
  const active = Boolean(pendingValidation);

  bar.classList.toggle("is-active", active);
  confirmBtn.disabled = !active;
  cancelBtn.disabled = !active;
  timerPill.classList.toggle("hidden", !active);
  progressWrap.classList.toggle("hidden", !active);

  if (!active) {
    $("driver-pending-badge").textContent = "Aguardando aproximação de cartão.";
  } else {
    const modeLabel = pendingValidation.mode === "OFFLINE" ? "Modo offline" : "Embarque online";
    $("driver-pending-badge").textContent = `${
      pendingValidation.residentName || "Passageiro"
    } • ${modeLabel} • Receber R$ 1,00`;
  }
}

function startDriverCountdown(expiresInSeconds) {
  clearDriverCountdown();
  const totalSeconds = Math.max(1, expiresInSeconds);
  const expiresAt = Date.now() + totalSeconds * 1000;
  if (pendingValidation) {
    pendingValidation.expiresAtMs = expiresAt;
  }

  const tick = () => {
    if (!pendingValidation) {
      clearDriverCountdown();
      return;
    }
    const remaining = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
    const pct = Math.max(0, Math.min(100, (remaining / DRIVER_RELEASE_TIMEOUT_SECONDS) * 100));

    $("lcd-countdown").textContent = `${remaining}s`;
    $("driver-timer-pill").textContent = `${remaining}s`;
    $("driver-progress-bar").style.width = `${pct}%`;

    if (remaining <= 0) {
      clearDriverCountdown();
      $("lcd-countdown").textContent = "EXP";
      $("driver-timer-pill").textContent = "Expirado";
      if (pendingValidation.mode === "OFFLINE") {
        setLcdDisplay({
          variant: "denied",
          main: "TEMPO EXPIRADO",
          sub: "60s sem confirmação do motorista",
          footerRight: "EXPIRED",
        });
        pendingValidation = null;
        renderDriverBar();
      } else {
        $("driver-pending-badge").textContent =
          "Janela de 60s encerrada (confirmar retornará VALIDATION_EXPIRED).";
      }
    }
  };

  tick();
  countdownTimerId = setInterval(tick, 1000);
}

// ---------------------------------------------------------------------------
// 1-Click Demo Initialization (Lines + Validator + Hotlist + Ready Resident)
// ---------------------------------------------------------------------------

function applyHotlistData(hotlistData) {
  state.validatorCache.municipalPublicKeyPem = hotlistData.municipal_public_key_pem;
  state.validatorCache.hotlistCardIds = hotlistData.card_public_ids || [];
  state.validatorCache.hotlistEntries = hotlistData.entries || [];
  state.validatorCache.lastHotlistSyncAt = hotlistData.synced_at || new Date().toISOString();
  persist();
}

async function createInitialReadyResident(operatorToken) {
  const operatorHeaders = { Authorization: `Bearer ${operatorToken}` };
  const cpf = generateValidCpf(true);
  const fullName = "Maria Clara Silva";
  const proofDate = daysAgoIso(12);

  const reg = await apiFetch("/residents", {
    method: "POST",
    body: { cpf, full_name: fullName, residence_proof_issued_at: proofDate },
  });
  if (!reg.ok) throw new Error(extractApiError(reg.data, "Erro ao cadastrar morador inicial."));

  const app = await apiFetch(`/residents/${reg.data.id}/approve`, {
    method: "PATCH",
    headers: operatorHeaders,
    body: { notes: "Cadastro inicial aprovado na demonstração." },
  });
  if (!app.ok) throw new Error(extractApiError(app.data, "Erro ao aprovar morador inicial."));

  const phys = await apiFetch("/cards/physical", {
    method: "POST",
    headers: operatorHeaders,
    body: { resident_id: app.data.id },
  });
  if (!phys.ok) throw new Error(extractApiError(phys.data, "Erro ao emitir cartão físico inicial."));

  const record = {
    ...app.data,
    physicalCards: [phys.data],
    digitalCards: [],
  };
  state.residents.unshift(record);
  state.selectedResidentId = record.id;
  persist();

  if (!state.passengerAirplaneMode) {
    await provisionDigitalCardForSelectedResident({ silent: true });
  }
}

async function runQuickDemoSetup() {
  const btn = $("btn-quick-setup");
  btn.disabled = true;
  const originalHtml = btn.innerHTML;
  btn.innerHTML = "<span>Inicializando...</span>";

  try {
    state.auth.adminToken = null;
    state.auth.operatorToken = null;
    const adminToken = await ensureRoleToken("ADMIN");
    const operatorToken = await ensureRoleToken("OPERATOR");
    const adminHeaders = { Authorization: `Bearer ${adminToken}` };

    // 1. Ensure T11 and T21 bus lines (R$ 7,00)
    const linesResp = await apiFetch("/bus-lines");
    let lines = linesResp.ok && Array.isArray(linesResp.data) ? linesResp.data : [];

    const requiredLines = [
      { code: "T11", name: "Terminal Central x Cavaleiros", full_fare_brl: "7.00" },
      { code: "T21", name: "Terminal Central x Lagomar", full_fare_brl: "7.00" },
    ];

    for (const desired of requiredLines) {
      if (!lines.some((l) => l.code === desired.code)) {
        const created = await apiFetch("/bus-lines", {
          method: "POST",
          headers: adminHeaders,
          body: { ...desired, is_active: true },
        });
        if (created.ok) lines.push(created.data);
      }
    }

    const refreshedLines = await apiFetch("/bus-lines");
    state.busLines =
      refreshedLines.ok && Array.isArray(refreshedLines.data) ? refreshedLines.data : lines;

    // 2. Ensure active validator with valid API key + Hotlist & Municipal Key
    let validatorReady = false;
    if (state.validator?.device_code && state.validator?.api_key) {
      const checkHotlist = await apiFetch(
        `/validators/${encodeURIComponent(state.validator.device_code)}/hotlist`,
        { headers: { "X-Validator-Api-Key": state.validator.api_key } }
      );
      if (checkHotlist.ok) {
        validatorReady = true;
        applyHotlistData(checkHotlist.data);
      }
    }

    if (!validatorReady) {
      const t11 = state.busLines.find((l) => l.code === "T11");
      let deviceCode = "SIT-PRODATA-DEMO";
      let createVal = await apiFetch("/validators", {
        method: "POST",
        headers: adminHeaders,
        body: {
          device_code: deviceCode,
          hardware_model: "Prodata Mobility",
          bus_line_id: t11 ? t11.id : null,
          fleet_vehicle_code: "BUS-DEMO",
          status: "ACTIVE",
        },
      });

      if (createVal.status === 409) {
        const suffix = generateChallengeNonce(2).toUpperCase();
        deviceCode = `SIT-PRODATA-DEMO-${suffix}`;
        createVal = await apiFetch("/validators", {
          method: "POST",
          headers: adminHeaders,
          body: {
            device_code: deviceCode,
            hardware_model: "Prodata Mobility",
            bus_line_id: t11 ? t11.id : null,
            fleet_vehicle_code: `BUS-${suffix}`,
            status: "ACTIVE",
          },
        });
      }

      if (!createVal.ok) {
        throw new Error(extractApiError(createVal.data, "Falha ao provisionar validador."));
      }

      state.validator = {
        id: createVal.data.id,
        device_code: createVal.data.device_code,
        hardware_model: createVal.data.hardware_model,
        fleet_vehicle_code: createVal.data.fleet_vehicle_code,
        status: createVal.data.status,
        api_key: createVal.data.api_key,
      };

      const hotlistResp = await apiFetch(
        `/validators/${encodeURIComponent(state.validator.device_code)}/hotlist`,
        { headers: { "X-Validator-Api-Key": state.validator.api_key } }
      );
      if (!hotlistResp.ok) {
        throw new Error(extractApiError(hotlistResp.data, "Falha ao baixar Hotlist inicial."));
      }
      applyHotlistData(hotlistResp.data);
    }

    // 3. Create 1 ready resident if none exists in session
    let createdResident = false;
    if (state.residents.length === 0) {
      await createInitialReadyResident(operatorToken);
      createdResident = true;
    }

    persist();
    appendValidatorLog(
      `Demo inicializada: terminal ${state.validator.device_code}, linhas T11/T21, chave municipal e hotlist em cache${
        createdResident ? ", morador inicial pronto." : "."
      }`,
      "ok"
    );
    showToast(
      createdResident
        ? `Ambiente pronto: terminal ${state.validator.device_code} e morador inicial configurados.`
        : `Ambiente atualizado: terminal ${state.validator.device_code} com Hotlist sincronizada.`,
      "success"
    );

    await renderAll();
    await Promise.allSettled([refreshAuditLogs(), refreshReactivationQueue()]);
  } catch (err) {
    showToast(err.message || "Erro ao inicializar ambiente de demonstração.", "error");
    appendValidatorLog(`Erro ao inicializar demo: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
}

// ---------------------------------------------------------------------------
// Passenger Panel (ECDSA P-256 Web Crypto + IndexedDB)
// ---------------------------------------------------------------------------

async function provisionDigitalCardForSelectedResident({ silent = false } = {}) {
  const resident = getSelectedResident();
  if (!resident) {
    showToast("Selecione ou cadastre um morador na aba Casa do Cartão.", "warning");
    return;
  }
  if (state.passengerAirplaneMode) {
    showToast("Desligue o Modo Avião para provisionar o cartão digital.", "warning");
    return;
  }

  try {
    assertWebCryptoAvailable();
    const residentToken = await ensureRoleToken("RESIDENT", {
      residentId: resident.id,
      fullName: resident.full_name,
      panel: "passenger",
    });

    const t0 = performance.now();
    const { privateKey, publicKey, publicKeyPem } = await generateDeviceKeyPair();
    const genMs = (performance.now() - t0).toFixed(1);

    const resp = await apiFetch("/cards/provision", {
      method: "POST",
      panel: "passenger",
      headers: { Authorization: `Bearer ${residentToken}` },
      body: {
        resident_id: resident.id,
        public_key_pem: publicKeyPem,
        device_model: "Smartphone WebCrypto P-256",
      },
    });

    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Erro ao provisionar cartão digital."));
    }

    const cardData = resp.data;
    await saveDeviceKey(cardData.id, {
      privateKey,
      publicKey,
      publicKeyPem,
      cardPublicId: cardData.card_public_id,
    });

    const revokedSet = new Set(cardData.revoked_previous_card_ids || []);
    resident.digitalCards = (resident.digitalCards || []).map((c) =>
      revokedSet.has(c.id) ? { ...c, status: "REVOKED", revoked_at: new Date().toISOString() } : c
    );
    resident.digitalCards.push(cardData);

    if (!state.validatorCache.municipalPublicKeyPem && cardData.municipal_public_key_pem) {
      state.validatorCache.municipalPublicKeyPem = cardData.municipal_public_key_pem;
    }

    persist();
    await renderAll();

    appendValidatorLog(
      `Cartão digital ${cardData.card_public_id} provisionado (${genMs}ms, ECDSA P-256 extractable=false no IndexedDB).`,
      "crypto"
    );

    if (!silent) {
      const bindingNote =
        revokedSet.size > 0
          ? ` Device Binding revogou ${revokedSet.size} credencial(is) digital(is) anterior(es).`
          : "";
      showToast(
        `Cartão digital ${cardData.card_public_id} ativado com chave ECDSA P-256.${bindingNote}`,
        "success"
      );
      await refreshAuditLogs();
    }
  } catch (err) {
    showToast(err.message || "Falha ao provisionar cartão digital.", "error");
  }
}

async function renewLeaseForSelectedResident() {
  const resident = getSelectedResident();
  const digitalCard = getLatestDigitalCard(resident);
  if (!resident || !digitalCard) {
    showToast("Nenhum cartão digital disponível para renovação.", "warning");
    return;
  }
  if (state.passengerAirplaneMode) {
    showToast("Desligue o Modo Avião para renovar o Certificado de Lease.", "warning");
    return;
  }

  try {
    const residentToken = await ensureRoleToken("RESIDENT", {
      residentId: resident.id,
      fullName: resident.full_name,
      panel: "passenger",
    });

    const resp = await apiFetch(`/cards/${digitalCard.id}/renew-lease`, {
      method: "POST",
      panel: "passenger",
      headers: { Authorization: `Bearer ${residentToken}` },
    });
    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Erro ao renovar Lease."));
    }

    Object.assign(digitalCard, resp.data);
    persist();
    await renderAll();
    showToast(
      `Lease renovado até ${formatShortDate(digitalCard.lease_expires_at)}.`,
      "success"
    );
    appendValidatorLog(
      `Lease do cartão ${digitalCard.card_public_id} renovado (+30 dias).`,
      "ok"
    );
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao renovar Lease.", "error");
  }
}

async function revokeDigitalCardForSelectedResident() {
  const resident = getSelectedResident();
  const digitalCard = getLatestDigitalCard(resident);
  if (!resident || !digitalCard) {
    showToast("Nenhum cartão digital disponível para revogação.", "warning");
    return;
  }
  if (state.passengerAirplaneMode) {
    showToast("Desligue o Modo Avião para enviar o pedido de revogação ao servidor.", "warning");
    return;
  }

  try {
    const residentToken = await ensureRoleToken("RESIDENT", {
      residentId: resident.id,
      fullName: resident.full_name,
      panel: "passenger",
    });

    const resp = await apiFetch(`/cards/${digitalCard.id}/revoke`, {
      method: "PATCH",
      panel: "passenger",
      headers: { Authorization: `Bearer ${residentToken}` },
      body: { reason: "Revogado pelo titular no simulador." },
    });
    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Erro ao revogar cartão digital."));
    }

    Object.assign(digitalCard, resp.data);
    persist();
    await renderAll();

    const physical = getLatestPhysicalCard(resident);
    const physNote =
      physical && physical.status === "ACTIVE"
        ? ` Cartão físico ${physical.card_public_id} permanece ativo.`
        : "";
    showToast(`Cartão digital ${digitalCard.card_public_id} revogado.${physNote}`, "warning");
    appendValidatorLog(
      `Cartão digital ${digitalCard.card_public_id} revogado no servidor.${physNote}`,
      "warn"
    );
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao revogar cartão digital.", "error");
  }
}

async function passengerSignChallengeLocally(digitalCard, challengeNonce) {
  const storedKey = await getDeviceKey(digitalCard.id);
  if (!storedKey || !storedKey.privateKey) {
    throw new Error(
      `Chave privada não encontrada no IndexedDB para ${digitalCard.card_public_id}. Provisione novamente.`
    );
  }

  const t0 = performance.now();
  const signature = await signTapChallenge(
    storedKey.privateKey,
    digitalCard.card_public_id,
    challengeNonce
  );
  const signMs = (performance.now() - t0).toFixed(1);
  const canonical = canonicalTapMessage(digitalCard.card_public_id, challengeNonce);

  const summary = $("last-local-signature-summary");
  if (summary) {
    summary.textContent = `Última assinatura local: ${signMs}ms • extractable=${storedKey.privateKey.extractable}${
      state.passengerAirplaneMode ? " (Modo Avião)" : ""
    }`;
  }

  appendValidatorLog(
    `Assinatura local ECDSA P-256 em ${signMs}ms | desafio="${canonical}" | sig=${signature.slice(
      0,
      24
    )}...`,
    "crypto"
  );

  return { signature, signMs };
}

// ---------------------------------------------------------------------------
// Prodata Validator + Driver (ONLINE & OFFLINE Web Crypto)
// ---------------------------------------------------------------------------

function checkLocalOfflineAntiPassback(cardPublicId, busLineCode, nowMs = Date.now()) {
  const normalizedCard = cardPublicId.trim().toUpperCase();
  const normalizedLine = busLineCode.trim().toUpperCase();
  state.validatorCache.localAntipassback = (state.validatorCache.localAntipassback || []).filter(
    (entry) => nowMs - entry.tappedAtMs < ANTI_PASSBACK_WINDOW_MS
  );
  persist();

  return state.validatorCache.localAntipassback.find(
    (entry) =>
      entry.cardPublicId === normalizedCard &&
      entry.busLineCode === normalizedLine &&
      nowMs - entry.tappedAtMs < ANTI_PASSBACK_WINDOW_MS
  );
}

function recordLocalOfflineAntiPassback(cardPublicId, busLineCode, tappedAtMs = Date.now()) {
  state.validatorCache.localAntipassback = state.validatorCache.localAntipassback || [];
  state.validatorCache.localAntipassback.push({
    cardPublicId: cardPublicId.trim().toUpperCase(),
    busLineCode: busLineCode.trim().toUpperCase(),
    tappedAtMs,
  });
  persist();
}

async function handleValidatorTap(cardMode) {
  if (!state.validator) {
    showToast('Clique em "Inicializar Demo" no cabeçalho para provisionar o validador.', "warning");
    return;
  }

  const resident = getSelectedResident();
  if (!resident) {
    showToast("Selecione ou cadastre um morador primeiro.", "warning");
    return;
  }

  const card =
    cardMode === "DIGITAL" ? getLatestDigitalCard(resident) : getLatestPhysicalCard(resident);

  if (!card) {
    showToast(
      cardMode === "DIGITAL"
        ? "Este morador não possui cartão digital provisionado."
        : "Este morador não possui cartão físico emitido (emita na aba Casa do Cartão).",
      "warning"
    );
    return;
  }

  triggerNfcPulse();
  clearDriverCountdown();
  pendingValidation = null;
  renderDriverBar();

  const busLineCode = state.selectedBusLineCode || "T11";
  const challengeNonce = generateChallengeNonce(16);
  const idempotencyKey = generateIdempotencyKey();
  const tappedAt = new Date();

  let deviceSignature = null;
  let leaseCertificate = null;

  if (cardMode === "DIGITAL") {
    try {
      leaseCertificate = card.lease_certificate;
      const signed = await passengerSignChallengeLocally(card, challengeNonce);
      deviceSignature = signed.signature;
    } catch (err) {
      setLcdDisplay({
        variant: "denied",
        main: "ERRO NA ASSINATURA",
        sub: err.message,
        footerRight: "DENIED",
      });
      showToast(err.message, "error");
      return;
    }
  }

  if (state.validatorOnline) {
    await processOnlineTap({
      card,
      cardMode,
      busLineCode,
      challengeNonce,
      idempotencyKey,
      leaseCertificate,
      deviceSignature,
    });
  } else {
    await processOfflineTap({
      resident,
      card,
      cardMode,
      busLineCode,
      challengeNonce,
      idempotencyKey,
      leaseCertificate,
      deviceSignature,
      tappedAt,
    });
  }
}

async function processOnlineTap({
  card,
  cardMode,
  busLineCode,
  challengeNonce,
  idempotencyKey,
  leaseCertificate,
  deviceSignature,
}) {
  try {
    const body = {
      card_public_id: card.card_public_id,
      bus_line_code: busLineCode,
      idempotency_key: idempotencyKey,
      challenge_nonce: challengeNonce,
    };
    if (cardMode === "DIGITAL") {
      body.lease_certificate = leaseCertificate;
      body.device_signature = deviceSignature;
    }

    const resp = await apiFetch("/validations/tap", {
      method: "POST",
      panel: "validator",
      headers: { "X-Validator-Api-Key": state.validator.api_key },
      body,
    });

    if (resp.ok && resp.data?.state === "AWAITING_DRIVER_RELEASE") {
      pendingValidation = {
        mode: "ONLINE",
        validationId: resp.data.validation_id,
        card,
        cardMode,
        busLineCode,
        idempotencyKey,
        challengeNonce,
        leaseCertificate,
        deviceSignature,
        tappedAt: resp.data.tapped_at,
        residentName: resp.data.resident_name,
      };
      setLcdDisplay({
        variant: "awaiting",
        main: "MACAÉ CIDADÃO — AGUARDANDO LIBERAÇÃO",
        sub: `${resp.data.resident_name || "Morador"} • Tarifa R$ 1,00`,
        footerRight: "AGUARDANDO",
      });
      renderDriverBar();
      startDriverCountdown(resp.data.expires_in_seconds ?? DRIVER_RELEASE_TIMEOUT_SECONDS);
      appendValidatorLog(
        `[ONLINE] Tap aceito (${card.card_public_id} / ${busLineCode}) -> AWAITING_DRIVER_RELEASE.`,
        "ok"
      );
      return;
    }

    const displayMsg =
      resp.data?.display_message || extractApiError(resp.data, "EMBARQUE RECUSADO");
    const denialCode = resp.data?.denial_reason || resp.data?.code || `HTTP ${resp.status}`;

    setLcdDisplay({
      variant: "denied",
      main: displayMsg,
      sub: `${denialCode} • ${card.card_public_id}`,
      footerRight: "RECUSADO",
    });
    appendValidatorLog(`[ONLINE] Recusado (${resp.status}): ${displayMsg} [${denialCode}]`, "error");
    showToast(`Catraca bloqueada: ${displayMsg}`, "error");
  } catch (err) {
    setLcdDisplay({
      variant: "denied",
      main: "ERRO DE REDE 4G",
      sub: err.message,
      footerRight: "ERRO",
    });
    appendValidatorLog(`[ONLINE] Erro de rede: ${err.message}`, "error");
  }
}

async function processOfflineTap({
  resident,
  card,
  cardMode,
  busLineCode,
  challengeNonce,
  idempotencyKey,
  leaseCertificate,
  deviceSignature,
  tappedAt,
}) {
  appendValidatorLog(
    `[OFFLINE] Validando localmente via Web Crypto: ${card.card_public_id} (${cardMode})...`,
    "crypto"
  );

  // 1. Local Hotlist
  const hotlistSet = new Set(
    (state.validatorCache.hotlistCardIds || []).map((id) => id.toUpperCase())
  );
  if (hotlistSet.has(card.card_public_id.toUpperCase())) {
    setLcdDisplay({
      variant: "denied",
      main: "CARTÃO BLOQUEADO (HOTLIST)",
      sub: `${card.card_public_id} na Hotlist local`,
      footerRight: "RECUSADO",
    });
    appendValidatorLog(`[OFFLINE] Bloqueado pela Hotlist local: ${card.card_public_id}.`, "error");
    showToast("Cartão bloqueado pela Hotlist local do validador.", "error");
    return;
  }
  appendValidatorLog("[OFFLINE] 1/4 Hotlist local OK (cartão não consta como bloqueado).", "ok");

  // 2. Digital card crypto checks (Lease ES256 + Device ECDSA P-256)
  if (cardMode === "DIGITAL") {
    const leaseCheck = await verifyLeaseCertificateOffline(
      leaseCertificate,
      state.validatorCache.municipalPublicKeyPem,
      card.card_public_id,
      tappedAt
    );

    if (!leaseCheck.valid) {
      setLcdDisplay({
        variant: "denied",
        main: leaseCheck.displayMessage,
        sub: leaseCheck.reason,
        footerRight: "RECUSADO",
      });
      appendValidatorLog(`[OFFLINE] Lease inválido: ${leaseCheck.reason}.`, "error");
      showToast(`Lease recusado offline: ${leaseCheck.displayMessage}`, "error");
      return;
    }
    appendValidatorLog(
      `[OFFLINE] 2/4 Lease ES256 verificado com Chave Pública Municipal (expira ${formatShortDate(
        leaseCheck.claims.lease_expires_at
      )}).`,
      "ok"
    );

    const sigValid = await verifyTapChallenge(
      leaseCheck.claims.user_public_key_pem,
      card.card_public_id,
      challengeNonce,
      deviceSignature
    );
    if (!sigValid) {
      setLcdDisplay({
        variant: "denied",
        main: "ASSINATURA INVÁLIDA",
        sub: "Falha ECDSA P-256 local",
        footerRight: "RECUSADO",
      });
      appendValidatorLog("[OFFLINE] Assinatura ECDSA P-256 do dispositivo inválida.", "error");
      showToast("Assinatura do dispositivo inválida.", "error");
      return;
    }
    appendValidatorLog("[OFFLINE] 3/4 Assinatura ECDSA P-256 do dispositivo validada.", "ok");
  } else {
    appendValidatorLog("[OFFLINE] Cartão físico: checagem por Hotlist e Anti-Passback local.", "info");
  }

  // 3. Local Anti-Passback by card_id (15 min)
  const apbHit = checkLocalOfflineAntiPassback(card.card_public_id, busLineCode, tappedAt.getTime());
  if (apbHit) {
    setLcdDisplay({
      variant: "denied",
      main: "BENEFÍCIO JÁ UTILIZADO (15 MIN)",
      sub: `Anti-Passback local • ${busLineCode}`,
      footerRight: "RECUSADO",
    });
    appendValidatorLog(
      `[OFFLINE] Anti-Passback local por card_id bloqueou ${card.card_public_id} na linha ${busLineCode}.`,
      "error"
    );
    showToast("Anti-Passback local (15 min) bloqueou o embarque offline.", "error");
    return;
  }
  appendValidatorLog(`[OFFLINE] 4/4 Anti-Passback local por card_id livre na linha ${busLineCode}.`, "ok");

  pendingValidation = {
    mode: "OFFLINE",
    validationId: null,
    card,
    cardMode,
    busLineCode,
    idempotencyKey,
    challengeNonce,
    leaseCertificate,
    deviceSignature,
    tappedAt: tappedAt.toISOString(),
    residentName: resident.full_name,
  };

  setLcdDisplay({
    variant: "awaiting",
    main: "MACAÉ CIDADÃO — AGUARDANDO LIBERAÇÃO",
    sub: `${resident.full_name} • Offline`,
    footerRight: "AGUARDANDO",
  });
  renderDriverBar();
  startDriverCountdown(DRIVER_RELEASE_TIMEOUT_SECONDS);
}

async function handleDriverConfirm() {
  if (!pendingValidation) return;
  const current = pendingValidation;

  if (current.mode === "ONLINE") {
    try {
      const resp = await apiFetch(`/validations/${current.validationId}/confirm-release`, {
        method: "POST",
        panel: "validator",
        headers: { "X-Validator-Api-Key": state.validator.api_key },
      });

      clearDriverCountdown();
      pendingValidation = null;
      renderDriverBar();

      if (!resp.ok) {
        const msg = extractApiError(resp.data, "Falha ao confirmar liberação.");
        setLcdDisplay({
          variant: "denied",
          main: "LIBERAÇÃO RECUSADA",
          sub: msg,
          footerRight: `HTTP ${resp.status}`,
        });
        appendValidatorLog(`[ONLINE] Erro na liberação: ${msg}`, "error");
        showToast(msg, "error");
        return;
      }

      setLcdDisplay({
        variant: "approved",
        main: "LIBERADO • R$ 1,00",
        sub: `Subsídio ${formatBRL(resp.data.municipal_subsidy_brl)}`,
        footerRight: "OK",
      });
      appendValidatorLog(
        `[ONLINE] Catraca liberada: pago ${formatBRL(
          resp.data.passenger_paid_brl
        )}, subsídio ${formatBRL(resp.data.municipal_subsidy_brl)}.`,
        "ok"
      );
      showToast(
        `Catraca liberada. Subsídio registrado: ${formatBRL(resp.data.municipal_subsidy_brl)}.`,
        "success"
      );
      await refreshAuditLogs();
    } catch (err) {
      showToast(err.message || "Erro ao confirmar liberação.", "error");
    }
    return;
  }

  // Offline confirmation -> Store-and-Forward queue in IndexedDB
  clearDriverCountdown();
  const offlineItem = {
    idempotency_key: current.idempotencyKey,
    card_public_id: current.card.card_public_id,
    bus_line_code: current.busLineCode,
    challenge_nonce: current.challengeNonce,
    lease_certificate: current.cardMode === "DIGITAL" ? current.leaseCertificate : null,
    device_signature: current.cardMode === "DIGITAL" ? current.deviceSignature : null,
    tapped_at: current.tappedAt,
    completed: true,
  };

  await enqueueOfflineValidation(offlineItem);
  recordLocalOfflineAntiPassback(
    current.card.card_public_id,
    current.busLineCode,
    new Date(current.tappedAt).getTime()
  );

  pendingValidation = null;
  renderDriverBar();

  setLcdDisplay({
    variant: "approved",
    main: "LIBERADO • R$ 1,00",
    sub: "Salvo na fila offline",
    footerRight: "OFFLINE OK",
  });
  appendValidatorLog(
    `[OFFLINE] Catraca liberada e evento salvo no IndexedDB (idempotency_key=${offlineItem.idempotency_key.slice(
      0,
      8
    )}...).`,
    "ok"
  );
  showToast("Embarque liberado offline e adicionado à fila Store-and-Forward.", "success");
  await renderOfflineQueueCounter();
}

async function handleDriverCancel() {
  if (!pendingValidation) return;
  const current = pendingValidation;
  clearDriverCountdown();

  if (current.mode === "ONLINE") {
    try {
      const resp = await apiFetch(`/validations/${current.validationId}/cancel`, {
        method: "POST",
        panel: "validator",
        headers: { "X-Validator-Api-Key": state.validator.api_key },
      });
      pendingValidation = null;
      renderDriverBar();

      if (!resp.ok) {
        showToast(extractApiError(resp.data, "Erro ao cancelar embarque."), "error");
        return;
      }

      setLcdDisplay({
        variant: "cancelled",
        main: "EMBARQUE CANCELADO",
        sub: "Cancelado pelo motorista",
        footerRight: "CANCELADO",
      });
      appendValidatorLog("[ONLINE] Embarque cancelado pelo motorista.", "warn");
    } catch (err) {
      showToast(err.message || "Erro ao cancelar embarque.", "error");
    }
    return;
  }

  const cancelledItem = {
    idempotency_key: current.idempotencyKey,
    card_public_id: current.card.card_public_id,
    bus_line_code: current.busLineCode,
    challenge_nonce: current.challengeNonce,
    lease_certificate: current.cardMode === "DIGITAL" ? current.leaseCertificate : null,
    device_signature: current.cardMode === "DIGITAL" ? current.deviceSignature : null,
    tapped_at: current.tappedAt,
    completed: false,
  };
  await enqueueOfflineValidation(cancelledItem);
  pendingValidation = null;
  renderDriverBar();

  setLcdDisplay({
    variant: "cancelled",
    main: "EMBARQUE CANCELADO",
    sub: "Registrado na fila offline",
    footerRight: "CANCELADO",
  });
  appendValidatorLog("[OFFLINE] Embarque cancelado pelo motorista (completed=false).", "warn");
  await renderOfflineQueueCounter();
}

async function handleDownloadHotlist() {
  if (!state.validator) {
    showToast('Clique em "Inicializar Demo" primeiro.', "warning");
    return;
  }
  if (!state.validatorOnline) {
    showToast("Religue o Sinal 4G para baixar a Hotlist.", "warning");
    return;
  }

  try {
    const resp = await apiFetch(
      `/validators/${encodeURIComponent(state.validator.device_code)}/hotlist`,
      {
        panel: "validator",
        headers: { "X-Validator-Api-Key": state.validator.api_key },
      }
    );
    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Erro ao baixar Hotlist."));
    }
    applyHotlistData(resp.data);
    await renderAll();
    appendValidatorLog(
      `Hotlist atualizada: ${state.validatorCache.hotlistCardIds.length} bloqueado(s) e Chave Pública Municipal em cache.`,
      "ok"
    );
    showToast(
      `Hotlist atualizada (${state.validatorCache.hotlistCardIds.length} bloqueados).`,
      "success"
    );
  } catch (err) {
    showToast(err.message || "Falha ao atualizar Hotlist.", "error");
  }
}

async function sendBatchToSyncEndpoint(items, { removeFromQueue = true } = {}) {
  if (!state.validator) {
    showToast('Clique em "Inicializar Demo" primeiro.', "warning");
    return;
  }
  if (!state.validatorOnline) {
    showToast("Religue o Sinal 4G para sincronizar a fila na garagem.", "warning");
    return;
  }
  if (!items || items.length === 0) {
    showToast("A fila offline está vazia.", "info");
    return;
  }

  try {
    const resp = await apiFetch("/validations/sync", {
      method: "POST",
      panel: "validator",
      headers: { "X-Validator-Api-Key": state.validator.api_key },
      body: { items },
    });
    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Erro ao sincronizar fila offline."));
    }

    const summary = resp.data;
    state.validatorCache.lastSyncedBatch = items;
    state.validatorCache.lastSyncSummary = summary;
    persist();

    if (removeFromQueue) {
      await removeOfflineQueueItems(items.map((i) => i.idempotency_key));
    }

    renderSyncSummary(summary);
    await renderOfflineQueueCounter();
    setTechDrawerOpen(true);

    const tone = summary.flagged_fraud > 0 ? "warning" : "success";
    showToast(
      `Sincronização concluída: ${summary.synced} sincronizados, ${summary.duplicates_ignored} duplicados, ${summary.flagged_fraud} alertas de fraude, ${summary.rejected} rejeitados.`,
      tone
    );
    appendValidatorLog(
      `[SYNC GARAGEM] synced=${summary.synced} | duplicates=${summary.duplicates_ignored} | fraud=${summary.flagged_fraud} | rejected=${summary.rejected}`,
      summary.flagged_fraud > 0 ? "warn" : "ok"
    );

    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Erro na sincronização offline.", "error");
    appendValidatorLog(`[SYNC GARAGEM] Erro: ${err.message}`, "error");
  }
}

function renderSyncSummary(summary) {
  if (!summary) return;
  $("sync-status-hint").textContent = `${(summary.results || []).length} item(ns) processado(s)`;
  $("sync-stat-synced").textContent = summary.synced ?? 0;
  $("sync-stat-duplicates").textContent = summary.duplicates_ignored ?? 0;
  $("sync-stat-fraud").textContent = summary.flagged_fraud ?? 0;
  $("sync-stat-rejected").textContent = summary.rejected ?? 0;

  $("sync-result-details").innerHTML = (summary.results || [])
    .map((item) => {
      const fraudTag = item.fraud_flag
        ? ` <span class="rounded bg-red-100 px-1.5 py-0.5 text-[10px] font-semibold text-red-700">${escapeHtml(
            (item.fraud_reasons || []).join(", ")
          )}</span>`
        : "";
      const reasonTag = item.reason ? ` • ${escapeHtml(item.reason)}` : "";
      return `<div class="rounded border border-slate-200 bg-white px-2 py-1 text-slate-700">
        <span class="font-semibold">${escapeHtml(item.outcome)}</span> • ${escapeHtml(
        String(item.idempotency_key).slice(0, 8)
      )}...${reasonTag}${fraudTag}
      </div>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Tab 2: Casa do Cartão (Residents, Approvals, Sanctions & Reactivations)
// ---------------------------------------------------------------------------

function updateProof90DayIndicator() {
  const input = $("input-proof-date");
  const indicator = $("proof-90d-indicator");
  if (!input || !indicator || !input.value) return;

  const selected = new Date(`${input.value}T00:00:00`);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const diffDays = Math.floor((today - selected) / (1000 * 60 * 60 * 24));

  if (diffDays < 0) {
    indicator.className = "mt-1.5 text-[11px] font-medium text-red-700";
    indicator.textContent = "Data futura não permitida (será rejeitada na validação).";
  } else if (diffDays > 90) {
    indicator.className = "mt-1.5 text-[11px] font-medium text-red-700";
    indicator.textContent = `Comprovante vencido (${diffDays} dias; limite máximo de 90 dias).`;
  } else {
    indicator.className = "mt-1.5 text-[11px] font-medium text-emerald-700";
    indicator.textContent = `Válido (${diffDays} de 90 dias permitidos).`;
  }
}

async function handleRegisterResidentSubmit(event) {
  event.preventDefault();
  const fullName = $("input-resident-name").value.trim();
  const cpf = $("input-resident-cpf").value.trim();
  const proofDate = $("input-proof-date").value;

  try {
    const resp = await apiFetch("/residents", {
      method: "POST",
      body: { cpf, full_name: fullName, residence_proof_issued_at: proofDate },
    });
    if (!resp.ok) {
      throw new Error(extractApiError(resp.data, "Falha ao cadastrar morador."));
    }

    const record = { ...resp.data, physicalCards: [], digitalCards: [] };
    state.residents.unshift(record);
    state.selectedResidentId = record.id;
    persist();

    $("input-resident-name").value = "";
    $("input-resident-cpf").value = generateValidCpf(true);

    await renderAll();
    showToast(`Morador ${record.full_name} cadastrado (aguardando aprovação).`, "success");
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Erro ao cadastrar morador.", "error");
  }
}

async function handleApproveResident(residentId) {
  try {
    const operatorToken = await ensureRoleToken("OPERATOR");
    const resp = await apiFetch(`/residents/${residentId}/approve`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${operatorToken}` },
      body: { notes: "Comprovante conferido na Casa do Cartão." },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao aprovar cadastro."));

    const target = state.residents.find((r) => r.id === residentId);
    if (target) Object.assign(target, resp.data);
    persist();
    await renderAll();
    showToast(`Cadastro de ${resp.data.full_name} aprovado.`, "success");
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao aprovar cadastro.", "error");
  }
}

async function handleIssuePhysicalCard(residentId) {
  try {
    const operatorToken = await ensureRoleToken("OPERATOR");
    const resp = await apiFetch("/cards/physical", {
      method: "POST",
      headers: { Authorization: `Bearer ${operatorToken}` },
      body: { resident_id: residentId },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao emitir cartão físico."));

    const target = state.residents.find((r) => r.id === residentId);
    if (target) {
      target.physicalCards = target.physicalCards || [];
      target.physicalCards.push(resp.data);
    }
    persist();
    await renderAll();
    showToast(`Cartão físico ${resp.data.card_public_id} emitido.`, "success");
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao emitir cartão físico.", "error");
  }
}

async function handleSanctionResident(residentId, sanctionStatus) {
  try {
    const operatorToken = await ensureRoleToken("OPERATOR");
    const resp = await apiFetch(`/residents/${residentId}/sanction`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${operatorToken}` },
      body: {
        sanction_status: sanctionStatus,
        reason: `Sanção ${sanctionStatus} aplicada pela Casa do Cartão.`,
      },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao aplicar sanção."));

    const target = state.residents.find((r) => r.id === residentId);
    if (target) Object.assign(target, resp.data);
    persist();
    await renderAll();
    showToast(`Sanção ${sanctionStatus} aplicada a ${resp.data.full_name}.`, "warning");
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao aplicar sanção.", "error");
  }
}

async function handleSubmitReactivation(event) {
  event.preventDefault();
  const cardId = $("input-react-card-id").value.trim();
  const proofDate = $("input-react-proof-date").value;
  const proofUrl = $("input-react-proof-url").value.trim();

  if (!cardId) {
    showToast("Informe o UUID do cartão bloqueado por inatividade.", "warning");
    return;
  }

  try {
    const adminToken = await ensureRoleToken("ADMIN");
    const resp = await apiFetch(`/cards/${cardId}/reactivation-requests`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { new_proof_issued_at: proofDate, proof_document_url: proofUrl },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao solicitar reativação."));
    showToast("Solicitação enviada para a fila de revisão.", "success");
    await refreshReactivationQueue();
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao enviar solicitação.", "error");
  }
}

async function refreshReactivationQueue() {
  const container = $("admin-reactivations-list");
  if (!container) return;

  if (!state.auth.operatorToken && !state.auth.adminToken) {
    container.innerHTML =
      '<p class="py-6 text-center text-slate-400">Clique em Inicializar Demo para consultar a fila de revisão.</p>';
    return;
  }

  try {
    const token = await ensureRoleToken("OPERATOR");
    const statusFilter = $("filter-reactivation-status").value;
    const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
    const resp = await apiFetch(`/admin/reactivations${qs}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao consultar fila."));

    const items = resp.data || [];
    if (items.length === 0) {
      container.innerHTML =
        '<p class="py-6 text-center text-slate-400">Nenhum pedido de reativação encontrado.</p>';
      return;
    }

    container.innerHTML = items
      .map((item) => {
        const isPending = item.status === "PENDING_REVIEW";
        const statusClass =
          item.status === "APPROVED"
            ? "bg-emerald-50 text-emerald-700 border-emerald-200"
            : item.status === "REJECTED"
            ? "bg-red-50 text-red-700 border-red-200"
            : "bg-amber-50 text-amber-700 border-amber-200";

        return `
          <div class="rounded-xl border border-slate-200 bg-slate-50/50 p-3.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusClass}">${escapeHtml(
          item.status
        )}</span>
                <span class="font-mono-tech text-[11px] text-slate-500">Cartão ${escapeHtml(
                  item.card_id.slice(0, 8)
                )}...</span>
              </div>
              <span class="text-[11px] text-slate-400">Comprovante: ${escapeHtml(
                formatDateOnly(item.new_proof_issued_at)
              )}</span>
            </div>
            <p class="mt-1.5 truncate text-xs text-slate-600">${escapeHtml(
              item.proof_document_url
            )}</p>
            ${
              isPending
                ? `<div class="mt-3 flex gap-2">
                    <button type="button" data-react-action="APPROVED" data-react-id="${escapeHtml(
                      item.id
                    )}" class="rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800">Aprovar</button>
                    <button type="button" data-react-action="REJECTED" data-react-id="${escapeHtml(
                      item.id
                    )}" class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50">Rejeitar</button>
                  </div>`
                : `<p class="mt-1.5 text-[11px] text-slate-500">Revisado por ${escapeHtml(
                    item.reviewed_by_operator || "—"
                  )}: ${escapeHtml(item.review_notes || "sem observações")}</p>`
            }
          </div>
        `;
      })
      .join("");
  } catch (err) {
    container.innerHTML = `<p class="py-6 text-center text-red-600">${escapeHtml(err.message)}</p>`;
  }
}

async function handleReviewReactivation(requestId, decision) {
  try {
    const token = await ensureRoleToken("OPERATOR");
    const resp = await apiFetch(`/admin/reactivations/${requestId}/review`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${token}` },
      body: {
        decision,
        review_notes:
          decision === "APPROVED"
            ? "Comprovante atualizado conferido e aprovado."
            : "Comprovante rejeitado na revisão.",
      },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao revisar pedido."));
    showToast(
      decision === "APPROVED" ? "Reativação aprovada com sucesso." : "Pedido de reativação rejeitado.",
      "success"
    );
    await refreshReactivationQueue();
    await refreshAuditLogs();
  } catch (err) {
    showToast(err.message || "Falha ao revisar pedido.", "error");
  }
}

// ---------------------------------------------------------------------------
// Tab 3: Audit & Logs (Resident History Table + Expandable Audit Logs Table)
// ---------------------------------------------------------------------------

async function refreshResidentHistory() {
  const resident = getSelectedResident();
  const tbody = $("resident-validations-tbody");
  const subtitle = $("audit-resident-subtitle");
  if (!tbody) return;

  if (!resident) {
    if (subtitle) subtitle.textContent = "Selecione um morador no simulador para consultar viagens.";
    tbody.innerHTML =
      '<tr><td colspan="6" class="py-8 text-center text-slate-400">Nenhum morador selecionado.</td></tr>';
    return;
  }

  if (subtitle) {
    subtitle.textContent = `Embarques registrados para ${resident.full_name} (${resident.cpf_masked}).`;
  }

  if (state.passengerAirplaneMode) {
    tbody.innerHTML =
      '<tr><td colspan="6" class="py-8 text-center text-amber-700">Modo Avião ativo no dispositivo do passageiro. Desligue para consultar o histórico no servidor.</td></tr>';
    return;
  }

  try {
    const residentToken = await ensureRoleToken("RESIDENT", {
      residentId: resident.id,
      fullName: resident.full_name,
      panel: "passenger",
    });
    const resp = await apiFetch(`/residents/${resident.id}/validations?limit=30`, {
      panel: "passenger",
      headers: { Authorization: `Bearer ${residentToken}` },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao buscar histórico."));

    const items = resp.data || [];
    if (items.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="6" class="py-8 text-center text-slate-400">Nenhuma viagem registrada para este morador.</td></tr>';
      return;
    }

    const stateBadges = {
      COMPLETED: "bg-emerald-50 text-emerald-700 border-emerald-200",
      AWAITING_DRIVER_RELEASE: "bg-amber-50 text-amber-700 border-amber-200",
      DENIED: "bg-red-50 text-red-700 border-red-200",
      CANCELLED_BY_DRIVER: "bg-slate-100 text-slate-600 border-slate-200",
      EXPIRED: "bg-slate-100 text-slate-600 border-slate-200",
    };

    tbody.innerHTML = items
      .map((item) => {
        const badgeClass = stateBadges[item.state] || "bg-slate-100 text-slate-700 border-slate-200";
        const modeLabel = item.sync_status === "OFFLINE_SYNCED" ? "Offline (Sync)" : "Online";
        const fraudPill = item.fraud_flag
          ? '<span class="ml-1.5 rounded-full bg-red-600 px-2 py-0.5 text-[10px] font-semibold text-white">FRAUDE</span>'
          : "";
        const reasonNote = item.denial_reason
          ? `<span class="font-mono-tech ml-2 text-[11px] text-red-700">${escapeHtml(
              item.denial_reason
            )}</span>`
          : "";

        return `
          <tr class="hover:bg-slate-50/70">
            <td class="font-mono-tech py-2.5 pr-4 whitespace-nowrap text-[11px] text-slate-600">${escapeHtml(
              formatDateTime(item.tapped_at)
            )}</td>
            <td class="py-2.5 pr-4 whitespace-nowrap text-slate-600">${escapeHtml(modeLabel)}</td>
            <td class="font-mono-tech py-2.5 pr-4 whitespace-nowrap font-medium text-slate-900">${escapeHtml(
              formatBRL(item.passenger_paid_brl)
            )}</td>
            <td class="font-mono-tech py-2.5 pr-4 whitespace-nowrap text-slate-700">${escapeHtml(
              formatBRL(item.municipal_subsidy_brl)
            )}</td>
            <td class="font-mono-tech py-2.5 pr-4 whitespace-nowrap text-slate-500">${escapeHtml(
              formatBRL(item.full_fare_snapshot_brl)
            )}</td>
            <td class="py-2.5">
              <span class="inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeClass}">${escapeHtml(
          item.state
        )}</span>${fraudPill}${reasonNote}
            </td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 text-center text-red-600">${escapeHtml(
      err.message
    )}</td></tr>`;
  }
}

async function refreshAuditLogs() {
  const tbody = $("admin-audit-logs-tbody");
  if (!tbody) return;

  if (!state.auth.adminToken) {
    tbody.innerHTML =
      '<tr><td colspan="5" class="py-8 text-center text-slate-400">Clique em Inicializar Demo para carregar os registros de auditoria.</td></tr>';
    return;
  }

  try {
    const entityType = $("filter-audit-entity")?.value || "";
    const params = new URLSearchParams({ limit: "40" });
    if (entityType) params.set("entity_type", entityType);

    const resp = await apiFetch(`/admin/audit-logs?${params.toString()}`, {
      headers: { Authorization: `Bearer ${state.auth.adminToken}` },
    });
    if (!resp.ok) throw new Error(extractApiError(resp.data, "Erro ao carregar auditoria."));

    const logs = resp.data || [];
    if (logs.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="5" class="py-8 text-center text-slate-400">Nenhum evento de auditoria registrado.</td></tr>';
      return;
    }

    tbody.innerHTML = logs
      .map((log) => {
        const isFraud = log.action === "OFFLINE_FRAUD_DETECTED";
        const isWarn = log.action.includes("REVOKED") || log.action.includes("SANCTIONED");
        const actionClass = isFraud
          ? "bg-red-50 text-red-700 border-red-200"
          : isWarn
          ? "bg-amber-50 text-amber-700 border-amber-200"
          : "bg-slate-100 text-slate-700 border-slate-200";
        const hasDetails = log.details && Object.keys(log.details).length > 0;
        const rowId = `audit-detail-${escapeHtml(log.id)}`;
        const prettyJson = hasDetails ? JSON.stringify(log.details, null, 2) : "";

        return `
          <tr class="hover:bg-slate-50/70">
            <td class="font-mono-tech py-2.5 pr-4 whitespace-nowrap text-[11px] text-slate-500">${escapeHtml(
              formatDateTime(log.created_at)
            )}</td>
            <td class="py-2.5 pr-4 whitespace-nowrap">
              <span class="font-mono-tech inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium ${actionClass}">${escapeHtml(
          log.action
        )}</span>
            </td>
            <td class="py-2.5 pr-4 whitespace-nowrap text-slate-600">
              <span class="font-medium text-slate-800">${escapeHtml(log.actor_type)}</span>
              <span class="text-slate-400"> · ${escapeHtml(log.actor_id || "—")}</span>
            </td>
            <td class="py-2.5 pr-4 whitespace-nowrap text-slate-600">${escapeHtml(
              log.entity_type
            )}</td>
            <td class="py-2.5 text-right whitespace-nowrap">
              ${
                hasDetails
                  ? `<button type="button" data-toggle-detail="${rowId}" class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600 transition hover:bg-slate-50 hover:text-slate-900">Detalhes</button>`
                  : '<span class="text-slate-300">—</span>'
              }
            </td>
          </tr>
          ${
            hasDetails
              ? `<tr id="${rowId}" class="hidden bg-slate-50/80">
                  <td colspan="5" class="px-4 py-3">
                    <pre class="font-mono-tech overflow-x-auto rounded-lg border border-slate-200 bg-white p-3 text-[11px] leading-relaxed text-slate-700">${escapeHtml(
                      prettyJson
                    )}</pre>
                  </td>
                </tr>`
              : ""
          }
        `;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-6 text-center text-red-600">${escapeHtml(
      err.message
    )}</td></tr>`;
  }
}

// ---------------------------------------------------------------------------
// Global UI Rendering
// ---------------------------------------------------------------------------

async function checkApiHealth() {
  const badge = $("badge-api-health");
  if (!badge) return;
  try {
    const resp = await fetch("/health");
    const data = await resp.json();
    if (resp.ok && data.status === "ok") {
      badge.className =
        "hidden items-center gap-1.5 text-xs font-medium text-slate-600 sm:inline-flex";
      badge.innerHTML =
        '<span class="h-2 w-2 rounded-full bg-emerald-500"></span><span>API Online</span>';
      return;
    }
  } catch {
    // ignore
  }
  badge.className = "hidden items-center gap-1.5 text-xs font-medium text-red-700 sm:inline-flex";
  badge.innerHTML = '<span class="h-2 w-2 rounded-full bg-red-500"></span><span>API Offline</span>';
}

async function renderOfflineQueueCounter() {
  const queue = await getOfflineQueue();
  $("offline-queue-counter").textContent = `Fila Offline: ${queue.length}`;
  $("btn-sync-garage").disabled = queue.length === 0;

  const resendBtn = $("btn-resend-last-batch");
  const hasLastBatch = (state.validatorCache.lastSyncedBatch || []).length > 0;
  resendBtn.classList.toggle("hidden", !hasLastBatch);
  resendBtn.classList.toggle("inline-flex", hasLastBatch);
}

function renderBusLinesSelect() {
  const select = $("validator-bus-line-select");
  if (!select || !state.busLines || state.busLines.length === 0) return;
  select.innerHTML = state.busLines
    .map(
      (line) =>
        `<option value="${escapeHtml(line.code)}" ${
          line.code === state.selectedBusLineCode ? "selected" : ""
        }>${escapeHtml(line.code)} — ${escapeHtml(line.name)} (${escapeHtml(
          formatBRL(line.full_fare_brl)
        )})</option>`
    )
    .join("");
}

function renderStatusIndicators() {
  $("validator-device-code-label").textContent = state.validator
    ? state.validator.device_code
    : "Sem terminal";

  const hotlistCount = (state.validatorCache.hotlistCardIds || []).length;
  $("validator-hotlist-meta").textContent = `Hotlist: ${hotlistCount} bloqueados`;

  const hasKey = Boolean(state.validatorCache.municipalPublicKeyPem);
  const keyMeta = $("municipal-key-meta");
  if (keyMeta) {
    keyMeta.textContent = hasKey ? "Chave Municipal: em cache" : "Chave Municipal: ausente";
  }

  // Airplane mode toggle & phone status bar
  $("toggle-airplane-mode").checked = Boolean(state.passengerAirplaneMode);
  const airAlert = $("airplane-mode-alert");
  airAlert.classList.toggle("hidden", !state.passengerAirplaneMode);
  airAlert.classList.toggle("flex", Boolean(state.passengerAirplaneMode));

  const netLabel = $("phone-network-label");
  if (netLabel) {
    netLabel.innerHTML = state.passengerAirplaneMode
      ? '<span class="text-amber-700 font-medium">Modo Avião</span>'
      : '<svg class="h-3 w-3 text-slate-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg><span>Wi-Fi</span>';
  }

  // 4G toggle
  $("toggle-validator-4g").checked = Boolean(state.validatorOnline);
  const label4g = $("label-4g-status");
  if (state.validatorOnline) {
    label4g.textContent = "Sinal 4G: Online";
    label4g.className = "text-emerald-700";
  } else {
    label4g.textContent = "Sinal 4G: Offline";
    label4g.className = "text-amber-700";
  }
}

async function renderPassengerPanel() {
  const select = $("passenger-resident-select");
  if (state.residents.length === 0) {
    select.innerHTML = '<option value="">Nenhum morador cadastrado</option>';
  } else {
    select.innerHTML = state.residents
      .map(
        (r) =>
          `<option value="${escapeHtml(r.id)}" ${
            r.id === state.selectedResidentId ? "selected" : ""
          }>${escapeHtml(r.full_name)} (${escapeHtml(r.cpf_masked)})</option>`
      )
      .join("");
  }

  const resident = getSelectedResident();
  const digitalCard = getLatestDigitalCard(resident);
  const physicalCard = getLatestPhysicalCard(resident);

  const cardVisual = $("digital-card-visual");
  cardVisual.classList.toggle("card-revoked", digitalCard?.status === "REVOKED");

  const statusPill = $("card-status-pill");

  if (!resident) {
    $("card-holder-name").textContent = "Nenhum morador selecionado";
    $("card-holder-cpf").textContent = "CPF: —";
    $("card-public-id-display").textContent = "MAC-??????";
    statusPill.textContent = "INATIVO";
    statusPill.className =
      "shrink-0 rounded-full bg-slate-200 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-slate-600";
    $("card-lease-expiry").textContent = "Lease: —";
    $("key-storage-status").textContent = "ECDSA P-256";
    $("physical-card-summary").textContent = "Não emitido";
    $("physical-card-status-badge").textContent = "—";
    $("physical-card-status-badge").className =
      "shrink-0 rounded-full bg-slate-200 px-2 py-0.5 text-[10px] font-semibold text-slate-600";
    $("btn-provision-digital").disabled = true;
    $("btn-renew-lease").disabled = true;
    $("btn-revoke-digital").disabled = true;
    return;
  }

  $("card-holder-name").textContent = resident.full_name;
  $("card-holder-cpf").textContent = `CPF: ${resident.cpf_masked}`;

  if (digitalCard) {
    $("card-public-id-display").textContent = digitalCard.card_public_id;
    $("card-lease-expiry").textContent = `Lease até ${formatShortDate(
      digitalCard.lease_expires_at
    )}`;
    if (digitalCard.status === "ACTIVE") {
      statusPill.textContent = "ATIVO";
      statusPill.className =
        "shrink-0 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-800";
    } else if (digitalCard.status === "REVOKED") {
      statusPill.textContent = "REVOGADO";
      statusPill.className =
        "shrink-0 rounded-full bg-red-100 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-red-700";
    } else {
      statusPill.textContent = digitalCard.status;
      statusPill.className =
        "shrink-0 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-800";
    }
    const storedKey = await getDeviceKey(digitalCard.id);
    $("key-storage-status").textContent = storedKey ? "P-256 • Local" : "Chave ausente";
  } else {
    $("card-public-id-display").textContent = "NÃO PROVISIONADO";
    $("card-lease-expiry").textContent = "Gere a credencial digital";
    $("key-storage-status").textContent = "ECDSA P-256";
    statusPill.textContent = resident.status === "ACTIVE" ? "PRONTO" : "PENDENTE";
    statusPill.className =
      "shrink-0 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-800";
  }

  if (physicalCard) {
    $("physical-card-summary").textContent = physicalCard.card_public_id;
    $("physical-card-status-badge").textContent =
      physicalCard.status === "ACTIVE" ? "ATIVO" : physicalCard.status;
    $("physical-card-status-badge").className =
      physicalCard.status === "ACTIVE"
        ? "shrink-0 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800"
        : "shrink-0 rounded-full bg-red-100 px-2 py-0.5 text-[10px] font-semibold text-red-700";
  } else {
    $("physical-card-summary").textContent = "Não emitido";
    $("physical-card-status-badge").textContent = "—";
    $("physical-card-status-badge").className =
      "shrink-0 rounded-full bg-slate-200 px-2 py-0.5 text-[10px] font-semibold text-slate-600";
  }

  $("btn-provision-digital").disabled = resident.status !== "ACTIVE";
  $("btn-renew-lease").disabled = !digitalCard || digitalCard.status !== "ACTIVE";
  $("btn-revoke-digital").disabled = !digitalCard || digitalCard.status === "REVOKED";
}

function renderAdminResidentsList() {
  const container = $("admin-residents-list");
  if (!container) return;
  $("residents-count-badge").textContent = `${state.residents.length} registro(s)`;

  if (state.residents.length === 0) {
    container.innerHTML =
      '<p class="py-8 text-center text-xs text-slate-400">Nenhum morador cadastrado nesta sessão. Cadastre ao lado ou clique em Inicializar Demo.</p>';
    return;
  }

  container.innerHTML = state.residents
    .map((r) => {
      const isSelected = r.id === state.selectedResidentId;
      const statusBadge =
        r.status === "ACTIVE"
          ? "bg-emerald-50 text-emerald-700 border-emerald-200"
          : r.status === "PENDING_APPROVAL"
          ? "bg-amber-50 text-amber-700 border-amber-200"
          : "bg-red-50 text-red-700 border-red-200";
      const sanctionBadge =
        r.sanction_status === "NONE"
          ? "bg-slate-100 text-slate-500 border-slate-200"
          : r.sanction_status === "WARNING"
          ? "bg-amber-50 text-amber-700 border-amber-200"
          : "bg-red-600 text-white border-red-600";

      const physText = (r.physicalCards || [])
        .map((c) => `${c.card_public_id} (${c.status})`)
        .join(", ");
      const digText = (r.digitalCards || [])
        .map((c) => `${c.card_public_id} (${c.status})`)
        .join(", ");

      return `
        <div class="rounded-xl border ${
          isSelected ? "border-blue-300 bg-blue-50/25" : "border-slate-200 bg-white"
        } p-4 text-xs">
          <div class="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-semibold text-slate-900">${escapeHtml(r.full_name)}</span>
                <span class="font-mono-tech text-xs text-slate-500">${escapeHtml(
                  r.cpf_masked
                )}</span>
                <span class="rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusBadge}">${escapeHtml(
        r.status
      )}</span>
                <span class="rounded-full border px-2 py-0.5 text-[10px] font-semibold ${sanctionBadge}">Sanção: ${escapeHtml(
        r.sanction_status
      )}</span>
              </div>
              <div class="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                <span>Comprovante: ${escapeHtml(formatDateOnly(r.residence_proof_issued_at))}</span>
                <span>Físico: <strong class="font-mono-tech font-medium text-slate-700">${escapeHtml(
                  physText || "—"
                )}</strong></span>
                <span>Digital: <strong class="font-mono-tech font-medium text-slate-700">${escapeHtml(
                  digText || "—"
                )}</strong></span>
              </div>
            </div>

            <button
              type="button"
              data-action="select-resident"
              data-id="${escapeHtml(r.id)}"
              class="rounded-lg border ${
                isSelected
                  ? "border-blue-700 bg-blue-700 text-white"
                  : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
              } px-2.5 py-1 text-[11px] font-medium transition"
            >
              ${isSelected ? "Ativo no App" : "Selecionar no App"}
            </button>
          </div>

          <div class="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3">
            ${
              r.status === "PENDING_APPROVAL"
                ? `<button type="button" data-action="approve-resident" data-id="${escapeHtml(
                    r.id
                  )}" class="rounded-lg bg-emerald-700 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-800">Aprovar Cadastro</button>`
                : ""
            }
            ${
              r.status === "ACTIVE"
                ? `<button type="button" data-action="issue-physical" data-id="${escapeHtml(
                    r.id
                  )}" class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-[11px] font-medium text-slate-800 hover:bg-slate-50">Emitir Físico</button>`
                : ""
            }
            <div class="ml-auto flex items-center gap-1.5">
              <select
                data-sanction-select="${escapeHtml(r.id)}"
                class="rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-[11px] text-slate-700 focus:border-blue-600 focus:outline-none"
              >
                <option value="WARNING">Advertência</option>
                <option value="SUSPENDED">Suspender</option>
                <option value="PERMANENTLY_BANNED">Banimento definitivo</option>
              </select>
              <button
                type="button"
                data-action="apply-sanction"
                data-id="${escapeHtml(r.id)}"
                class="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-red-700 hover:border-red-200 hover:bg-red-50"
              >
                Aplicar Sanção
              </button>
            </div>
          </div>
        </div>
      `;
    })
    .join("");
}

async function renderAll() {
  renderStatusIndicators();
  renderBusLinesSelect();
  await renderPassengerPanel();
  renderAdminResidentsList();
  renderDriverBar();
  await renderOfflineQueueCounter();
  if (state.validatorCache.lastSyncSummary) {
    renderSyncSummary(state.validatorCache.lastSyncSummary);
  }
}

// ---------------------------------------------------------------------------
// Events & Initialization
// ---------------------------------------------------------------------------

function wireEvents() {
  // Tabs
  document.querySelectorAll("button[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Header actions
  $("btn-quick-setup").addEventListener("click", runQuickDemoSetup);
  $("btn-reset-session").addEventListener("click", async () => {
    clearDriverCountdown();
    pendingValidation = null;
    techLogEntries = [];
    await resetSimulatorStorage();
    state = createDefaultState();
    setLcdDisplay({ variant: "idle" });
    setTechDrawerOpen(false);
    renderTechLogs();
    await renderAll();
    showToast("Sessão local, chaves do IndexedDB e fila offline limpas.", "info");
  });

  // Tech drawer toggle
  $("btn-toggle-tech-drawer").addEventListener("click", () => {
    const content = $("tech-drawer-content");
    setTechDrawerOpen(content.classList.contains("hidden"));
  });

  // Passenger panel
  $("toggle-airplane-mode").addEventListener("change", (e) => {
    state.passengerAirplaneMode = e.target.checked;
    persist();
    renderStatusIndicators();
    showToast(
      state.passengerAirplaneMode
        ? "Modo Avião ativado: chamadas HTTP do passageiro bloqueadas; assinatura ECDSA P-256 continua local."
        : "Modo Avião desativado.",
      state.passengerAirplaneMode ? "warning" : "info"
    );
  });

  $("passenger-resident-select").addEventListener("change", async (e) => {
    state.selectedResidentId = e.target.value || null;
    persist();
    await renderAll();
    if (activeTab === "audit" && !state.passengerAirplaneMode) {
      await refreshResidentHistory();
    }
  });

  $("btn-provision-digital").addEventListener("click", () =>
    provisionDigitalCardForSelectedResident()
  );
  $("btn-renew-lease").addEventListener("click", renewLeaseForSelectedResident);
  $("btn-revoke-digital").addEventListener("click", revokeDigitalCardForSelectedResident);

  // Validator panel
  $("toggle-validator-4g").addEventListener("change", (e) => {
    state.validatorOnline = e.target.checked;
    persist();
    renderStatusIndicators();
    if (!pendingValidation) {
      setLcdDisplay({
        variant: "idle",
        main: "APROXIME O CARTÃO",
        sub: state.validatorOnline ? "Terminal online" : "Validação local Web Crypto",
        footerRight: state.validatorOnline ? "IDLE" : "OFFLINE",
      });
    }
    appendValidatorLog(
      state.validatorOnline
        ? "Sinal 4G restabelecido no ônibus (modo ONLINE)."
        : "Sinal 4G perdido (modo OFFLINE — Web Crypto + Store-and-Forward).",
      state.validatorOnline ? "ok" : "warn"
    );
  });

  $("validator-bus-line-select").addEventListener("change", (e) => {
    state.selectedBusLineCode = e.target.value;
    persist();
    if (!pendingValidation) setLcdDisplay({ variant: "idle" });
  });

  $("btn-tap-digital").addEventListener("click", () => handleValidatorTap("DIGITAL"));
  $("btn-tap-physical").addEventListener("click", () => handleValidatorTap("PHYSICAL"));
  $("btn-driver-confirm").addEventListener("click", handleDriverConfirm);
  $("btn-driver-cancel").addEventListener("click", handleDriverCancel);
  $("btn-download-hotlist").addEventListener("click", handleDownloadHotlist);

  $("btn-sync-garage").addEventListener("click", async () => {
    const queue = await getOfflineQueue();
    await sendBatchToSyncEndpoint(queue, { removeFromQueue: true });
  });

  $("btn-resend-last-batch").addEventListener("click", async () => {
    const batch = state.validatorCache.lastSyncedBatch || [];
    await sendBatchToSyncEndpoint(batch, { removeFromQueue: false });
  });

  const clearLogs = () => {
    techLogEntries = [];
    renderTechLogs();
  };
  $("btn-clear-validator-log").addEventListener("click", clearLogs);
  $("btn-clear-audit-tech-log").addEventListener("click", clearLogs);

  // Casa do Cartão (Tab 2)
  $("btn-generate-cpf").addEventListener("click", () => {
    $("input-resident-cpf").value = generateValidCpf(true);
  });
  $("input-proof-date").addEventListener("change", updateProof90DayIndicator);
  $("form-register-resident").addEventListener("submit", handleRegisterResidentSubmit);
  $("form-submit-reactivation").addEventListener("submit", handleSubmitReactivation);

  $("admin-residents-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;

    if (action === "select-resident") {
      state.selectedResidentId = id;
      persist();
      await renderAll();
      showToast("Morador selecionado no dispositivo do passageiro.", "info");
    } else if (action === "approve-resident") {
      await handleApproveResident(id);
    } else if (action === "issue-physical") {
      await handleIssuePhysicalCard(id);
    } else if (action === "apply-sanction") {
      const select = document.querySelector(`select[data-sanction-select="${id}"]`);
      if (select) await handleSanctionResident(id, select.value);
    }
  });

  $("admin-reactivations-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-react-action]");
    if (!btn) return;
    await handleReviewReactivation(btn.dataset.reactId, btn.dataset.reactAction);
  });

  $("filter-reactivation-status").addEventListener("change", refreshReactivationQueue);
  $("btn-refresh-reactivations").addEventListener("click", refreshReactivationQueue);

  // Audit & Logs (Tab 3)
  $("btn-refresh-history").addEventListener("click", refreshResidentHistory);
  $("filter-audit-entity").addEventListener("change", refreshAuditLogs);
  $("btn-refresh-audit-logs").addEventListener("click", refreshAuditLogs);

  $("admin-audit-logs-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-toggle-detail]");
    if (!btn) return;
    const targetRow = $(btn.dataset.toggleDetail);
    if (!targetRow) return;
    const willOpen = targetRow.classList.contains("hidden");
    targetRow.classList.toggle("hidden", !willOpen);
    btn.textContent = willOpen ? "Ocultar" : "Detalhes";
  });
}

async function init() {
  updatePhoneClock();
  setInterval(updatePhoneClock, 30000);

  const webCryptoPill = $("webcrypto-status-pill");
  try {
    assertWebCryptoAvailable();
    if (webCryptoPill) {
      webCryptoPill.textContent = "Web Crypto P-256";
      webCryptoPill.className = "shrink-0 font-mono-tech text-[10px] text-emerald-700";
    }
  } catch {
    if (webCryptoPill) {
      webCryptoPill.textContent = "Web Crypto indisponível";
      webCryptoPill.className = "shrink-0 font-mono-tech text-[10px] text-red-700";
    }
  }

  $("input-resident-cpf").value = generateValidCpf(true);
  $("input-proof-date").value = daysAgoIso(15);
  $("input-react-proof-date").value = daysAgoIso(5);
  updateProof90DayIndicator();

  wireEvents();
  await checkApiHealth();
  await renderAll();
  renderTechLogs();

  if (!pendingValidation) {
    setLcdDisplay({ variant: "idle" });
  }
}

init();
