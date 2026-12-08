/* ==========================================================================
   Ordem de Arkan - Ficha de Agente (script.js)
   Segurança front-end (XSS, Prototype Pollution, validação de faixa/tipo,
   anti-spam de escrita, higiene de sessão, isTrusted guard e console guard)
   + Firebase Authentication & Cloud Firestore + Persistência de Sessão Estável
   + Diagnóstico Detalhado de Erros em Tempo Real (Firebase, Rede e Runtime)
   + Sessão Offline/Local temporária + Múltiplas Fichas por Conta
   + Hexágono Visual Interativo de Nen (100%, 80%, 60%, 40%)
   + Catálogo de Habilidades (Hatsu) e Princípios com gasto automático de PE
   + Cálculo Automático de Status (Vida, PE, Sanidade, Defesa) com edição manual
   + Alerta de Sobrecarga e redutor automático (-5) nas perícias com (*)
   + Exportar e Importar JSON / Impressão PDF para jogadores e modo offline
   + Loja e Banco da Guilda (Gastar Moedas e catálogo rápido de itens)
   + Nota de Atualizações para todos (incluindo Admin) com dispensa por versão
   + Modo Administrador por UID (exclusivo) + Recado por UID e para Todos (/todos)
   + Comando /removertodos para limpar avisos de todos os usuários de uma vez
   + Entrega em Tempo Real (onSnapshot) sem recarregar a página + Fila Segura
   + Canal de Suporte + ntfy.sh + Estados em Espera / Executando + Cronômetros ao Vivo
   + Timer Animado no Topo (Dados do Agente) + Mensagens Automáticas (30 min em Concluído)
   + Tabela de Usuários Online + Chamados (Em espera / Executando / Concluir / Excluir)
   Criador: Lucas Ramalho Gavasso Trizote
   ========================================================================== */

"use strict";

const FIREBASE_CONFIG = Object.freeze({
  apiKey: "AIzaSyDnzpJLFYXxesm6ajmyfZW3CnxeEe9zol4",
  authDomain: "rpg-9ffa7.firebaseapp.com",
  projectId: "rpg-9ffa7",
  storageBucket: "rpg-9ffa7.firebasestorage.app",
  messagingSenderId: "937768309919",
  appId: "1:937768309919:web:d2af2a5247b4465ed97eaa"
});

const NTFY_CONFIG = Object.freeze({
  baseUrl: "https://ntfy.sh",
  topic: "arkan-chamados-9x8k2p"
});

const STORAGE_KEYS = Object.freeze({
  LOCAL_SHEET: "ordem_de_arkan_agente_v1",
  COOKIE_CONSENT: "ordem_de_arkan_lgpd_v1",
  ADMIN_TARGET_UID: "ordem_de_arkan_admin_target_uid_v1",
  ADMIN_RECENT_UIDS: "ordem_de_arkan_admin_recent_uids_v1",
  DISMISSED_RELEASE_NOTE: "ordem_de_arkan_dismissed_release_v3",
  SUPPORT_TICKETS: "ordem_de_arkan_support_tickets_v1"
});

const SITE_RELEASE_NOTE = Object.freeze({
  version: "2026-12-07-v3",
  title: "Novidades da Atualização",
  subtitle: "Dezembro de 2026",
  items: Object.freeze([
    "Guias e seções independentes: sem troca ou interligação automática ao rolar a tela.",
    "Nota de atualizações exibida corretamente na sessão com dispensa por versão."
  ])
});

const ADMIN_UID = "TcudbnuOMcTySJWhz0JHaNDuNU22";
const UID_REGEX = /^[a-zA-Z0-9_-]{10,128}$/;
const ADMIN_NOTICE_FIELD_KEY = "id:admin_recado_payload";
const MULTI_SLOTS_FIELD_KEY = "id:multi_fichas_registry";
const PRESENCE_FIELD_KEY = "id:presenca_online_meta";
const SUPPORT_FIELD_KEY = "id:suporte_chamados_meta";
const MAX_ACCOUNT_SLOTS = 8;
const MAX_NOTICE_HOURS = 24;
const MAX_NOTICE_MINUTES = MAX_NOTICE_HOURS * 60;
const COMPLETED_NOTICE_DURATION_MS = 30 * 60 * 1000;
const MAX_RECENT_UIDS = 6;
const MAX_ADMIN_LOGS = 25;
const OVERLOAD_SKILL_PENALTY = -5;
const ONLINE_WINDOW_MS = 3 * 60 * 1000;
const HEARTBEAT_INTERVAL_MS = 60 * 1000;

const NEN_RING_ORDER = Object.freeze([
  "reforco",
  "emissao",
  "manipulacao",
  "especializacao",
  "materializacao",
  "transformacao"
]);

const NEN_LABELS = Object.freeze({
  reforco: "Reforço",
  emissao: "Emissão",
  manipulacao: "Manipulação",
  especializacao: "Especialização",
  materializacao: "Materialização",
  transformacao: "Transformação"
});

const GUILD_SHOP_CATALOG = Object.freeze([
  { id: "kit-medico", name: "Kit Médico de Campo", category: 1, space: 1, price: 25, desc: "Suprimentos para Medicina" },
  { id: "kit-pericia", name: "Kit de Perícia Tático", category: 1, space: 1, price: 30, desc: "Ferramentas para testes com #" },
  { id: "corda-gancho", name: "Corda Tática e Gancho", category: 0, space: 1, price: 15, desc: "Auxílio em escalada e Atletismo" },
  { id: "comunicador", name: "Comunicador Criptografado", category: 1, space: 0, price: 40, desc: "Rádio de curto/médio alcance" },
  { id: "estimulante", name: "Tônico Revitalizante", category: 2, space: 1, price: 60, desc: "Recuperação emergencial de vigor" }
]);

const ADMIN_COMMAND_CATALOG = Object.freeze([
  { cmd: "/uid", syntax: "/uid <UID>", desc: "Carregar ou trocar UID alvo" },
  { cmd: "/minha", syntax: "/minha", desc: "Voltar para a própria ficha" },
  { cmd: "/recado", syntax: "/recado <min> <texto>", desc: "Enviar recado ao UID alvo (até 24h)" },
  { cmd: "/urgente", syntax: "/urgente <min> <texto>", desc: "Enviar recado urgente ao UID alvo" },
  { cmd: "/todos", syntax: "/todos <min> <texto>", desc: "Enviar recado a todos os jogadores" },
  { cmd: "/remover", syntax: "/remover", desc: "Remover recado ativo do alvo" },
  { cmd: "/removertodos", syntax: "/removertodos", desc: "Remover recado de todos os usuários de uma vez" },
  { cmd: "/ler", syntax: "/ler [on|off]", desc: "Alternar modo somente leitura" },
  { cmd: "/stats", syntax: "/stats", desc: "Ajustar Nível, Rank e Espaços" },
  { cmd: "/modelo", syntax: "/modelo [iniciante|veterano|elite]", desc: "Clonar modelo base na ficha" },
  { cmd: "/diff", syntax: "/diff", desc: "Ver alterações pendentes" },
  { cmd: "/json", syntax: "/json", desc: "Exportar ou importar JSON" },
  { cmd: "/log", syntax: "/log", desc: "Ver log da sessão do admin" },
  { cmd: "/ajuda", syntax: "/ajuda", desc: "Listar todos os comandos" }
]);

const NOTICE_DURATION_PRESETS = Object.freeze([
  { minutes: 15, label: "15 minutos" },
  { minutes: 30, label: "30 minutos" },
  { minutes: 60, label: "1 hora (60 min)" },
  { minutes: 360, label: "6 horas" },
  { minutes: 720, label: "12 horas" },
  { minutes: 1440, label: "24 horas (máx.)" }
]);

const SHEET_TEMPLATES = Object.freeze({
  iniciante: Object.freeze({
    label: "Agente Iniciante (Nv 1 / Rank E)",
    fields: Object.freeze({
      "id:nv-val": "1",
      "id:rank-val": "E",
      "id:espacos-max": "5",
      "id:attr-agi": "1",
      "id:attr-for": "1",
      "id:attr-ca": "1",
      "id:attr-int": "1",
      "id:attr-vig": "1",
      "id:def-total": "11",
      "id:def-esquiva": "11",
      "id:def-deslocamento": "9"
    })
  }),
  veterano: Object.freeze({
    label: "Agente Veterano (Nv 10 / Rank C)",
    fields: Object.freeze({
      "id:nv-val": "10",
      "id:rank-val": "C",
      "id:espacos-max": "10",
      "id:attr-agi": "3",
      "id:attr-for": "2",
      "id:attr-ca": "3",
      "id:attr-int": "2",
      "id:attr-vig": "3",
      "id:def-total": "14",
      "id:def-esquiva": "14",
      "id:def-deslocamento": "10"
    })
  }),
  elite: Object.freeze({
    label: "Agente Elite / NPC Chefe (Nv 25 / Rank A)",
    fields: Object.freeze({
      "id:nv-val": "25",
      "id:rank-val": "A",
      "id:espacos-max": "18",
      "id:attr-agi": "5",
      "id:attr-for": "4",
      "id:attr-ca": "6",
      "id:attr-int": "4",
      "id:attr-vig": "5",
      "id:def-total": "18",
      "id:def-esquiva": "18",
      "id:def-deslocamento": "12"
    })
  })
});

const FORBIDDEN_KEYS = Object.freeze(["__proto__", "constructor", "prototype"]);
const FIRESTORE_COLLECTION = "fichas_ordem_arkan";
const FIREBASE_SDK_VERSION = "10.14.1";
const MIN_CLOUD_SAVE_INTERVAL_MS = 1200;

const TRACKED_SECTIONS = Object.freeze([
  { id: "dados-agente", label: "Dados do Agente" },
  { id: "equipamentos-habilidades", label: "Equipamentos e Habilidades" },
  { id: "historico", label: "Histórico" },
  { id: "guilda", label: "Guilda" },
  { id: "privacidade-lgpd", label: "Privacidade (LGPD)" }
]);

const NEN_CATEGORIES_MAP = Object.freeze({
  reforco: "reforco",
  emissao: "emissao",
  transformacao: "transformacao",
  materializacao: "materializacao",
  manipulacao: "manipulacao",
  especializacao: "especializacao"
});

const SKILL_GRADE_BONUS = Object.freeze({
  destreinado: 0,
  treinado: 5,
  veterano: 10,
  expert: 15
});

const ATTR_LABEL_TO_INPUT_ID = Object.freeze({
  agilidade: "attr-agi",
  agi: "attr-agi",
  forca: "attr-for",
  "força": "attr-for",
  for: "attr-for",
  ca: "attr-ca",
  aura: "attr-ca",
  intelecto: "attr-int",
  int: "attr-int",
  vigor: "attr-vig",
  vig: "attr-vig"
});

const ALLOWED_RANKS = Object.freeze(["E", "D", "C", "B", "A", "S", "SS", "SSS"]);

const NUMERIC_BOUNDS = Object.freeze({
  "nv-val": { min: 1, max: 99, fallback: "1" },
  "espacos-max": { min: 0, max: 200, fallback: "5" },
  "def-total": { min: 0, max: 999, fallback: "11" },
  "def-esquiva": { min: 0, max: 999, fallback: "11" },
  "def-deslocamento": { min: 0, max: 999, fallback: "9" },
  "attr-agi": { min: -20, max: 99, fallback: "1" },
  "attr-for": { min: -20, max: 99, fallback: "1" },
  "attr-ca": { min: -20, max: 99, fallback: "1" },
  "attr-int": { min: -20, max: 99, fallback: "1" },
  "attr-vig": { min: -20, max: 99, fallback: "1" }
});

const uidWriteQueues = new Map();

function createDefaultAccountSlots() {
  return {
    activeSlotId: "slot-1",
    slots: {
      "slot-1": { name: "Agente Principal", fields: createSafeRecord() }
    }
  };
}

const state = {
  sessionGen: 0,
  isSwitchingSession: false,
  user: null,
  offlineMode: false,
  firebaseReady: false,
  _authListenerAttached: false,
  auth: null,
  db: null,
  firebaseModules: null,
  noticeUnsubscribe: null,
  listenedNoticeUid: "",
  authMode: "login",
  showPassword: false,
  cookieConsentAccepted: false,
  activeSectionId: "dados-agente",
  nenCategory: "",
  themeRafId: null,
  saveTimer: null,
  heartbeatTimer: null,
  ticketClockTimer: null,
  isSaving: false,
  isDeleting: false,
  isSubmittingSupport: false,
  lastSavedSnapshot: "",
  baselineFields: createSafeRecord(),
  lastCloudWriteAt: 0,
  lastErrorLog: [],
  adminTargetUid: "",
  adminRecentUids: [],
  adminReadOnly: false,
  adminLogs: [],
  adminActiveCommand: "",
  adminAllCommandsActive: false,
  adminDraftUid: "",
  adminDraftNoticeText: "",
  adminDraftNoticeMinutes: MAX_NOTICE_MINUTES,
  adminDraftNoticePriority: "normal",
  adminDraftNv: "1",
  adminDraftRank: "E",
  adminDraftSlots: "5",
  adminDraftTemplate: "iniciante",
  adminDraftJson: "",
  adminDiffText: "",
  activeNotice: null,
  noticeExpiryTimer: null,
  ticketAutoNotice: null,
  ticketAutoNoticeTimer: null,
  nenAbilities: [],
  lastAbilityFeedback: createSafeRecord(),
  supportTickets: [],
  adminInboxTickets: [],
  accountSlots: createDefaultAccountSlots()
};

function bumpSessionGeneration() {
  state.sessionGen += 1;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }
  stopNoticeRealtimeListener();
  stopPresenceHeartbeat();
  return state.sessionGen;
}

function resetSessionScopedState() {
  state.accountSlots = createDefaultAccountSlots();
  state.supportTickets = [];
  state.adminInboxTickets = [];
  state.lastAbilityFeedback = createSafeRecord();
  state.adminTargetUid = "";
  state.adminDraftUid = "";
  state.adminReadOnly = false;
  state.adminActiveCommand = "";
  state.adminAllCommandsActive = false;
  state.adminDiffText = "";
  state.adminDraftJson = "";
  state.ticketAutoNotice = null;
  if (state.ticketAutoNoticeTimer) {
    clearTimeout(state.ticketAutoNoticeTimer);
    state.ticketAutoNoticeTimer = null;
  }
  state.activeNotice = null;
  if (state.noticeExpiryTimer) {
    clearTimeout(state.noticeExpiryTimer);
    state.noticeExpiryTimer = null;
  }
  state.lastSavedSnapshot = "";
  state.lastCloudWriteAt = 0;
  captureBaselineFields(createSafeRecord());
  try {
    sessionStorage.removeItem(STORAGE_KEYS.SUPPORT_TICKETS);
    sessionStorage.removeItem(STORAGE_KEYS.ADMIN_TARGET_UID);
  } catch {
    // Ignora falha de storage
  }
  syncSlotDropdownUI();
  renderUserSupportTickets();
  renderTopTicketTimerAndAutoNotice();
  renderPlayerNoticeBanner();
  renderAdminSupportInbox([]);
}

function isForbiddenKey(key) {
  return typeof key !== "string" || FORBIDDEN_KEYS.includes(key.toLowerCase());
}

function createSafeRecord() {
  return Object.create(null);
}

function sanitizeText(value, maxLength = 5000) {
  if (typeof value !== "string") return "";
  return value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/<\s*\/?\s*script\b[^>]*>/gi, "")
    .replace(/javascript\s*:/gi, "")
    .slice(0, maxLength);
}

function sanitizeSingleLine(value, maxLength = 250) {
  return sanitizeText(value, maxLength).replace(/[\r\n]+/g, " ").trim();
}

function isValidFieldKey(key) {
  if (typeof key !== "string" || isForbiddenKey(key)) return false;
  return /^(id:[a-zA-Z0-9_-]{1,64}|idx:\d{1,5})$/.test(key);
}

function normalizeNumericValue(id, rawValue) {
  const trimmed = sanitizeSingleLine(String(rawValue ?? ""), 24);
  if (trimmed === "") return "";

  const parsed = Number(trimmed.replace(",", "."));
  if (!Number.isFinite(parsed)) {
    return Object.prototype.hasOwnProperty.call(NUMERIC_BOUNDS, id)
      ? NUMERIC_BOUNDS[id].fallback
      : "0";
  }

  const intVal = Math.trunc(parsed);
  if (Object.prototype.hasOwnProperty.call(NUMERIC_BOUNDS, id)) {
    const { min, max } = NUMERIC_BOUNDS[id];
    return String(Math.min(max, Math.max(min, intVal)));
  }

  return String(Math.min(999999, Math.max(-999999, intVal)));
}

function normalizeRankValue(rawValue) {
  const clean = sanitizeSingleLine(String(rawValue ?? ""), 6).toUpperCase();
  if (!clean) return "E";
  return ALLOWED_RANKS.includes(clean) ? clean : clean.slice(0, 4);
}

function normalizeControlValue(ctrl, rawValue) {
  if (!ctrl) return "";
  if (ctrl.id === "rank-val") {
    return normalizeRankValue(rawValue);
  }
  if (ctrl.id === "habilidades-nen-json") {
    return sanitizeText(String(rawValue ?? "[]"), 30000);
  }
  if (ctrl.type === "number") {
    return normalizeNumericValue(ctrl.id || "", rawValue);
  }
  if (ctrl.tagName === "TEXTAREA") {
    return sanitizeText(String(rawValue ?? ""), 10000);
  }
  return sanitizeSingleLine(String(rawValue ?? ""), 400);
}

function renderSafeText(element, text, maxLength = 220) {
  if (!element) return;
  element.textContent = sanitizeSingleLine(text, maxLength);
}

function hardenExternalLinks() {
  const links = document.querySelectorAll('a[target="_blank"]');
  links.forEach((link) => {
    const currentRel = (link.getAttribute("rel") || "").split(/\s+/).filter(Boolean);
    if (!currentRel.includes("noopener")) currentRel.push("noopener");
    if (!currentRel.includes("noreferrer")) currentRel.push("noreferrer");
    link.setAttribute("rel", currentRel.join(" "));
  });
}

function clearAuthSensitiveInputs() {
  const emailEl = document.getElementById("auth-email");
  const passEl = document.getElementById("auth-password");
  if (emailEl) emailEl.value = "";
  if (passEl) passEl.value = "";
  state.showPassword = false;
  updatePasswordVisibilityUI();
}

function initConsoleSecurityGuard() {
  try {
    const warnStyle = "color: #ffd966; font-size: 13px; font-weight: bold;";
    const bodyStyle = "color: #e4e4ec; font-size: 12px;";
    console.warn("%cAVISO DE SEGURANÇA - ORDEM DE ARKAN", warnStyle);
    console.log(
      "%cNão cole ou execute códigos desconhecidos no console. Isso pode alterar sua ficha ou comprometer sua sessão.",
      bodyStyle
    );
  } catch {
    // Ignora caso console esteja restrito
  }
}

/* --------------------------------------------------------------------------
   Sistema de Diagnóstico e Exibição Detalhada de Erros (Firebase / JS / Rede)
   -------------------------------------------------------------------------- */
function extractErrorDetails(err) {
  if (!err) {
    return { code: "unknown", message: "Erro desconhecido sem detalhes." };
  }
  if (typeof err === "string") {
    return { code: "error", message: sanitizeSingleLine(err, 300) };
  }
  const code = typeof err.code === "string" && err.code.trim()
    ? sanitizeSingleLine(err.code, 80)
    : (typeof err.name === "string" && err.name.trim() ? sanitizeSingleLine(err.name, 80) : "runtime-error");
  const message = typeof err.message === "string" && err.message.trim()
    ? sanitizeSingleLine(err.message, 320)
    : "Falha sem mensagem descritiva.";
  return { code, message };
}

function formatDetailedErrorMessage(contextLabel, err, extraMeta = "") {
  const { code, message } = extractErrorDetails(err);
  const uidInfo = state.user?.uid ? `UID: ${state.user.uid}` : "Sem usuário autenticado";

  let friendlyHint = "";
  if (navigator.onLine === false || code === "offline-browser") {
    friendlyHint = "Sem conexão com a internet no navegador.";
  } else if (code === "permission-denied" || code === "firestore/permission-denied") {
    friendlyHint = "Permissão negada nas regras do Firestore (verifique regras, UID ou tamanho/campos do documento).";
  } else if (code === "unauthenticated" || code === "firestore/unauthenticated") {
    friendlyHint = "Sessão expirada ou usuário não autenticado no Firebase.";
  } else if (code === "unavailable" || code === "deadline-exceeded") {
    friendlyHint = "Servidor do Firestore temporariamente indisponível ou tempo esgotado.";
  } else if (code === "invalid-argument" || code === "resource-exhausted") {
    friendlyHint = "Dados inválidos ou tamanho do documento excedeu o limite permitido.";
  } else if (code === "failed-precondition") {
    friendlyHint = "Pré-condição pendente no Firestore.";
  } else if (code.startsWith("auth/")) {
    friendlyHint = mapFirebaseAuthError(err);
  } else {
    friendlyHint = "Falha durante a operação.";
  }

  const parts = [
    `[${contextLabel}] ${friendlyHint}`,
    `Código: ${code}`,
    `Detalhe: ${message}`,
    uidInfo
  ];
  if (extraMeta) {
    parts.push(sanitizeSingleLine(extraMeta, 140));
  }
  return parts.join(" | ");
}

function ensureErrorDiagnosticBox() {
  if (document.getElementById("debug-error-box")) return;
  const statusBanner = document.getElementById("status-banner");
  const mainEl = document.querySelector("main.container");
  const parent = statusBanner && statusBanner.parentNode ? statusBanner.parentNode : mainEl;
  if (!parent) return;

  const box = document.createElement("div");
  box.id = "debug-error-box";
  box.hidden = true;
  box.setAttribute("role", "alert");
  box.style.cssText = [
    "margin: 8px 0 14px",
    "padding: 12px 14px",
    "border-radius: 10px",
    "border: 1px solid rgba(255, 107, 107, 0.75)",
    "background: rgba(54, 18, 24, 0.96)",
    "color: #ffd6d6",
    "font-size: 12.5px",
    "line-height: 1.45"
  ].join(";");

  const header = document.createElement("div");
  header.style.cssText = "display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px;";

  const title = document.createElement("strong");
  title.textContent = "Registro Técnico de Erros Detectados";
  title.style.color = "#ff8a80";

  const actions = document.createElement("div");
  actions.style.cssText = "display: flex; gap: 6px;";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.textContent = "Copiar erros";
  copyBtn.style.cssText = "padding: 4px 8px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.28); background: rgba(0,0,0,0.3); color: #fff; font-size: 11px; cursor: pointer;";
  copyBtn.addEventListener("click", async () => {
    const text = state.lastErrorLog.join("\n");
    try {
      await navigator.clipboard.writeText(text);
      copyBtn.textContent = "Copiado!";
      setTimeout(() => { copyBtn.textContent = "Copiar erros"; }, 1800);
    } catch {
      // Ignora se bloqueado
    }
  });

  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.textContent = "Limpar";
  clearBtn.style.cssText = "padding: 4px 8px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.28); background: transparent; color: #ffd6d6; font-size: 11px; cursor: pointer;";
  clearBtn.addEventListener("click", () => {
    state.lastErrorLog = [];
    box.hidden = true;
  });

  actions.appendChild(copyBtn);
  actions.appendChild(clearBtn);
  header.appendChild(title);
  header.appendChild(actions);

  const list = document.createElement("ul");
  list.id = "debug-error-list";
  list.style.cssText = "margin: 0; padding-left: 18px; word-break: break-word; font-family: monospace; font-size: 11.5px;";

  box.appendChild(header);
  box.appendChild(list);

  if (statusBanner && statusBanner.parentNode === parent) {
    parent.insertBefore(box, statusBanner.nextSibling);
  } else {
    parent.prepend(box);
  }
}

function recordTechnicalError(contextLabel, err, extraMeta = "") {
  const formatted = formatDetailedErrorMessage(contextLabel, err, extraMeta);
  const timeStr = new Date().toLocaleTimeString("pt-BR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
  const entry = `[${timeStr}] ${formatted}`;

  try {
    console.error("[Ordem de Arkan - Erro]", entry, err);
  } catch {
    // Ignora
  }

  state.lastErrorLog = [entry, ...state.lastErrorLog].slice(0, 12);

  ensureErrorDiagnosticBox();
  const box = document.getElementById("debug-error-box");
  const list = document.getElementById("debug-error-list");
  if (box && list) {
    list.innerHTML = "";
    state.lastErrorLog.forEach((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      li.style.marginBottom = "4px";
      list.appendChild(li);
    });
    box.hidden = false;
  }

  return formatted;
}

function initGlobalErrorHandlers() {
  window.addEventListener("error", (event) => {
    const errObj = event.error || {
      code: "window-error",
      message: `${event.message || "Erro de script"} (${event.filename || "arquivo"}:${event.lineno || 0})`
    };
    const msg = recordTechnicalError("Erro de Script", errObj);
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
  });

  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason || { code: "unhandled-promise", message: "Promessa rejeitada sem tratamento." };
    const msg = recordTechnicalError("Erro Assíncrono", reason);
    setStatusBanner(msg, "error");
  });
}

/* --------------------------------------------------------------------------
   Fila Serializada de Escrita por UID (Evita Condição de Corrida)
   -------------------------------------------------------------------------- */
function enqueueFirestoreWrite(uid, taskFn) {
  const cleanUid = sanitizeTargetUid(uid) || "__global__";
  const prev = uidWriteQueues.get(cleanUid) || Promise.resolve();
  const next = prev
    .catch(() => {})
    .then(() => taskFn());

  uidWriteQueues.set(
    cleanUid,
    next.finally(() => {
      if (uidWriteQueues.get(cleanUid) === next) {
        uidWriteQueues.delete(cleanUid);
      }
    })
  );

  return next;
}

async function patchDocumentFieldsSafe(targetUid, mutateFieldsFn, deleteKeys = []) {
  const cleanUid = sanitizeTargetUid(targetUid);
  if (!cleanUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    throw Object.assign(new Error("Firestore indisponível ou UID inválido."), { code: "firestore-unavailable" });
  }

  return enqueueFirestoreWrite(cleanUid, async () => {
    const { doc, getDoc, setDoc } = state.firebaseModules.firestoreMod;
    const docRef = doc(state.db, FIRESTORE_COLLECTION, cleanUid);
    const snap = await getDoc(docRef);
    const existingFields =
      snap.exists() && snap.data() && snap.data().fields && typeof snap.data().fields === "object"
        ? snap.data().fields
        : createSafeRecord();

    const nextFields = createSafeRecord();
    Object.entries(existingFields).forEach(([k, v]) => {
      if (isValidFieldKey(k) && !deleteKeys.includes(k)) {
        nextFields[k] = v;
      }
    });

    if (typeof mutateFieldsFn === "function") {
      mutateFieldsFn(nextFields);
    }

    await setDoc(docRef, {
      fields: nextFields,
      atualizadoEm: new Date().toISOString()
    });

    return nextFields;
  });
}

/* --------------------------------------------------------------------------
   Notificações ntfy.sh ao Abrir Chamado
   -------------------------------------------------------------------------- */
async function sendNewTicketNtfyNotification(ticket) {
  const baseUrl = sanitizeSingleLine(NTFY_CONFIG.baseUrl || "https://ntfy.sh", 120).replace(/\/+$/, "");
  const topic = sanitizeSingleLine(NTFY_CONFIG.topic || "", 120).replace(/^\/+|\/+$/g, "");
  if (!baseUrl || !topic || !ticket) return;

  const endpoint = `${baseUrl}/${encodeURIComponent(topic)}`;
  const agentName = sanitizeSingleLine(document.getElementById("nome")?.value || "", 50);
  const whoLabel = agentName ? `${agentName} (${ticket.uid})` : ticket.uid;
  const bodyText = `[${ticket.subject}] de ${whoLabel}: ${ticket.message}`.slice(0, 900);

  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Title": "Novo Chamado - Ordem de Arkan",
        "Priority": "high",
        "Tags": "ticket,sos"
      },
      body: bodyText
    });
    if (!res.ok) {
      await fetch(endpoint, {
        method: "POST",
        body: bodyText
      });
    }
  } catch {
    try {
      await fetch(endpoint, {
        method: "POST",
        body: bodyText
      });
    } catch {
      // Falha de rede ao notificar ntfy não bloqueia o chamado
    }
  }
}

/* --------------------------------------------------------------------------
   Estados, Cronômetros no Topo (Dados do Agente) e Mensagens Automáticas
   -------------------------------------------------------------------------- */
function normalizeTicketStatus(rawStatus) {
  if (rawStatus === "waiting") return "waiting";
  if (rawStatus === "running") return "running";
  if (rawStatus === "done") return "done";
  return "open";
}

function formatTicketStatusLabel(status) {
  if (status === "waiting") return "EM ESPERA";
  if (status === "running") return "EXECUTANDO";
  if (status === "done") return "CONCLUÍDO";
  return "EM ABERTO";
}

function getTicketStatusBadgeClass(status) {
  if (status === "waiting") return "chamado-status-badge chamado-status-waiting";
  if (status === "running") return "chamado-status-badge chamado-status-running";
  if (status === "done") return "chamado-status-badge chamado-status-done";
  return "chamado-status-badge chamado-status-open";
}

function parseIsoToMs(isoStr) {
  if (typeof isoStr !== "string" || !isoStr.trim()) return 0;
  const ms = Date.parse(isoStr);
  return Number.isFinite(ms) ? ms : 0;
}

function computeTicketLiveDurationsMs(ticket, nowMs = Date.now()) {
  const status = normalizeTicketStatus(ticket?.status);
  const createdMs = parseIsoToMs(ticket?.createdAt);
  const statusChangedMs = parseIsoToMs(ticket?.statusChangedAt) || createdMs;

  let waitMs = Math.max(0, Math.trunc(Number(ticket?.waitElapsedMs) || 0));
  let runMs = Math.max(0, Math.trunc(Number(ticket?.runElapsedMs) || 0));

  if (statusChangedMs > 0 && nowMs > statusChangedMs) {
    const activeDelta = nowMs - statusChangedMs;
    if (status === "open" || status === "waiting") {
      waitMs += activeDelta;
    } else if (status === "running") {
      runMs += activeDelta;
    }
  }

  return { waitMs, runMs, status };
}

function formatDurationClock(ms) {
  const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
  const hours = Math.floor(totalSec / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;

  if (hours > 0) {
    return `${hours}h ${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s`;
  }
  return `${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s`;
}

function transitionTicketToStatus(ticket, nextStatus, nowMs = Date.now()) {
  const cleanNext = normalizeTicketStatus(nextStatus);
  const { waitMs, runMs } = computeTicketLiveDurationsMs(ticket, nowMs);
  const isoNow = new Date(nowMs).toISOString();

  return {
    ...ticket,
    status: cleanNext,
    waitElapsedMs: waitMs,
    runElapsedMs: runMs,
    statusChangedAt: isoNow,
    completedAt: cleanNext === "done" ? (ticket?.completedAt || isoNow) : ""
  };
}

function getTicketStatusAutoMessage(status) {
  if (status === "waiting") return "Seu chamado está em espera.";
  if (status === "running") return "Seu chamado está em execução.";
  if (status === "done") return "Seu chamado foi concluído.";
  return "";
}

function clearTicketAutoNotice() {
  state.ticketAutoNotice = null;
  if (state.ticketAutoNoticeTimer) {
    clearTimeout(state.ticketAutoNoticeTimer);
    state.ticketAutoNoticeTimer = null;
  }
  renderTopTicketTimerAndAutoNotice();
}

function applyTicketStatusAutoMessage(ticketOrStatus) {
  const status = typeof ticketOrStatus === "string"
    ? normalizeTicketStatus(ticketOrStatus)
    : normalizeTicketStatus(ticketOrStatus?.status);

  if (status === "open") {
    renderTopTicketTimerAndAutoNotice();
    return;
  }

  if (state.ticketAutoNoticeTimer) {
    clearTimeout(state.ticketAutoNoticeTimer);
    state.ticketAutoNoticeTimer = null;
  }

  if (status === "waiting" || status === "running") {
    state.ticketAutoNotice = {
      status,
      text: getTicketStatusAutoMessage(status),
      expiresAt: null
    };
  } else if (status === "done") {
    const expiresAt = Date.now() + COMPLETED_NOTICE_DURATION_MS;
    state.ticketAutoNotice = {
      status: "done",
      text: getTicketStatusAutoMessage("done"),
      expiresAt
    };
    state.ticketAutoNoticeTimer = setTimeout(() => {
      state.ticketAutoNoticeTimer = null;
      if (state.ticketAutoNotice && state.ticketAutoNotice.status === "done") {
        state.ticketAutoNotice = null;
        renderTopTicketTimerAndAutoNotice();
      }
    }, COMPLETED_NOTICE_DURATION_MS + 250);
  }

  renderTopTicketTimerAndAutoNotice();
}

function ensureTopTicketHudElement() {
  if (document.getElementById("top-ticket-hud-box")) return;
  const dadosAgenteSec = document.getElementById("dados-agente");
  const mainEl = document.querySelector("main.container");
  const anchorParent = mainEl || (dadosAgenteSec && dadosAgenteSec.parentNode);
  if (!anchorParent) return;

  if (!document.getElementById("ticket-hud-anim-style")) {
    const styleEl = document.createElement("style");
    styleEl.id = "ticket-hud-anim-style";
    styleEl.textContent = `
      @keyframes arkanHudSlidePulse {
        0% { transform: translateY(-3px); box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.45); }
        50% { box-shadow: 0 0 14px 2px rgba(56, 189, 248, 0.25); }
        100% { transform: translateY(0); box-shadow: 0 0 0 0 rgba(56, 189, 248, 0); }
      }
      @keyframes arkanDotBlink {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.35; transform: scale(0.82); }
      }
      .arkan-ticket-hud-anim {
        animation: arkanHudSlidePulse 2.2s ease-in-out infinite;
      }
      .arkan-ticket-dot-anim {
        display: inline-block;
        width: 9px;
        height: 9px;
        border-radius: 50%;
        background: #38bdf8;
        margin-right: 6px;
        animation: arkanDotBlink 1.2s ease-in-out infinite;
      }
    `;
    document.head.appendChild(styleEl);
  }

  const box = document.createElement("div");
  box.id = "top-ticket-hud-box";
  box.className = "arkan-ticket-hud-anim";
  box.hidden = true;
  box.style.cssText = [
    "margin: 0 0 12px",
    "padding: 10px 14px",
    "border-radius: 10px",
    "border: 1px solid rgba(56, 189, 248, 0.55)",
    "background: linear-gradient(90deg, rgba(15, 29, 46, 0.96), rgba(22, 41, 63, 0.96))",
    "color: #f0f9ff",
    "font-size: 13px"
  ].join(";");

  if (dadosAgenteSec && dadosAgenteSec.parentNode === anchorParent) {
    anchorParent.insertBefore(box, dadosAgenteSec);
  } else {
    anchorParent.prepend(box);
  }
}

function renderTopTicketTimerAndAutoNotice() {
  ensureTopTicketHudElement();
  const box = document.getElementById("top-ticket-hud-box");
  if (!box) return;

  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);
  if (!hasSession) {
    box.hidden = true;
    return;
  }

  if (state.ticketAutoNotice && state.ticketAutoNotice.expiresAt && Date.now() >= state.ticketAutoNotice.expiresAt) {
    state.ticketAutoNotice = null;
  }

  const activeTicket = Array.isArray(state.supportTickets)
    ? state.supportTickets.find((t) => t && t.status !== "done")
    : null;

  const autoNotice = state.ticketAutoNotice;

  if (!activeTicket && !autoNotice) {
    box.hidden = true;
    box.innerHTML = "";
    return;
  }

  box.hidden = false;
  box.innerHTML = "";

  if (activeTicket) {
    const { waitMs, runMs, status } = computeTicketLiveDurationsMs(activeTicket, Date.now());
    const topLine = document.createElement("div");
    topLine.style.cssText = "display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;";

    const leftPart = document.createElement("span");
    const dot = document.createElement("span");
    dot.className = "arkan-ticket-dot-anim";
    const label = document.createElement("strong");
    label.textContent = `Dados do Agente · Chamado [${formatTicketStatusLabel(status)}]`;
    leftPart.appendChild(dot);
    leftPart.appendChild(label);

    const timerPart = document.createElement("span");
    timerPart.style.cssText = "font-family: monospace; font-size: 12px; color: #bae6fd;";
    timerPart.textContent = `⏳ Espera: ${formatDurationClock(waitMs)} | ⚙️ Execução: ${formatDurationClock(runMs)}`;

    topLine.appendChild(leftPart);
    topLine.appendChild(timerPart);
    box.appendChild(topLine);
  }

  if (autoNotice && autoNotice.text) {
    const noticeLine = document.createElement("div");
    noticeLine.style.cssText = [
      "margin-top: 8px",
      "padding: 8px 10px",
      "border-radius: 7px",
      "font-weight: 600",
      autoNotice.status === "waiting"
        ? "background: rgba(120, 68, 16, 0.55); border: 1px solid rgba(251, 191, 36, 0.55); color: #fde68a;"
        : autoNotice.status === "running"
          ? "background: rgba(14, 74, 110, 0.6); border: 1px solid rgba(56, 189, 248, 0.6); color: #e0f2fe;"
          : "background: rgba(20, 83, 65, 0.6); border: 1px solid rgba(52, 211, 153, 0.6); color: #d1fae5;"
    ].join(";");

    if (autoNotice.status === "done" && autoNotice.expiresAt) {
      const minsLeft = Math.max(1, Math.ceil((autoNotice.expiresAt - Date.now()) / 60000));
      noticeLine.textContent = `${autoNotice.text} (visível por mais ~${minsLeft} min)`;
    } else {
      noticeLine.textContent = autoNotice.text;
    }

    box.appendChild(noticeLine);
  }
}

function startTicketLiveClock() {
  if (state.ticketClockTimer) return;
  state.ticketClockTimer = setInterval(() => {
    renderTopTicketTimerAndAutoNotice();

    const hasOpenOrActive =
      state.supportTickets.some((t) => t.status !== "done") ||
      state.adminInboxTickets.some((t) => t.status !== "done");
    if (!hasOpenOrActive) return;

    renderUserSupportTickets();
    if (isCurrentUserAdmin() && state.adminInboxTickets.length > 0) {
      renderAdminSupportInbox(state.adminInboxTickets);
    }
  }, 1000);
}

/* --------------------------------------------------------------------------
   Canal de Suporte ao Usuário + Resumo de Diagnóstico Seguro
   -------------------------------------------------------------------------- */
function setSupportStatus(message, type = "info") {
  const el = document.getElementById("suporte-status");
  if (!el) return;
  const clean = sanitizeSingleLine(message, 280);
  el.textContent = clean;
  el.dataset.statusType = type;
  el.hidden = !clean;
}

function renderUserSupportTickets() {
  const listEl = document.getElementById("suporte-meus-chamados");
  if (!listEl) return;

  listEl.innerHTML = "";
  const tickets = Array.isArray(state.supportTickets) ? state.supportTickets : [];

  if (!tickets.length) {
    const empty = document.createElement("p");
    empty.className = "texto-nen";
    empty.textContent = "Nenhum chamado aberto ainda.";
    listEl.appendChild(empty);
    return;
  }

  const nowMs = Date.now();
  tickets.forEach((t) => {
    const { waitMs, runMs, status } = computeTicketLiveDurationsMs(t, nowMs);
    const row = document.createElement("div");
    row.className = "guilda-loja-item";

    const info = document.createElement("div");
    info.style.cssText = "color: #eaf4f6; line-height: 1.45; width: 100%;";

    const badge = document.createElement("span");
    badge.className = getTicketStatusBadgeClass(status);
    badge.textContent = formatTicketStatusLabel(status);

    const title = document.createElement("strong");
    title.textContent = `[${t.subject}]`;

    const br = document.createElement("br");
    const msg = document.createElement("span");
    msg.textContent = t.message;
    msg.style.cssText = "color: #d8e2eb; word-break: break-word;";

    const timers = document.createElement("div");
    timers.className = "chamado-timers-linha";

    const waitSpan = document.createElement("span");
    waitSpan.className = "chamado-timer-espera";
    waitSpan.textContent = `⏳ Em espera: ${formatDurationClock(waitMs)}`;

    const runSpan = document.createElement("span");
    runSpan.className = "chamado-timer-execucao";
    runSpan.textContent = `⚙️ Executando: ${formatDurationClock(runMs)}`;

    timers.appendChild(waitSpan);
    timers.appendChild(runSpan);

    info.appendChild(badge);
    info.appendChild(title);
    info.appendChild(br);
    info.appendChild(msg);
    info.appendChild(timers);

    row.appendChild(info);
    listEl.appendChild(row);
  });
}

function openSupportModal() {
  const modal = document.getElementById("suporte-modal");
  if (!modal) return;
  setSupportStatus("");
  renderUserSupportTickets();
  modal.hidden = false;
  const msgEl = document.getElementById("suporte-mensagem");
  if (msgEl) {
    setTimeout(() => msgEl.focus(), 40);
  }
}

function closeSupportModal() {
  const modal = document.getElementById("suporte-modal");
  if (!modal) return;
  modal.hidden = true;
}

function buildSupportDiagnosticSummary() {
  const subject = sanitizeSingleLine(document.getElementById("suporte-assunto")?.value || "Geral", 80);
  const message = sanitizeText(document.getElementById("suporte-mensagem")?.value || "", 1500).trim();
  const modeLabel = state.user ? "Firebase Autenticado" : (state.offlineMode ? "Offline / Local" : "Tela de Entrada");
  const uidLabel = state.user && state.user.uid ? state.user.uid : "N/A";
  const agentName = sanitizeSingleLine(document.getElementById("nome")?.value || "Sem nome", 60);
  const nenLabel = state.nenCategory ? (NEN_LABELS[state.nenCategory] || state.nenCategory) : "Nenhuma";
  const lastErrors = state.lastErrorLog.length ? `\nÚltimos erros:\n${state.lastErrorLog.slice(0, 3).join("\n")}` : "";

  return [
    `[Ordem de Arkan · Suporte]`,
    `Assunto: ${subject}`,
    `Modo: ${modeLabel}`,
    `UID: ${uidLabel}`,
    `Agente: ${agentName} | Nen: ${nenLabel} | Seção: ${state.activeSectionId}`,
    `Mensagem: ${message || "(sem descrição preenchida)"}${lastErrors}`
  ].join("\n");
}

function persistSupportTicketsLocal() {
  try {
    const ownerUid = state.user && state.user.uid ? state.user.uid : "offline";
    sessionStorage.setItem(
      STORAGE_KEYS.SUPPORT_TICKETS,
      JSON.stringify({
        uid: ownerUid,
        tickets: state.supportTickets.slice(0, 15)
      })
    );
  } catch {
    // Ignora falha de storage
  }
}

function loadSupportTicketsLocal() {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.SUPPORT_TICKETS);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    const expectedUid = state.user && state.user.uid ? state.user.uid : "offline";
    if (!parsed || typeof parsed !== "object" || parsed.uid !== expectedUid) {
      state.supportTickets = [];
      renderUserSupportTickets();
      renderTopTicketTimerAndAutoNotice();
      return;
    }
    const items = Array.isArray(parsed.tickets) ? parsed.tickets : [];
    state.supportTickets = items.slice(0, 15).map((item, idx) => ({
      id: sanitizeSingleLine(String(item?.id || `sup-local-${idx}`), 64),
      subject: sanitizeSingleLine(String(item?.subject || "Geral"), 80) || "Geral",
      message: sanitizeText(String(item?.message || ""), 1500).trim(),
      mode: sanitizeSingleLine(String(item?.mode || "online"), 20),
      uid: sanitizeSingleLine(String(item?.uid || expectedUid), 128),
      status: normalizeTicketStatus(item?.status),
      createdAt: sanitizeSingleLine(String(item?.createdAt || ""), 40),
      statusChangedAt: sanitizeSingleLine(String(item?.statusChangedAt || item?.createdAt || ""), 40),
      waitElapsedMs: Math.max(0, Math.trunc(Number(item?.waitElapsedMs) || 0)),
      runElapsedMs: Math.max(0, Math.trunc(Number(item?.runElapsedMs) || 0)),
      completedAt: sanitizeSingleLine(String(item?.completedAt || ""), 40)
    }));
    renderUserSupportTickets();
    renderTopTicketTimerAndAutoNotice();
  } catch {
    // Ignora falha de storage
  }
}

async function handleSupportFormSubmit(event) {
  event.preventDefault();
  if (event && event.isTrusted === false) return;
  if (state.isSubmittingSupport) return;

  const subject = sanitizeSingleLine(document.getElementById("suporte-assunto")?.value || "Geral", 80);
  const message = sanitizeText(document.getElementById("suporte-mensagem")?.value || "", 1500).trim();

  if (!message) {
    setSupportStatus("Escreva uma mensagem explicando o que você precisa antes de enviar.", "warning");
    return;
  }

  const currentUid = state.user ? state.user.uid : "offline";
  const nowMs = Date.now();
  const hasRecentDuplicate = state.supportTickets.some((item) => {
    if (item.uid !== currentUid || item.message !== message) return false;
    const itemTime = Date.parse(item.createdAt || "");
    return Number.isFinite(itemTime) && nowMs - itemTime < 3000;
  });

  if (hasRecentDuplicate) {
    setSupportStatus("Essa mesma mensagem acabou de ser enviada.", "warning");
    return;
  }

  state.isSubmittingSupport = true;
  const submitBtn = event.target?.querySelector('button[type="submit"]');
  if (submitBtn) submitBtn.disabled = true;

  try {
    clearTicketAutoNotice();

    const isoNow = new Date(nowMs).toISOString();
    const ticket = {
      id: `sup-${nowMs}-${Math.floor(Math.random() * 100000)}`,
      subject,
      message,
      mode: state.user ? "online" : "offline",
      uid: currentUid,
      status: "open",
      createdAt: isoNow,
      statusChangedAt: isoNow,
      waitElapsedMs: 0,
      runElapsedMs: 0,
      completedAt: ""
    };

    const byId = new Map();
    [ticket, ...state.supportTickets].slice(0, 15).forEach((item) => {
      if (item && item.id && !byId.has(item.id)) {
        byId.set(item.id, item);
      }
    });
    state.supportTickets = Array.from(byId.values()).slice(0, 15);
    persistSupportTicketsLocal();
    renderUserSupportTickets();
    renderTopTicketTimerAndAutoNotice();

    sendNewTicketNtfyNotification(ticket);

    if (state.user && !state.offlineMode && state.firebaseReady && state.db && state.firebaseModules) {
      try {
        await patchDocumentFieldsSafe(state.user.uid, (nextFields) => {
          nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(state.supportTickets.slice(0, 10));
        });

        if (isCurrentUserAdmin()) {
          await refreshAdminSupportInbox();
        }
      } catch (err) {
        const errMsg = recordTechnicalError("Suporte Firestore", err);
        setSupportStatus(`Salvo localmente, mas falhou na nuvem: ${errMsg}`, "warning");
        return;
      }
    }

    const msgEl = document.getElementById("suporte-mensagem");
    if (msgEl) msgEl.value = "";
    setSupportStatus("Chamado aberto! Acompanhe em tempo real o tempo em espera e em execução abaixo.", "success");
    setStatusBanner("Chamado enviado ao suporte e notificação disparada.", "success");
  } finally {
    state.isSubmittingSupport = false;
    if (submitBtn) submitBtn.disabled = false;
  }
}

async function handleCopySupportDiagnostic() {
  const summary = buildSupportDiagnosticSummary();
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(summary);
      setSupportStatus("Mensagem e dados de diagnóstico copiados para a área de transferência.", "success");
      return;
    }
  } catch {
    // Fallback abaixo
  }

  try {
    const helper = document.createElement("textarea");
    helper.value = summary;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.opacity = "0";
    document.body.appendChild(helper);
    helper.select();
    document.execCommand("copy");
    helper.remove();
    setSupportStatus("Mensagem e dados de diagnóstico copiados.", "success");
  } catch {
    setSupportStatus("Não foi possível copiar automaticamente neste dispositivo.", "warning");
  }
}

/* --------------------------------------------------------------------------
   Presença Online do Usuário + Tabela de Quem Está Online (Administrador)
   -------------------------------------------------------------------------- */
function buildPresencePayload() {
  if (!state.user || !state.user.uid) return "";
  const agentName =
    sanitizeSingleLine(document.getElementById("nome")?.value || "", 50) ||
    sanitizeSingleLine(state.user.email || "", 50) ||
    "Agente";

  return JSON.stringify({
    name: agentName,
    email: sanitizeSingleLine(state.user.email || "", 80),
    section: state.activeSectionId || "dados-agente",
    lastSeen: Date.now()
  });
}

function parsePresenceFromFields(fieldsObj) {
  if (!fieldsObj || typeof fieldsObj !== "object") return null;
  if (!Object.prototype.hasOwnProperty.call(fieldsObj, PRESENCE_FIELD_KEY)) return null;
  const raw = fieldsObj[PRESENCE_FIELD_KEY];
  if (typeof raw !== "string" || !raw.trim() || raw.length > 1000) return null;

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    const lastSeen = Number(parsed.lastSeen);
    if (!Number.isFinite(lastSeen)) return null;
    return {
      name: sanitizeSingleLine(String(parsed.name || "Agente"), 50) || "Agente",
      email: sanitizeSingleLine(String(parsed.email || ""), 80),
      section: sanitizeSingleLine(String(parsed.section || "dados-agente"), 40) || "dados-agente",
      lastSeen
    };
  } catch {
    return null;
  }
}

async function sendPresenceHeartbeat() {
  if (!state.user || !state.user.uid || state.offlineMode || state.isSwitchingSession) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules) return;
  if (document.visibilityState === "hidden") return;

  const presenceStr = buildPresencePayload();
  if (!presenceStr) return;

  try {
    await patchDocumentFieldsSafe(state.user.uid, (nextFields) => {
      nextFields[PRESENCE_FIELD_KEY] = presenceStr;
    });
  } catch {
    // Heartbeat silencioso para não poluir caso usuário ainda não tenha criado documento
  }
}

function startPresenceHeartbeat() {
  stopPresenceHeartbeat();
  if (!state.user || state.offlineMode) return;
  sendPresenceHeartbeat();
  state.heartbeatTimer = setInterval(() => {
    sendPresenceHeartbeat();
  }, HEARTBEAT_INTERVAL_MS);
}

function stopPresenceHeartbeat() {
  if (state.heartbeatTimer) {
    clearInterval(state.heartbeatTimer);
    state.heartbeatTimer = null;
  }
}

function formatLastSeenRelative(lastSeenMs) {
  const diffSec = Math.max(0, Math.floor((Date.now() - lastSeenMs) / 1000));
  if (diffSec < 15) return "agora mesmo";
  if (diffSec < 60) return `há ${diffSec}s`;
  const diffMin = Math.floor(diffSec / 60);
  return `há ${diffMin} min`;
}

function renderOnlineUsersTable(onlineEntries) {
  const tbody = document.getElementById("tbody-usuarios-online");
  const summaryEl = document.getElementById("admin-online-resumo");
  if (!tbody) return;

  tbody.innerHTML = "";

  if (!Array.isArray(onlineEntries) || !onlineEntries.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.textContent = "Nenhum usuário online nos últimos 3 minutos.";
    tr.appendChild(td);
    tbody.appendChild(tr);

    if (summaryEl) {
      summaryEl.textContent = "0 usuários online no momento.";
    }
    return;
  }

  if (summaryEl) {
    summaryEl.textContent = `${onlineEntries.length} usuário(s) online nos últimos 3 minutos.`;
  }

  onlineEntries.forEach((entry) => {
    const tr = document.createElement("tr");

    const tdStatus = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "online-badge";
    badge.textContent = "Online";
    tdStatus.appendChild(badge);

    const tdUser = document.createElement("td");
    tdUser.textContent = entry.name + (entry.email ? ` (${entry.email})` : "");

    const tdUid = document.createElement("td");
    tdUid.textContent = entry.uid;

    const tdSec = document.createElement("td");
    tdSec.textContent = entry.section;

    const tdSeen = document.createElement("td");
    tdSeen.textContent = formatLastSeenRelative(entry.lastSeen);

    const tdAction = document.createElement("td");
    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className = "btn-arkan btn-azul btn-mini";
    loadBtn.textContent = "Carregar ficha";
    loadBtn.addEventListener("click", () => {
      handleAdminLoadTargetUid(entry.uid);
    });
    tdAction.appendChild(loadBtn);

    tr.appendChild(tdStatus);
    tr.appendChild(tdUser);
    tr.appendChild(tdUid);
    tr.appendChild(tdSec);
    tr.appendChild(tdSeen);
    tr.appendChild(tdAction);
    tbody.appendChild(tr);
  });
}

async function refreshAdminOnlineUsersTable() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) return;
  const summaryEl = document.getElementById("admin-online-resumo");
  if (summaryEl) summaryEl.textContent = "Consultando usuários online...";

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    const now = Date.now();
    const onlineList = [];

    snapAll.forEach((docSnap) => {
      const uid = sanitizeTargetUid(docSnap.id);
      if (!uid || uid.startsWith("__")) return;
      const data = docSnap.data();
      const fields = data && data.fields && typeof data.fields === "object" ? data.fields : null;
      const presence = parsePresenceFromFields(fields);

      if (presence && now - presence.lastSeen <= ONLINE_WINDOW_MS) {
        onlineList.push({
          uid,
          name: presence.name,
          email: presence.email,
          section: presence.section,
          lastSeen: presence.lastSeen
        });
      }
    });

    onlineList.sort((a, b) => b.lastSeen - a.lastSeen);
    renderOnlineUsersTable(onlineList);
  } catch (err) {
    const msg = recordTechnicalError("Listar Online (Admin)", err);
    if (summaryEl) {
      summaryEl.textContent = msg;
    }
  }
}

/* --------------------------------------------------------------------------
   Chamados de Suporte Recebidos (Em espera / Executando / Concluir / Excluir)
   -------------------------------------------------------------------------- */
function parseSupportTicketsFromFields(fieldsObj, fallbackUid = "") {
  if (!fieldsObj || typeof fieldsObj !== "object") return [];
  if (!Object.prototype.hasOwnProperty.call(fieldsObj, SUPPORT_FIELD_KEY)) return [];
  const raw = fieldsObj[SUPPORT_FIELD_KEY];
  if (typeof raw !== "string" || !raw.trim() || raw.length > 25000) return [];

  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .slice(0, 15)
      .filter((item) => item && typeof item === "object")
      .map((item, idx) => {
        const createdAt = sanitizeSingleLine(String(item.createdAt || ""), 40);
        return {
          id: sanitizeSingleLine(String(item.id || `sup-${fallbackUid}-${idx}`), 64),
          subject: sanitizeSingleLine(String(item.subject || "Geral"), 80) || "Geral",
          message: sanitizeText(String(item.message || ""), 1500).trim(),
          uid: sanitizeTargetUid(String(item.uid || fallbackUid)) || fallbackUid || "N/A",
          ownerDocUid: sanitizeTargetUid(fallbackUid) || sanitizeTargetUid(String(item.uid || "")),
          mode: sanitizeSingleLine(String(item.mode || "online"), 20),
          status: normalizeTicketStatus(item.status),
          createdAt,
          statusChangedAt: sanitizeSingleLine(String(item.statusChangedAt || createdAt), 40),
          waitElapsedMs: Math.max(0, Math.trunc(Number(item.waitElapsedMs) || 0)),
          runElapsedMs: Math.max(0, Math.trunc(Number(item.runElapsedMs) || 0)),
          completedAt: sanitizeSingleLine(String(item.completedAt || ""), 40)
        };
      })
      .filter((t) => Boolean(t.message));
  } catch {
    return [];
  }
}

function serializeTicketForStorage(item) {
  return {
    id: item.id,
    subject: item.subject,
    message: item.message,
    uid: item.uid,
    mode: item.mode,
    status: normalizeTicketStatus(item.status),
    createdAt: item.createdAt,
    statusChangedAt: item.statusChangedAt || item.createdAt || "",
    waitElapsedMs: Math.max(0, Math.trunc(Number(item.waitElapsedMs) || 0)),
    runElapsedMs: Math.max(0, Math.trunc(Number(item.runElapsedMs) || 0)),
    completedAt: item.completedAt || ""
  };
}

async function handleAdminSetSupportTicketStatus(ticket, desiredStatus) {
  if (!isCurrentUserAdmin() || !ticket) return;
  const targetDocUid = sanitizeTargetUid(ticket.ownerDocUid || ticket.uid);
  const nextStatus = normalizeTicketStatus(desiredStatus);
  const nowMs = Date.now();

  if (!targetDocUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Não foi possível localizar o documento deste chamado no Firestore.", "warning");
    return;
  }

  let updatedLocalTicket = null;

  try {
    await patchDocumentFieldsSafe(targetDocUid, (nextFields) => {
      const currentList = parseSupportTicketsFromFields(nextFields, targetDocUid);
      const updatedList = currentList.map((item) => {
        const sameId = ticket.id && item.id === ticket.id;
        const sameFallback =
          !ticket.id &&
          item.createdAt === ticket.createdAt &&
          item.message === ticket.message;
        if (sameId || sameFallback) {
          const transitioned = transitionTicketToStatus(item, nextStatus, nowMs);
          updatedLocalTicket = transitioned;
          return serializeTicketForStorage(transitioned);
        }
        return serializeTicketForStorage(item);
      });

      if (updatedList.length > 0) {
        nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(updatedList.slice(0, 10));
      } else {
        delete nextFields[SUPPORT_FIELD_KEY];
      }
    });

    if (targetDocUid === state.user?.uid && updatedLocalTicket) {
      state.supportTickets = state.supportTickets.map((item) =>
        item.id === ticket.id ? { ...item, ...updatedLocalTicket } : item
      );
      persistSupportTicketsLocal();
      renderUserSupportTickets();
      applyTicketStatusAutoMessage(updatedLocalTicket);
    }

    appendAdminLog(
      `Chamado alterado para ${formatTicketStatusLabel(nextStatus)} (UID ${targetDocUid})`
    );
    setStatusBanner(
      `Chamado atualizado para ${formatTicketStatusLabel(nextStatus)} em tempo real.`,
      "success"
    );
    await refreshAdminSupportInbox();
  } catch (err) {
    const msg = recordTechnicalError("Atualizar Status Chamado", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminToggleSupportTicketStatus(ticket) {
  if (!isCurrentUserAdmin() || !ticket) return;
  const nextStatus = ticket.status === "done" ? "open" : "done";
  await handleAdminSetSupportTicketStatus(ticket, nextStatus);
}

async function handleAdminDeleteSupportTicket(ticket) {
  if (!isCurrentUserAdmin() || !ticket) return;
  const targetDocUid = sanitizeTargetUid(ticket.ownerDocUid || ticket.uid);

  if (!targetDocUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Não foi possível localizar o documento deste chamado no Firestore.", "warning");
    return;
  }

  try {
    await patchDocumentFieldsSafe(targetDocUid, (nextFields) => {
      const currentList = parseSupportTicketsFromFields(nextFields, targetDocUid);
      const filteredList = currentList
        .filter((item) => {
          if (ticket.id) return item.id !== ticket.id;
          return !(item.createdAt === ticket.createdAt && item.message === ticket.message);
        })
        .map(serializeTicketForStorage);

      if (filteredList.length > 0) {
        nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(filteredList.slice(0, 10));
      } else {
        delete nextFields[SUPPORT_FIELD_KEY];
      }
    });

    if (targetDocUid === state.user?.uid) {
      state.supportTickets = state.supportTickets.filter((item) => item.id !== ticket.id);
      persistSupportTicketsLocal();
      renderUserSupportTickets();
      renderTopTicketTimerAndAutoNotice();
    }

    appendAdminLog(`Chamado de suporte excluído (UID ${targetDocUid})`);
    setStatusBanner("Chamado de suporte excluído com sucesso.", "success");
    await refreshAdminSupportInbox();
  } catch (err) {
    const msg = recordTechnicalError("Excluir Chamado Suporte", err);
    setStatusBanner(msg, "error");
  }
}

function ensureAdminSupportInboxElement() {
  if (document.getElementById("admin-support-inbox-section")) return;
  const onlineSec = document.getElementById("admin-online-section");
  const mainEl = document.querySelector("main.container");
  const anchorParent = mainEl || (onlineSec && onlineSec.parentNode);
  if (!anchorParent) return;

  const section = document.createElement("section");
  section.id = "admin-support-inbox-section";
  section.className = "secao";
  section.hidden = true;
  section.style.display = "none";
  section.setAttribute("aria-label", "Chamados de suporte recebidos");

  const card = document.createElement("div");
  card.className = "card";

  const header = document.createElement("div");
  header.className = "card-header roxo";
  header.textContent = "Chamados de Suporte Recebidos (Administrador)";

  const toolbar = document.createElement("div");
  toolbar.className = "admin-online-toolbar";

  const summary = document.createElement("span");
  summary.id = "admin-support-resumo";
  summary.className = "texto-nen";
  summary.textContent = "Aguardando consulta de chamados...";

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.id = "btn-atualizar-suporte-admin";
  refreshBtn.className = "btn-arkan btn-azul btn-mini";
  refreshBtn.textContent = "Atualizar Chamados";
  refreshBtn.addEventListener("click", refreshAdminSupportInbox);

  toolbar.appendChild(summary);
  toolbar.appendChild(refreshBtn);

  const listBox = document.createElement("div");
  listBox.id = "admin-support-lista";
  listBox.className = "guilda-loja-lista";

  card.appendChild(header);
  card.appendChild(toolbar);
  card.appendChild(listBox);
  section.appendChild(card);

  if (onlineSec && onlineSec.parentNode === anchorParent) {
    anchorParent.insertBefore(section, onlineSec.nextSibling);
  } else {
    anchorParent.appendChild(section);
  }
}

function renderAdminSupportInbox(tickets) {
  if (!isCurrentUserAdmin()) {
    const sec = document.getElementById("admin-support-inbox-section");
    if (sec) {
      sec.hidden = true;
      sec.style.display = "none";
    }
    return;
  }

  ensureAdminSupportInboxElement();
  const section = document.getElementById("admin-support-inbox-section");
  const summary = document.getElementById("admin-support-resumo");
  const listBox = document.getElementById("admin-support-lista");
  if (!section || !summary || !listBox) return;

  const show = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  section.hidden = !show;
  section.style.display = show ? "block" : "none";
  if (!show) return;

  listBox.innerHTML = "";

  if (!Array.isArray(tickets) || !tickets.length) {
    summary.textContent = "Nenhum chamado de suporte registrado no momento.";
    const empty = document.createElement("p");
    empty.className = "texto-nen";
    empty.textContent = "Quando um jogador enviar uma mensagem pela aba/botão de Suporte, ela aparecerá aqui.";
    listBox.appendChild(empty);
    return;
  }

  const nowMs = Date.now();
  const openCount = tickets.filter((t) => t.status !== "done").length;
  const doneCount = tickets.length - openCount;
  summary.textContent = `${tickets.length} chamado(s) · ${openCount} ativo(s) · ${doneCount} concluído(s).`;

  tickets.forEach((t) => {
    const { waitMs, runMs, status } = computeTicketLiveDurationsMs(t, nowMs);
    const isDone = status === "done";
    const row = document.createElement("div");
    row.className = "guilda-loja-item";
    row.style.cssText = isDone
      ? "opacity: 0.88; background: #101820; border: 1px solid #2e8b70;"
      : "background: #101722; border: 1px solid #2c3e55;";

    const info = document.createElement("div");
    info.style.cssText = "color: #eef2f6; line-height: 1.45;";

    const dateLabel = t.createdAt
      ? new Date(t.createdAt).toLocaleString("pt-BR", {
          day: "2-digit",
          month: "2-digit",
          hour: "2-digit",
          minute: "2-digit"
        })
      : "";

    const statusBadge = document.createElement("span");
    statusBadge.className = getTicketStatusBadgeClass(status);
    statusBadge.textContent = formatTicketStatusLabel(status);

    const strongTitle = document.createElement("strong");
    strongTitle.textContent = `[${t.subject}] UID: ${t.uid}${dateLabel ? ` · ${dateLabel}` : ""}`;
    strongTitle.style.cssText = "color: #ffffff; font-size: 13px;";

    const br = document.createElement("br");
    const msgSpan = document.createElement("span");
    msgSpan.textContent = t.message;
    msgSpan.style.cssText = isDone
      ? "color: #9fb0be; text-decoration: line-through; word-break: break-word;"
      : "color: #d8e2eb; word-break: break-word;";

    const timers = document.createElement("div");
    timers.className = "chamado-timers-linha";

    const waitSpan = document.createElement("span");
    waitSpan.className = "chamado-timer-espera";
    waitSpan.textContent = `⏳ Em espera: ${formatDurationClock(waitMs)}`;

    const runSpan = document.createElement("span");
    runSpan.className = "chamado-timer-execucao";
    runSpan.textContent = `⚙️ Executando: ${formatDurationClock(runMs)}`;

    timers.appendChild(waitSpan);
    timers.appendChild(runSpan);

    info.appendChild(statusBadge);
    info.appendChild(strongTitle);
    info.appendChild(br);
    info.appendChild(msgSpan);
    info.appendChild(timers);

    const actions = document.createElement("div");
    actions.className = "auth-acoes";
    actions.style.cssText = "margin-top: 8px; display: flex; flex-wrap: wrap; gap: 6px;";

    const waitBtn = document.createElement("button");
    waitBtn.type = "button";
    waitBtn.className = "btn-arkan btn-mini";
    waitBtn.textContent = "Deixar em espera";
    waitBtn.disabled = status === "waiting";
    waitBtn.style.cssText = "background: #6b3e12; color: #ffe0b2; border: 1px solid #d97706; font-weight: 700;";
    waitBtn.addEventListener("click", () => handleAdminSetSupportTicketStatus(t, "waiting"));
    actions.appendChild(waitBtn);

    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "btn-arkan btn-mini";
    runBtn.textContent = "Executando";
    runBtn.disabled = status === "running";
    runBtn.style.cssText = "background: #12486b; color: #bae6fd; border: 1px solid #0284c7; font-weight: 700;";
    runBtn.addEventListener("click", () => handleAdminSetSupportTicketStatus(t, "running"));
    actions.appendChild(runBtn);

    const doneBtn = document.createElement("button");
    doneBtn.type = "button";
    doneBtn.className = "btn-arkan btn-mini";
    doneBtn.textContent = isDone ? "Reabrir" : "Concluído";
    doneBtn.style.cssText = isDone
      ? "background: #274c77; color: #ffffff; border: 1px solid #4c7fb8; font-weight: 700;"
      : "background: #1b6b52; color: #ffffff; border: 1px solid #35a884; font-weight: 700;";
    doneBtn.addEventListener("click", () => handleAdminToggleSupportTicketStatus(t));
    actions.appendChild(doneBtn);

    if (sanitizeTargetUid(t.uid)) {
      const openUidBtn = document.createElement("button");
      openUidBtn.type = "button";
      openUidBtn.className = "btn-arkan btn-mini";
      openUidBtn.textContent = "Abrir ficha do UID";
      openUidBtn.style.cssText = "background: #223854; color: #e8f1ff; border: 1px solid #3e6494; font-weight: 600;";
      openUidBtn.addEventListener("click", () => handleAdminLoadTargetUid(t.uid));
      actions.appendChild(openUidBtn);
    }

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn-arkan btn-mini";
    delBtn.textContent = "Excluir";
    delBtn.style.cssText = "background: #7a1f2b; color: #ffffff; border: 1px solid #c93b4b; font-weight: 700;";
    delBtn.addEventListener("click", () => handleAdminDeleteSupportTicket(t));
    actions.appendChild(delBtn);

    row.appendChild(info);
    row.appendChild(actions);
    listBox.appendChild(row);
  });
}

async function refreshAdminSupportInbox() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) return;
  const summary = document.getElementById("admin-support-resumo");
  if (summary) summary.textContent = "Buscando chamados de suporte...";

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    const uniqueById = new Map();

    snapAll.forEach((docSnap) => {
      const uid = sanitizeTargetUid(docSnap.id) || docSnap.id;
      const fields = docSnap.data()?.fields;
      const found = parseSupportTicketsFromFields(fields, uid);
      found.forEach((item) => {
        if (item.id && !uniqueById.has(item.id)) {
          uniqueById.set(item.id, item);
        }
      });
    });

    const allTickets = Array.from(uniqueById.values());
    allTickets.sort((a, b) => {
      if (a.status !== b.status) {
        return a.status === "done" ? 1 : -1;
      }
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });
    state.adminInboxTickets = allTickets.slice(0, 40);
    renderAdminSupportInbox(state.adminInboxTickets);
  } catch (err) {
    const msg = recordTechnicalError("Buscar Chamados (Admin)", err);
    if (summary) {
      summary.textContent = msg;
    }
  }
}

function updateAdminOnlineSectionVisibility() {
  const section = document.getElementById("admin-online-section");
  const supportSec = document.getElementById("admin-support-inbox-section");

  const show = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  if (!show) {
    if (section) {
      section.hidden = true;
      section.style.display = "none";
    }
    if (supportSec) {
      supportSec.hidden = true;
      supportSec.style.display = "none";
    }
    return;
  }

  ensureAdminSupportInboxElement();
  const activeSupportSec = document.getElementById("admin-support-inbox-section");
  if (section) {
    section.hidden = false;
    section.style.display = "block";
  }
  if (activeSupportSec) {
    activeSupportSec.hidden = false;
    activeSupportSec.style.display = "block";
  }

  refreshAdminOnlineUsersTable();
  refreshAdminSupportInbox();
}

/* --------------------------------------------------------------------------
   Nota de Atualizações do Site (Para todos, incluindo Admin, dispensável)
   -------------------------------------------------------------------------- */
function readDismissedReleaseVersion() {
  try {
    return localStorage.getItem(STORAGE_KEYS.DISMISSED_RELEASE_NOTE) || "";
  } catch {
    return "";
  }
}

function writeDismissedReleaseVersion(version) {
  try {
    localStorage.setItem(STORAGE_KEYS.DISMISSED_RELEASE_NOTE, version);
  } catch {
    // Ignora caso localStorage esteja bloqueado
  }
}

function isCurrentReleaseNoteDismissed() {
  return readDismissedReleaseVersion() === SITE_RELEASE_NOTE.version;
}

function dismissCurrentReleaseNote() {
  writeDismissedReleaseVersion(SITE_RELEASE_NOTE.version);
  renderSiteReleaseNotesBanner();
}

function ensureSiteReleaseNotesBannerElement() {
  if (document.getElementById("site-release-notes-banner")) return;
  const appFicha = document.getElementById("app-ficha");
  const mainEl = document.querySelector("main.container");
  const anchorParent = (mainEl && mainEl.parentNode) || appFicha;
  if (!anchorParent) return;

  const banner = document.createElement("aside");
  banner.id = "site-release-notes-banner";
  banner.className = "site-release-notes-banner";
  banner.hidden = true;
  banner.style.display = "none";
  banner.setAttribute("role", "region");
  banner.setAttribute("aria-label", "Nota de atualizações do site");
  banner.style.cssText = [
    "margin: 10px auto 12px",
    "padding: 12px 14px",
    "max-width: 1120px",
    "border-radius: 10px",
    "border: 1px solid rgba(125, 211, 252, 0.45)",
    "background: rgba(17, 29, 44, 0.96)",
    "color: #eef6ff"
  ].join(";");

  if (mainEl && mainEl.parentNode === anchorParent) {
    anchorParent.insertBefore(banner, mainEl);
  } else {
    anchorParent.appendChild(banner);
  }
}

function renderSiteReleaseNotesBanner() {
  ensureSiteReleaseNotesBannerElement();
  const banner = document.getElementById("site-release-notes-banner");
  if (!banner) return;

  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);
  if (!hasSession || isCurrentReleaseNoteDismissed()) {
    banner.hidden = true;
    banner.style.display = "none";
    return;
  }

  banner.innerHTML = "";

  const topRow = document.createElement("div");
  topRow.className = "site-release-notes-top";
  topRow.style.cssText = "display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px;";

  const titleEl = document.createElement("strong");
  titleEl.className = "site-release-notes-titulo";
  titleEl.textContent = SITE_RELEASE_NOTE.title;
  titleEl.style.cssText = "color: #7dd3fc; font-size: 13.5px;";

  const metaEl = document.createElement("span");
  metaEl.className = "site-release-notes-meta";
  metaEl.textContent = SITE_RELEASE_NOTE.subtitle;
  metaEl.style.cssText = "color: #cbd5e1; font-size: 12px;";

  topRow.appendChild(titleEl);
  topRow.appendChild(metaEl);

  const ul = document.createElement("ul");
  ul.className = "site-release-notes-lista";
  ul.style.cssText = "margin: 0 0 8px; padding-left: 18px; font-size: 13px; line-height: 1.45;";
  SITE_RELEASE_NOTE.items.forEach((txt) => {
    const li = document.createElement("li");
    li.textContent = txt;
    li.style.marginBottom = "3px";
    ul.appendChild(li);
  });

  const actionsRow = document.createElement("div");
  actionsRow.className = "site-release-notes-acoes";
  actionsRow.style.cssText = "display: flex; justify-content: flex-end;";

  const dismissBtn = document.createElement("button");
  dismissBtn.type = "button";
  dismissBtn.className = "btn-arkan btn-azul btn-mini";
  dismissBtn.textContent = "Dispensar aviso";
  dismissBtn.addEventListener("click", dismissCurrentReleaseNote);

  actionsRow.appendChild(dismissBtn);

  banner.appendChild(topRow);
  banner.appendChild(ul);
  banner.appendChild(actionsRow);
  banner.hidden = false;
  banner.style.display = "block";
}

/* --------------------------------------------------------------------------
   Mecânicas de Nen Interativas: Hexágono Visual + Catálogo de Habilidades
   -------------------------------------------------------------------------- */
function computeNenEfficiencyMap(mainCategoryKey) {
  const result = createSafeRecord();
  if (!mainCategoryKey || !NEN_RING_ORDER.includes(mainCategoryKey)) {
    NEN_RING_ORDER.forEach((cat) => {
      result[cat] = "—";
    });
    return result;
  }

  const mainIdx = NEN_RING_ORDER.indexOf(mainCategoryKey);
  NEN_RING_ORDER.forEach((cat, idx) => {
    const rawDiff = Math.abs(mainIdx - idx);
    const ringDistance = Math.min(rawDiff, NEN_RING_ORDER.length - rawDiff);

    if (mainCategoryKey === "especializacao") {
      if (ringDistance === 0) result[cat] = "100%";
      else if (ringDistance === 1) result[cat] = "80%";
      else if (ringDistance === 2) result[cat] = "60%";
      else result[cat] = "40%";
      return;
    }

    if (cat === "especializacao") {
      result[cat] = "0% / Esp.";
      return;
    }

    if (ringDistance === 0) result[cat] = "100%";
    else if (ringDistance === 1) result[cat] = "80%";
    else if (ringDistance === 2) result[cat] = "60%";
    else result[cat] = "40%";
  });

  return result;
}

function updateNenHexagonDiagram(categoryKey) {
  const effMap = computeNenEfficiencyMap(categoryKey);
  const legendaEl = document.getElementById("nen-hex-legenda");

  NEN_RING_ORDER.forEach((cat) => {
    const pctEl = document.getElementById(`hex-pct-${cat}`);
    const nodeEl = document.querySelector(`.nen-node[data-nen-node="${cat}"]`);
    const pctStr = effMap[cat] || "—";

    if (pctEl) {
      pctEl.textContent = pctStr;
    }

    if (nodeEl) {
      nodeEl.classList.remove("ef-100", "ef-80", "ef-60", "ef-40");
      if (pctStr === "100%") nodeEl.classList.add("ef-100");
      else if (pctStr === "80%") nodeEl.classList.add("ef-80");
      else if (pctStr === "60%") nodeEl.classList.add("ef-60");
      else if (pctStr === "40%" || pctStr.startsWith("0%")) nodeEl.classList.add("ef-40");
    }
  });

  if (legendaEl) {
    if (categoryKey && NEN_LABELS[categoryKey]) {
      legendaEl.textContent = `Categoria Principal: ${NEN_LABELS[categoryKey]} (100%) · Adjacentes: 80% · Distantes: 60% · Oposta: 40%.`;
    } else {
      legendaEl.textContent = "Selecione uma categoria principal (ou clique em um vértice) para destacar 100%, 80%, 60% e 40%.";
    }
  }
}

function parseAbilitiesFromHiddenInput() {
  const hiddenInput = document.getElementById("habilidades-nen-json");
  if (!hiddenInput || !hiddenInput.value) {
    state.nenAbilities = [];
    return;
  }

  try {
    const parsed = JSON.parse(hiddenInput.value);
    if (!Array.isArray(parsed)) {
      state.nenAbilities = [];
      return;
    }
    state.nenAbilities = parsed
      .slice(0, 40)
      .filter((item) => item && typeof item === "object")
      .map((item, idx) => ({
        id: sanitizeSingleLine(String(item.id || `hab-${idx}-${Date.now()}`), 48),
        name: sanitizeSingleLine(String(item.name || "Técnica"), 120),
        type: sanitizeSingleLine(String(item.type || "Princípio Básico"), 60),
        cost: Math.min(999, Math.max(0, Math.trunc(Number(item.cost) || 0))),
        desc: sanitizeText(String(item.desc || ""), 600)
      }));
  } catch {
    state.nenAbilities = [];
  }
}

function syncAbilitiesToHiddenInput() {
  const hiddenInput = document.getElementById("habilidades-nen-json");
  if (hiddenInput) {
    hiddenInput.value = JSON.stringify(state.nenAbilities);
  }
}

function useNenAbility(ability) {
  if (!ability) return;

  if (isInspectionReadOnlyActive()) {
    const msg = "Modo somente leitura ativo: desative para gastar PE.";
    state.lastAbilityFeedback[ability.id] = msg;
    renderNenAbilitiesList();
    setStatusBanner(msg, "warning");
    return;
  }

  const peAtualEl = document.getElementById("pe-atual");
  const peGastoEl = document.getElementById("pe-gasto");
  if (!peAtualEl) return;

  const currentPe = Math.trunc(Number(peAtualEl.value) || 0);
  const cost = Math.max(0, Math.trunc(Number(ability.cost) || 0));

  if (currentPe < cost) {
    const msg = `Sem PE suficiente (PE atual: ${currentPe} · custo: ${cost} PE). Aumente seu PE atual em Dados do Agente.`;
    state.lastAbilityFeedback[ability.id] = msg;
    renderNenAbilitiesList();
    setStatusBanner(
      `PE insuficiente para usar "${ability.name}" (custo: ${cost} PE · atual: ${currentPe} PE).`,
      "warning"
    );
    return;
  }

  const nextPe = currentPe - cost;
  peAtualEl.value = String(nextPe);
  if (peGastoEl) {
    const spentPe = Math.trunc(Number(peGastoEl.value) || 0);
    peGastoEl.value = String(spentPe + cost);
  }

  const msg = `Usada agora (-${cost} PE). PE restante: ${nextPe}.`;
  state.lastAbilityFeedback[ability.id] = msg;
  renderNenAbilitiesList();

  setStatusBanner(
    `Habilidade "${ability.name}" ativada (-${cost} PE). Restante: ${nextPe} PE.`,
    "success"
  );
  scheduleAutoSave();
}

function renderNenAbilitiesList() {
  const container = document.getElementById("lista-habilidades-nen");
  if (!container) return;

  container.innerHTML = "";
  if (!state.nenAbilities.length) {
    const empty = document.createElement("p");
    empty.className = "texto-nen";
    empty.textContent = "Nenhuma técnica cadastrada ainda. Adicione Ten, Zetsu, Ren ou seu Hatsu acima.";
    container.appendChild(empty);
    return;
  }

  state.nenAbilities.forEach((hab) => {
    const card = document.createElement("div");
    card.className = "hab-item-card";

    const info = document.createElement("div");
    info.className = "hab-item-info";

    const title = document.createElement("div");
    title.className = "hab-item-titulo";
    title.textContent = hab.name;

    const meta = document.createElement("div");
    meta.className = "hab-item-meta";
    meta.textContent = `${hab.type} · Custo: ${hab.cost} PE`;

    info.appendChild(title);
    info.appendChild(meta);

    if (hab.desc) {
      const desc = document.createElement("div");
      desc.className = "hab-item-desc";
      desc.textContent = hab.desc;
      info.appendChild(desc);
    }

    if (Object.prototype.hasOwnProperty.call(state.lastAbilityFeedback, hab.id) && state.lastAbilityFeedback[hab.id]) {
      const fb = document.createElement("div");
      fb.className = "hab-item-feedback";
      fb.textContent = state.lastAbilityFeedback[hab.id];
      info.appendChild(fb);
    }

    const actions = document.createElement("div");
    actions.className = "hab-item-acoes";

    const useBtn = document.createElement("button");
    useBtn.type = "button";
    useBtn.className = "btn-arkan btn-azul btn-mini";
    useBtn.textContent = `Usar Habilidade (-${hab.cost} PE)`;
    useBtn.addEventListener("click", () => useNenAbility(hab));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn-arkan btn-perigo btn-mini";
    delBtn.textContent = "Remover";
    delBtn.addEventListener("click", () => {
      if (isInspectionReadOnlyActive()) return;
      state.nenAbilities = state.nenAbilities.filter((item) => item.id !== hab.id);
      delete state.lastAbilityFeedback[hab.id];
      syncAbilitiesToHiddenInput();
      renderNenAbilitiesList();
      scheduleAutoSave();
    });

    actions.appendChild(useBtn);
    actions.appendChild(delBtn);

    card.appendChild(info);
    card.appendChild(actions);
    container.appendChild(card);
  });
}

function handleAddNenAbility() {
  if (isInspectionReadOnlyActive()) return;
  const nameEl = document.getElementById("hab-nome-input");
  const typeEl = document.getElementById("hab-tipo-input");
  const costEl = document.getElementById("hab-custo-input");
  const descEl = document.getElementById("hab-desc-input");

  const name = sanitizeSingleLine(nameEl ? nameEl.value : "", 120);
  if (!name) {
    setStatusBanner("Informe o nome da técnica ou Hatsu antes de adicionar.", "warning");
    return;
  }

  const type = sanitizeSingleLine(typeEl ? typeEl.value : "Princípio Básico", 60);
  const cost = Math.min(999, Math.max(0, Math.trunc(Number(costEl ? costEl.value : 0) || 0)));
  const desc = sanitizeText(descEl ? descEl.value : "", 600);

  state.nenAbilities.push({
    id: `hab-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    name,
    type,
    cost,
    desc
  });

  if (nameEl) nameEl.value = "";
  if (descEl) descEl.value = "";

  syncAbilitiesToHiddenInput();
  renderNenAbilitiesList();
  setStatusBanner(`Técnica "${name}" adicionada ao catálogo de Nen.`, "success");
  scheduleAutoSave();
}

/* --------------------------------------------------------------------------
   Automação e QoL: Status Automáticos + Alerta de Sobrecarga + JSON/PDF
   -------------------------------------------------------------------------- */
function recalculateAutoStatusValues() {
  const autoCheck = document.getElementById("auto-calc-status");
  if (!autoCheck || !autoCheck.checked) return;

  const nv = Math.max(1, Math.trunc(Number(document.getElementById("nv-val")?.value) || 1));
  const agi = Math.trunc(Number(document.getElementById("attr-agi")?.value) || 1);
  const ca = Math.trunc(Number(document.getElementById("attr-ca")?.value) || 1);
  const vig = Math.trunc(Number(document.getElementById("attr-vig")?.value) || 1);

  const vidaMaxEl = document.getElementById("vida-max");
  const peMaxEl = document.getElementById("pe-max");
  const sanMaxEl = document.getElementById("san-max");
  const defTotalEl = document.getElementById("def-total");
  const defEsquivaEl = document.getElementById("def-esquiva");

  const calcVidaMax = Math.max(1, 16 + vig * 4 + (nv - 1) * (4 + Math.max(0, vig)));
  const calcPeMax = Math.max(1, 4 + ca * 3 + (nv - 1) * (2 + Math.max(0, ca)));
  const calcSanMax = Math.max(1, 12 + ca * 3 + (nv - 1) * 3);
  const defOutros = Math.trunc(Number(document.getElementById("def-total-outros")?.value) || 0);
  const esqOutros = Math.trunc(Number(document.getElementById("def-esquiva-outros")?.value) || 0);
  const calcDef = 10 + agi + defOutros;
  const calcEsq = 10 + agi + esqOutros;

  if (vidaMaxEl && document.activeElement !== vidaMaxEl) vidaMaxEl.value = String(calcVidaMax);
  if (peMaxEl && document.activeElement !== peMaxEl) peMaxEl.value = String(calcPeMax);
  if (sanMaxEl && document.activeElement !== sanMaxEl) sanMaxEl.value = String(calcSanMax);
  if (defTotalEl && document.activeElement !== defTotalEl) defTotalEl.value = String(calcDef);
  if (defEsquivaEl && document.activeElement !== defEsquivaEl) defEsquivaEl.value = String(calcEsq);
}

function evaluateOverloadState() {
  const sumIntCheck = document.getElementById("somar-intelecto");
  const espacosAtualEl = document.getElementById("espacos-atual");
  const espacosMaxEl = document.getElementById("espacos-max");
  const intAttrEl = document.getElementById("attr-int");

  const currentLoad = Math.trunc(Number(espacosAtualEl?.value) || 0);
  const baseMaxSlots = Math.trunc(Number(espacosMaxEl?.value) || 5);
  const intBonus = sumIntCheck && sumIntCheck.checked ? Math.max(0, Math.trunc(Number(intAttrEl?.value) || 0)) : 0;
  const effectiveMaxSlots = baseMaxSlots + intBonus;

  const isOverloaded = currentLoad > effectiveMaxSlots;

  const alertSkills = document.getElementById("alerta-sobrecarga-pericias");
  const alertEquip = document.getElementById("alerta-sobrecarga-equip");
  const cargaBar = document.getElementById("barra-carga-container");

  if (alertSkills) alertSkills.hidden = !isOverloaded;
  if (alertEquip) alertEquip.hidden = !isOverloaded;
  if (cargaBar) cargaBar.classList.toggle("em-sobrecarga", isOverloaded);

  return isOverloaded;
}

function handleUserExportJson() {
  const payload = buildSanitizedCloudPayload();
  const exportObj = {
    sistema: "Ordem de Arkan",
    exportadoEm: new Date().toISOString(),
    nomeAgente: sanitizeSingleLine(document.getElementById("nome")?.value || "agente", 60) || "agente",
    fields: payload.fields
  };

  const serialized = JSON.stringify(exportObj, null, 2);
  const safeFileSlug = exportObj.nomeAgente
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .toLowerCase();

  try {
    const blob = new Blob([serialized], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ficha_arkan_${safeFileSlug || "agente"}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setStatusBanner("Arquivo JSON da ficha baixado com sucesso.", "success");
  } catch (err) {
    const msg = recordTechnicalError("Exportar JSON", err);
    setStatusBanner(msg, "error");
  }
}

function handleUserImportJsonFile(event) {
  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Desative 'Somente leitura' antes de importar uma ficha.", "warning");
    return;
  }

  const fileInput = event.target;
  const file = fileInput && fileInput.files ? fileInput.files[0] : null;
  if (!file) return;

  if (file.size > 500000) {
    setStatusBanner("Arquivo JSON muito grande (limite: 500 KB).", "error");
    fileInput.value = "";
    return;
  }

  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const parsed = JSON.parse(String(reader.result || ""));
      if (!parsed || typeof parsed !== "object" || !parsed.fields || typeof parsed.fields !== "object") {
        setStatusBanner("Arquivo JSON inválido: estrutura de ficha não reconhecida.", "error");
        return;
      }

      const safeFields = createSafeRecord();
      Object.entries(parsed.fields).slice(0, 1500).forEach(([k, v]) => {
        if (!isValidFieldKey(k) || k === ADMIN_NOTICE_FIELD_KEY || k === MULTI_SLOTS_FIELD_KEY) return;
        if (typeof v === "boolean") safeFields[k] = v;
        else if (typeof v === "string" || typeof v === "number") safeFields[k] = String(v).slice(0, 30000);
      });

      resetSheetFieldsToDefault();
      applySheetData({ fields: safeFields }, true);
      saveCurrentFormIntoActiveSlotMemory();
      setStatusBanner("Ficha anterior substituída e novos dados importados com sucesso.", "success");
      await persistSheet(true);
    } catch (err) {
      const msg = recordTechnicalError("Importar JSON", err);
      setStatusBanner(msg, "error");
    } finally {
      fileInput.value = "";
    }
  };
  reader.readAsText(file);
}

/* --------------------------------------------------------------------------
   Recursos para Aba Guilda (Loja/Banco) e Múltiplas Fichas por Conta
   -------------------------------------------------------------------------- */
function renderGuildShopCatalog() {
  const listEl = document.getElementById("guilda-loja-lista");
  if (!listEl) return;

  listEl.innerHTML = "";
  GUILD_SHOP_CATALOG.forEach((item) => {
    const row = document.createElement("div");
    row.className = "guilda-loja-item";

    const info = document.createElement("div");
    info.innerHTML = `<strong>${item.name}</strong> · Cat. ${item.category} · Espaço ${item.space} · <strong>${item.price} moedas</strong><br><small>${item.desc}</small>`;

    const buyBtn = document.createElement("button");
    buyBtn.type = "button";
    buyBtn.className = "btn-arkan btn-azul btn-mini";
    buyBtn.textContent = `Comprar (${item.price})`;
    buyBtn.addEventListener("click", () => handleBuyGuildShopItem(item));

    row.appendChild(info);
    row.appendChild(buyBtn);
    listEl.appendChild(row);
  });
}

function spendGuildCoins(amount, reasonText) {
  if (isInspectionReadOnlyActive()) return false;
  const coinsEl = document.getElementById("guilda-moedas-total");
  if (!coinsEl) return false;

  const currentCoins = Math.trunc(Number(coinsEl.value) || 0);
  const cost = Math.max(1, Math.trunc(Number(amount) || 0));

  if (currentCoins < cost) {
    setStatusBanner(
      `Moedas insuficientes na Guilda (necessário: ${cost} · saldo atual: ${currentCoins}).`,
      "warning"
    );
    return false;
  }

  coinsEl.value = String(currentCoins - cost);
  setStatusBanner(
    `Gasto registrado: -${cost} moedas (${sanitizeSingleLine(reasonText, 80)}). Saldo restante: ${currentCoins - cost}.`,
    "success"
  );
  scheduleAutoSave();
  return true;
}

function addItemToInventoryFirstFreeRow(item) {
  const rows = document.querySelectorAll("#tabela-itens tbody tr");
  for (let i = 0; i < rows.length; i += 1) {
    const inputs = rows[i].querySelectorAll("input");
    if (inputs.length >= 4 && !inputs[0].value.trim()) {
      inputs[0].value = item.name;
      inputs[1].value = item.desc;
      inputs[2].value = String(item.category);
      inputs[3].value = String(item.space);
      return true;
    }
  }
  return false;
}

function handleBuyGuildShopItem(item) {
  if (!spendGuildCoins(item.price, `Compra: ${item.name}`)) return;

  const added = addItemToInventoryFirstFreeRow(item);
  const espacosAtualEl = document.getElementById("espacos-atual");
  if (espacosAtualEl && item.space > 0) {
    const cur = Math.trunc(Number(espacosAtualEl.value) || 0);
    espacosAtualEl.value = String(cur + item.space);
  }

  recalculateSkillsTable();
  if (!added) {
    setStatusBanner(
      `Compra de "${item.name}" debitada (-${item.price} moedas), mas a tabela de itens está cheia.`,
      "warning"
    );
  }
  scheduleAutoSave();
}

function syncSlotDropdownUI() {
  const selectEl = document.getElementById("ficha-slot-select");
  if (!selectEl) return;

  const slotEntries = Object.entries(state.accountSlots.slots || {});
  selectEl.innerHTML = "";

  slotEntries.forEach(([slotId, slotData], idx) => {
    const opt = document.createElement("option");
    opt.value = slotId;
    const displayName = sanitizeSingleLine(slotData?.name || `Agente ${idx + 1}`, 45) || `Agente ${idx + 1}`;
    opt.textContent = `${idx + 1}. ${displayName}`;
    if (slotId === state.accountSlots.activeSlotId) {
      opt.selected = true;
    }
    selectEl.appendChild(opt);
  });
}

function readRawFormControlsMap() {
  recalculateSkillsTable();
  syncAbilitiesToHiddenInput();

  const fields = createSafeRecord();
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return fields;

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl, index) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (
      ctrl.id === "hab-nome-input" ||
      ctrl.id === "hab-tipo-input" ||
      ctrl.id === "hab-custo-input" ||
      ctrl.id === "hab-desc-input" ||
      ctrl.id === "guilda-gasto-valor" ||
      ctrl.id === "guilda-gasto-motivo" ||
      ctrl.id === "suporte-mensagem"
    ) {
      return;
    }

    const key = buildFieldKey(ctrl, index);
    if (!isValidFieldKey(key)) return;

    if (ctrl.type === "checkbox") {
      fields[key] = Boolean(ctrl.checked);
    } else {
      const normalized = normalizeControlValue(ctrl, ctrl.value);
      if (ctrl.value !== normalized && document.activeElement !== ctrl) {
        ctrl.value = normalized;
      }
      fields[key] = normalized;
    }
  });

  return fields;
}

function saveCurrentFormIntoActiveSlotMemory() {
  const activeId = state.accountSlots.activeSlotId || "slot-1";
  const currentFields = readRawFormControlsMap();
  const existingName = state.accountSlots.slots[activeId]?.name || "Agente Principal";
  const agentName = sanitizeSingleLine(currentFields["id:nome"] || "", 45) || existingName;

  state.accountSlots.slots[activeId] = {
    name: agentName,
    fields: currentFields
  };
  syncSlotDropdownUI();
}

async function handleSwitchAccountSlot(nextSlotId) {
  if (!nextSlotId || nextSlotId === state.accountSlots.activeSlotId) return;
  if (!Object.prototype.hasOwnProperty.call(state.accountSlots.slots, nextSlotId)) return;

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  saveCurrentFormIntoActiveSlotMemory();

  state.accountSlots.activeSlotId = nextSlotId;
  const targetSlot = state.accountSlots.slots[nextSlotId];

  resetSheetFieldsToDefault();
  applySheetData({ fields: targetSlot.fields || createSafeRecord() }, true);
  syncSlotDropdownUI();
  setStatusBanner(`Ficha alternada para "${targetSlot.name}".`, "info");
  await persistSheet(true);
}

async function handleCreateNewAccountSlot() {
  if (isInspectionReadOnlyActive() || state.isSaving) return;

  const existingKeys = Object.keys(state.accountSlots.slots || {});
  if (existingKeys.length >= MAX_ACCOUNT_SLOTS) {
    setStatusBanner(`Limite máximo de ${MAX_ACCOUNT_SLOTS} fichas por conta atingido.`, "warning");
    return;
  }

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  saveCurrentFormIntoActiveSlotMemory();

  const newId = `slot-${Date.now()}`;
  const label = `Novo Agente #${existingKeys.length + 1}`;
  state.accountSlots.activeSlotId = newId;

  resetSheetFieldsToDefault();
  const nomeEl = document.getElementById("nome");
  if (nomeEl) nomeEl.value = label;

  saveCurrentFormIntoActiveSlotMemory();
  state.lastSavedSnapshot = "";
  setStatusBanner(`Nova ficha "${label}" criada. A ficha anterior continua salva no seletor acima.`, "success");
  await persistSheet(true);
}

async function handleDeleteCurrentAccountSlot() {
  if (isInspectionReadOnlyActive() || state.isSaving) return;
  const keys = Object.keys(state.accountSlots.slots || {});
  if (keys.length <= 1) {
    setStatusBanner("Você precisa manter pelo menos 1 ficha na conta. Use 'Excluir ficha' para zerá-la.", "warning");
    return;
  }

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  const currentId = state.accountSlots.activeSlotId;
  delete state.accountSlots.slots[currentId];

  const remainingKeys = Object.keys(state.accountSlots.slots);
  const fallbackId = remainingKeys[0];
  state.accountSlots.activeSlotId = fallbackId;

  resetSheetFieldsToDefault();
  applySheetData({ fields: state.accountSlots.slots[fallbackId].fields || createSafeRecord() }, true);
  syncSlotDropdownUI();
  state.lastSavedSnapshot = "";
  setStatusBanner("Ficha removida da lista da conta.", "success");
  await persistSheet(true);
}

/* --------------------------------------------------------------------------
   Mensagens Temporárias do Admin por UID e para Todos + Tempo Real (onSnapshot)
   -------------------------------------------------------------------------- */
function normalizeNoticeMinutes(rawMinutes) {
  const num = Number(rawMinutes);
  if (!Number.isFinite(num) || num <= 0) return MAX_NOTICE_MINUTES;
  return Math.min(MAX_NOTICE_MINUTES, Math.max(1, Math.trunc(num)));
}

function normalizeNoticePriority(rawPriority) {
  return rawPriority === "urgent" ? "urgent" : "normal";
}

function formatDurationLabel(minutes) {
  const safeMin = normalizeNoticeMinutes(minutes);
  if (safeMin < 60) {
    return `${safeMin} min`;
  }
  const wholeHours = Math.floor(safeMin / 60);
  const remMinutes = safeMin % 60;
  return remMinutes === 0 ? `${wholeHours}h` : `${wholeHours}h ${remMinutes}min`;
}

function formatRemainingTimeLabel(expiresAtMs) {
  const diffMs = Number(expiresAtMs) - Date.now();
  if (!Number.isFinite(diffMs) || diffMs <= 0) return "expirado";
  const totalMin = Math.max(1, Math.ceil(diffMs / 60000));
  return `restam ~${formatDurationLabel(totalMin)}`;
}

function buildEncodedNoticePayload(messageText, minutesValue, priorityValue = "normal") {
  const cleanText = sanitizeText(String(messageText ?? ""), 600).trim();
  if (!cleanText) return "";

  const minutes = normalizeNoticeMinutes(minutesValue);
  const priority = normalizeNoticePriority(priorityValue);
  const nowMs = Date.now();
  const maxAllowedExpiryMs = nowMs + MAX_NOTICE_MINUTES * 60 * 1000;
  const requestedExpiryMs = nowMs + minutes * 60 * 1000;
  const expiresAtMs = Math.min(maxAllowedExpiryMs, requestedExpiryMs);

  return JSON.stringify({
    msg: cleanText,
    minutes,
    hours: Number((minutes / 60).toFixed(2)),
    priority,
    sentAt: nowMs,
    expiresAt: expiresAtMs
  });
}

function parseActiveNoticeFromFields(fieldsObj) {
  if (!fieldsObj || typeof fieldsObj !== "object") return null;
  if (!Object.prototype.hasOwnProperty.call(fieldsObj, ADMIN_NOTICE_FIELD_KEY)) return null;

  const raw = fieldsObj[ADMIN_NOTICE_FIELD_KEY];
  if (typeof raw !== "string" || !raw.trim() || raw.length > 2000) return null;

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;

    const cleanMsg = sanitizeText(String(parsed.msg ?? ""), 600).trim();
    const sentAt = Number(parsed.sentAt);
    const expiresAt = Number(parsed.expiresAt);
    const rawMin =
      parsed.minutes !== undefined && parsed.minutes !== null
        ? parsed.minutes
        : Number(parsed.hours) * 60;
    const minutes = normalizeNoticeMinutes(rawMin);
    const priority = normalizeNoticePriority(parsed.priority);

    if (!cleanMsg || !Number.isFinite(expiresAt)) return null;

    const nowMs = Date.now();
    const hardCapMs = (Number.isFinite(sentAt) ? sentAt : nowMs) + MAX_NOTICE_MINUTES * 60 * 1000;
    const effectiveExpiryMs = Math.min(expiresAt, hardCapMs);

    if (nowMs >= effectiveExpiryMs) {
      return null;
    }

    return {
      msg: cleanMsg,
      minutes,
      priority,
      expiresAt: effectiveExpiryMs
    };
  } catch {
    return null;
  }
}

function pruneExpiredNoticeInMemory() {
  if (state.activeNotice && Date.now() >= (state.activeNotice.expiresAt || 0)) {
    state.activeNotice = null;
    return true;
  }
  return false;
}

function isSameNoticeState(a, b) {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return (
    a.msg === b.msg &&
    a.priority === b.priority &&
    Math.abs((a.expiresAt || 0) - (b.expiresAt || 0)) < 2000
  );
}

function stopNoticeRealtimeListener() {
  if (typeof state.noticeUnsubscribe === "function") {
    try {
      state.noticeUnsubscribe();
    } catch {
      // Ignora erro ao encerrar listener
    }
  }
  state.noticeUnsubscribe = null;
  state.listenedNoticeUid = "";
}

function startNoticeRealtimeListener(targetUid) {
  const cleanUid = sanitizeTargetUid(targetUid);
  if (!cleanUid || !state.user || state.offlineMode || state.isSwitchingSession || !state.firebaseReady || !state.db || !state.firebaseModules) {
    stopNoticeRealtimeListener();
    return;
  }

  if (state.listenedNoticeUid === cleanUid && typeof state.noticeUnsubscribe === "function") {
    return;
  }

  stopNoticeRealtimeListener();

  const { doc, onSnapshot } = state.firebaseModules.firestoreMod;
  if (typeof onSnapshot !== "function") return;

  const docRef = doc(state.db, FIRESTORE_COLLECTION, cleanUid);
  const boundGen = state.sessionGen;
  const boundAuthUid = state.user.uid;
  state.listenedNoticeUid = cleanUid;

  state.noticeUnsubscribe = onSnapshot(
    docRef,
    (snap) => {
      if (boundGen !== state.sessionGen || !state.user || state.user.uid !== boundAuthUid || state.offlineMode) {
        return;
      }
      const fields = snap.exists() ? snap.data()?.fields : null;
      const nextNotice = parseActiveNoticeFromFields(fields);
      const changed = !isSameNoticeState(state.activeNotice, nextNotice);

      if (fields && cleanUid === state.user.uid) {
        const syncedTickets = parseSupportTicketsFromFields(fields, cleanUid);
        const prevById = new Map((state.supportTickets || []).map((item) => [item.id, item]));
        syncedTickets.forEach((nextT) => {
          const prevT = prevById.get(nextT.id);
          if (prevT && prevT.status !== nextT.status) {
            applyTicketStatusAutoMessage(nextT);
          }
        });
        state.supportTickets = syncedTickets;
        persistSupportTicketsLocal();
        renderUserSupportTickets();
        renderTopTicketTimerAndAutoNotice();
        if (isCurrentUserAdmin()) {
          refreshAdminSupportInbox();
        }
      }

      if (changed) {
        const hadNoNoticeBefore = !state.activeNotice;
        state.activeNotice = nextNotice;
        scheduleNoticeExpiryCheck();
        renderPlayerNoticeBanner();
        renderAdminCommandFunctionsBelow();

        if (nextNotice && (!isCurrentUserAdmin() || state.adminTargetUid === cleanUid)) {
          setStatusBanner(
            nextNotice.priority === "urgent"
              ? `Novo AVISO URGENTE recebido: ${nextNotice.msg}`
              : `Novo recado recebido: ${nextNotice.msg}`,
            nextNotice.priority === "urgent" ? "warning" : "info"
          );
        } else if (!nextNotice && !hadNoNoticeBefore) {
          setStatusBanner("O recado ativo foi encerrado ou removido.", "info");
        }
      }
    },
    (err) => {
      if (boundGen !== state.sessionGen || !state.user) return;
      recordTechnicalError("Listener Tempo Real (onSnapshot)", err, `UID alvo: ${cleanUid}`);
    }
  );
}

function scheduleNoticeExpiryCheck() {
  if (state.noticeExpiryTimer) {
    clearTimeout(state.noticeExpiryTimer);
    state.noticeExpiryTimer = null;
  }

  if (!state.activeNotice || !Number.isFinite(state.activeNotice.expiresAt)) return;

  const remainingMs = state.activeNotice.expiresAt - Date.now();
  if (remainingMs <= 0) {
    state.activeNotice = null;
    renderPlayerNoticeBanner();
    renderAdminCommandFunctionsBelow();
    return;
  }

  state.noticeExpiryTimer = setTimeout(() => {
    state.noticeExpiryTimer = null;
    if (pruneExpiredNoticeInMemory()) {
      renderPlayerNoticeBanner();
      renderAdminCommandFunctionsBelow();
    }
  }, Math.min(remainingMs + 250, 2147483647));
}

function renderPlayerNoticeBanner() {
  pruneExpiredNoticeInMemory();
  const banner = document.getElementById("player-admin-notice-banner");
  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);

  if (!hasSession || state.offlineMode || !state.activeNotice || Date.now() >= (state.activeNotice.expiresAt || 0)) {
    if (banner) banner.hidden = true;
    return;
  }

  ensurePlayerNoticeBannerElement();
  const activeBanner = document.getElementById("player-admin-notice-banner");
  if (!activeBanner) return;

  const isUrgent = state.activeNotice.priority === "urgent";
  activeBanner.style.border = isUrgent
    ? "1px solid rgba(255, 99, 99, 0.85)"
    : "1px solid rgba(255, 217, 102, 0.55)";
  activeBanner.style.background = isUrgent
    ? "rgba(62, 22, 28, 0.96)"
    : "rgba(34, 42, 54, 0.96)";

  const expDate = new Date(state.activeNotice.expiresAt);
  const expFormatted = expDate.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit"
  });

  activeBanner.innerHTML = "";

  const header = document.createElement("div");
  header.style.cssText = "display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; margin-bottom: 6px;";

  const title = document.createElement("strong");
  title.textContent = isUrgent
    ? "AVISO URGENTE DO ADMINISTRADOR"
    : "Recado do Administrador";
  title.style.cssText = isUrgent
    ? "color: #ff8a80; font-size: 13px; letter-spacing: 0.4px;"
    : "color: #ffe082; font-size: 13px;";

  const meta = document.createElement("span");
  meta.textContent = `Duração: ${formatDurationLabel(state.activeNotice.minutes)} (${formatRemainingTimeLabel(state.activeNotice.expiresAt)} · expira em ${expFormatted})`;
  meta.style.cssText = "color: #d6dee6; font-size: 12px;";

  const body = document.createElement("p");
  body.textContent = state.activeNotice.msg;
  body.style.cssText = "margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 14px; line-height: 1.45;";

  header.appendChild(title);
  header.appendChild(meta);
  activeBanner.appendChild(header);
  activeBanner.appendChild(body);
  activeBanner.hidden = false;
}

function ensurePlayerNoticeBannerElement() {
  if (document.getElementById("player-admin-notice-banner")) return;
  const appFicha = document.getElementById("app-ficha");
  const mainEl = document.querySelector("main.container");
  const anchorParent = mainEl && mainEl.parentNode ? mainEl.parentNode : appFicha;
  if (!anchorParent) return;

  const box = document.createElement("aside");
  box.id = "player-admin-notice-banner";
  box.hidden = true;
  box.setAttribute("role", "status");
  box.setAttribute("aria-live", "polite");
  box.style.cssText = [
    "margin: 10px auto 12px",
    "padding: 12px 14px",
    "max-width: 1120px",
    "border-radius: 10px",
    "border: 1px solid rgba(255, 217, 102, 0.55)",
    "background: rgba(34, 42, 54, 0.96)",
    "color: #f4f6f8"
  ].join(";");

  const releaseBanner = document.getElementById("site-release-notes-banner");
  const adminBar = document.getElementById("admin-uid-bar");
  if (adminBar && adminBar.parentNode === anchorParent) {
    anchorParent.insertBefore(box, adminBar.nextSibling);
  } else if (releaseBanner && releaseBanner.parentNode === anchorParent) {
    anchorParent.insertBefore(box, releaseBanner.nextSibling);
  } else if (mainEl && mainEl.parentNode === anchorParent) {
    anchorParent.insertBefore(box, mainEl);
  } else {
    anchorParent.appendChild(box);
  }
}

/* --------------------------------------------------------------------------
   Helpers Exclusivos da Conta Admin
   -------------------------------------------------------------------------- */
function isCurrentUserAdmin() {
  return Boolean(state.user && typeof state.user.uid === "string" && state.user.uid === ADMIN_UID);
}

function isInspectionReadOnlyActive() {
  return Boolean(isCurrentUserAdmin() && state.adminReadOnly);
}

function sanitizeTargetUid(rawUid) {
  const clean = sanitizeSingleLine(String(rawUid ?? ""), 128);
  return UID_REGEX.test(clean) ? clean : "";
}

function appendAdminLog(actionText) {
  if (!isCurrentUserAdmin()) return;
  const clean = sanitizeSingleLine(actionText, 180);
  if (!clean) return;
  const timeStr = new Date().toLocaleTimeString("pt-BR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
  state.adminLogs = [`[${timeStr}] ${clean}`, ...state.adminLogs].slice(0, MAX_ADMIN_LOGS);
  if (state.adminActiveCommand === "/log") {
    renderAdminCommandFunctionsBelow();
  }
}

function captureBaselineFields(fieldsObj) {
  const copy = createSafeRecord();
  if (!fieldsObj || typeof fieldsObj !== "object") {
    state.baselineFields = copy;
    return;
  }
  Object.entries(fieldsObj).forEach(([k, v]) => {
    if (isValidFieldKey(k)) {
      copy[k] = v;
    }
  });
  state.baselineFields = copy;
}

function computeSheetDiffList() {
  const current = collectSheetData().fields;
  const baseline = state.baselineFields || createSafeRecord();
  const allKeys = Array.from(new Set([...Object.keys(baseline), ...Object.keys(current)])).sort();
  const changes = [];

  for (let i = 0; i < allKeys.length; i += 1) {
    const key = allKeys[i];
    if (
      !isValidFieldKey(key) ||
      key === ADMIN_NOTICE_FIELD_KEY ||
      key === MULTI_SLOTS_FIELD_KEY ||
      key === PRESENCE_FIELD_KEY ||
      key === SUPPORT_FIELD_KEY
    ) {
      continue;
    }
    const oldVal = Object.prototype.hasOwnProperty.call(baseline, key) ? baseline[key] : "";
    const newVal = Object.prototype.hasOwnProperty.call(current, key) ? current[key] : "";
    if (String(oldVal) !== String(newVal)) {
      const label = key.startsWith("id:") ? key.slice(3) : key;
      changes.push(`${label}: "${String(oldVal)}" → "${String(newVal)}"`);
    }
  }
  return changes;
}

function saveAdminTargetUidToStorage(uid) {
  try {
    if (uid) {
      sessionStorage.setItem(STORAGE_KEYS.ADMIN_TARGET_UID, uid);
    } else {
      sessionStorage.removeItem(STORAGE_KEYS.ADMIN_TARGET_UID);
    }
  } catch {
    // Ignora falha
  }
}

function loadAdminTargetUidFromStorage() {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.ADMIN_TARGET_UID) || "";
    return sanitizeTargetUid(raw);
  } catch {
    return "";
  }
}

function recordRecentAdminUid(uid) {
  const clean = sanitizeTargetUid(uid);
  if (!clean) return;
  const next = [clean, ...state.adminRecentUids.filter((item) => item !== clean)].slice(0, MAX_RECENT_UIDS);
  state.adminRecentUids = next;
  try {
    sessionStorage.setItem(STORAGE_KEYS.ADMIN_RECENT_UIDS, JSON.stringify(next));
  } catch {
    // Ignora falha
  }
  if (state.adminActiveCommand === "/uid" || state.adminActiveCommand === "/minha") {
    renderAdminCommandFunctionsBelow();
  }
}

function loadRecentAdminUidsFromStorage() {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.ADMIN_RECENT_UIDS);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map(sanitizeTargetUid).filter(Boolean).slice(0, MAX_RECENT_UIDS);
  } catch {
    return [];
  }
}

function getActiveTargetUid() {
  if (!state.user || !state.user.uid) return "";
  if (isCurrentUserAdmin() && state.adminTargetUid) {
    return state.adminTargetUid;
  }
  return state.user.uid;
}

function applySheetReadOnlyState() {
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const lock = isInspectionReadOnlyActive();
  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (ctrl.tagName === "SELECT" || ctrl.type === "checkbox") {
      ctrl.disabled = lock;
    } else {
      ctrl.readOnly = lock;
      ctrl.setAttribute("aria-readonly", lock ? "true" : "false");
    }
  });
}

function syncAdminQuickInputsFromSheet() {
  const sheetNv = document.getElementById("nv-val");
  const sheetRank = document.getElementById("rank-val");
  const sheetSlots = document.getElementById("espacos-max");

  if (sheetNv && document.activeElement?.id !== "admin-fn-nv") {
    state.adminDraftNv = normalizeNumericValue("nv-val", sheetNv.value || "1");
  }
  if (sheetRank && document.activeElement?.id !== "admin-fn-rank") {
    const cleanRank = normalizeRankValue(sheetRank.value || "E");
    state.adminDraftRank = ALLOWED_RANKS.includes(cleanRank) ? cleanRank : "E";
  }
  if (sheetSlots && document.activeElement?.id !== "admin-fn-slots") {
    state.adminDraftSlots = normalizeNumericValue("espacos-max", sheetSlots.value || "5");
  }
}

function resolveCommandNameFromInput(rawInput) {
  const clean = sanitizeSingleLine(String(rawInput ?? ""), 120).trim();
  if (!clean) return "";
  const tokens = clean.split(/\s+/);
  const firstToken = tokens[0].toLowerCase();
  const normalizedToken = firstToken.startsWith("/") ? firstToken : `/${firstToken}`;

  if (
    normalizedToken === "/removertodos" ||
    normalizedToken === "/remover-todos" ||
    normalizedToken === "/limpartodos" ||
    (normalizedToken === "/remover" && (tokens[1] || "").toLowerCase() === "todos")
  ) {
    return "/removertodos";
  }
  if (normalizedToken === "/ajuste" || normalizedToken === "/nv" || normalizedToken === "/rank") {
    return "/stats";
  }
  if (normalizedToken === "/exportar" || normalizedToken === "/importar") {
    return "/json";
  }
  if (normalizedToken === "/todosurgente" || normalizedToken === "/all") {
    return "/todos";
  }
  if (normalizedToken === "/help") {
    return "/ajuda";
  }

  const found = ADMIN_COMMAND_CATALOG.find((item) => item.cmd === normalizedToken);
  return found ? found.cmd : normalizedToken;
}

function renderActiveCommandsStrip() {
  const strip = document.getElementById("admin-all-commands-box");
  const toggleBtn = document.getElementById("admin-toggle-all-cmds-btn");
  if (!strip || !toggleBtn) return;

  toggleBtn.textContent = state.adminAllCommandsActive
    ? "Todos os comandos: ATIVOS (ON)"
    : "Ativar todos os comandos";
  toggleBtn.style.background = state.adminAllCommandsActive
    ? "rgba(255, 217, 102, 0.22)"
    : "transparent";
  toggleBtn.style.color = state.adminAllCommandsActive ? "#ffd966" : "#e4e4ec";
  toggleBtn.style.borderColor = state.adminAllCommandsActive
    ? "#ffd966"
    : "rgba(255,255,255,0.25)";

  if (!state.adminAllCommandsActive) {
    strip.hidden = true;
    strip.innerHTML = "";
    return;
  }

  strip.hidden = false;
  strip.innerHTML = "";

  const header = document.createElement("div");
  header.textContent = "Comandos ativos (clique para carregar no prompt e exibir as funções abaixo):";
  header.style.cssText = "font-size: 12px; color: #ffd966; font-weight: 600; margin-bottom: 6px;";
  strip.appendChild(header);

  const grid = document.createElement("div");
  grid.style.cssText = "display: flex; flex-wrap: wrap; gap: 6px;";

  ADMIN_COMMAND_CATALOG.forEach((item) => {
    const btn = document.createElement("button");
    btn.type = "button";
    const isSelected = state.adminActiveCommand === item.cmd;
    btn.textContent = `${item.cmd} — ${item.desc}`;
    btn.style.cssText = [
      "padding: 5px 9px",
      "border-radius: 7px",
      "font-size: 11px",
      "cursor: pointer",
      isSelected
        ? "border: 1px solid #ffd966; background: rgba(255,217,102,0.2); color: #ffd966; font-weight: 700;"
        : "border: 1px solid rgba(255,255,255,0.18); background: rgba(10,14,18,0.8); color: #e4e4ec;"
    ].join(";");

    btn.addEventListener("click", () => {
      const promptInput = document.getElementById("admin-prompt-input");
      if (promptInput) {
        promptInput.value = `${item.cmd} `;
        promptInput.focus();
      }
      state.adminActiveCommand = item.cmd;
      renderActiveCommandsStrip();
      renderAdminCommandFunctionsBelow();
    });

    grid.appendChild(btn);
  });

  strip.appendChild(grid);
}

function renderAdminCommandFunctionsBelow() {
  pruneExpiredNoticeInMemory();
  const box = document.getElementById("admin-command-functions-panel");
  if (!box) return;

  const cmd = state.adminActiveCommand;
  if (!cmd) {
    box.hidden = true;
    box.innerHTML = "";
    return;
  }

  box.hidden = false;
  box.innerHTML = "";

  const titleRow = document.createElement("div");
  titleRow.style.cssText = "display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px;";

  const title = document.createElement("strong");
  const spec = ADMIN_COMMAND_CATALOG.find((c) => c.cmd === cmd);
  title.textContent = spec
    ? `Funções do comando ${spec.syntax} — ${spec.desc}`
    : `Funções do comando ${cmd}`;
  title.style.cssText = "color: #ffd966; font-size: 12px;";

  const hideBtn = document.createElement("button");
  hideBtn.type = "button";
  hideBtn.textContent = "Ocultar";
  hideBtn.style.cssText = "padding: 3px 8px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.2); background: transparent; color: #ccc; font-size: 11px; cursor: pointer;";
  hideBtn.addEventListener("click", () => {
    state.adminActiveCommand = "";
    renderActiveCommandsStrip();
    renderAdminCommandFunctionsBelow();
  });

  titleRow.appendChild(title);
  titleRow.appendChild(hideBtn);
  box.appendChild(titleRow);

  if (cmd === "/uid" || cmd === "/minha") {
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

    const uidInput = document.createElement("input");
    uidInput.type = "text";
    uidInput.value = state.adminDraftUid || state.adminTargetUid || "";
    uidInput.placeholder = "Cole o UID do jogador...";
    uidInput.style.cssText = "flex: 1 1 200px; padding: 7px 10px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    uidInput.addEventListener("input", () => {
      state.adminDraftUid = uidInput.value;
    });

    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.textContent = "Carregar UID";
    loadBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: none; background: #2b8a6e; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer;";
    loadBtn.addEventListener("click", () => handleAdminLoadTargetUid(uidInput.value));

    const selfBtn = document.createElement("button");
    selfBtn.type = "button";
    selfBtn.textContent = "Minha ficha";
    selfBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.25); background: transparent; color: #e4e4ec; font-size: 12px; cursor: pointer;";
    selfBtn.addEventListener("click", handleAdminReturnToOwnSheet);

    row.appendChild(uidInput);
    row.appendChild(loadBtn);
    row.appendChild(selfBtn);
    box.appendChild(row);

    if (state.adminRecentUids.length) {
      const recentRow = document.createElement("div");
      recentRow.style.cssText = "display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; align-items: center;";
      const lbl = document.createElement("span");
      lbl.textContent = "Recentes:";
      lbl.style.cssText = "font-size: 11px; color: #b8c2cc;";
      recentRow.appendChild(lbl);

      state.adminRecentUids.forEach((u) => {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.textContent = u.length > 14 ? `${u.slice(0, 10)}…` : u;
        chip.style.cssText = "padding: 4px 8px; border-radius: 6px; border: 1px solid rgba(255,255,255,0.2); background: #0a0e12; color: #ffd966; font-size: 11px; cursor: pointer;";
        chip.addEventListener("click", () => {
          state.adminDraftUid = u;
          handleAdminLoadTargetUid(u);
        });
        recentRow.appendChild(chip);
      });
      box.appendChild(recentRow);
    }
    return;
  }

  if (cmd === "/removertodos") {
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

    const clearAllBtn = document.createElement("button");
    clearAllBtn.type = "button";
    clearAllBtn.textContent = "Remover aviso de TODOS os usuários agora";
    clearAllBtn.style.cssText = "padding: 7px 12px; border-radius: 7px; border: 1px solid #c93b4b; background: #7a1f2b; color: #fff; font-weight: 700; font-size: 12px; cursor: pointer;";
    clearAllBtn.addEventListener("click", () => handleAdminClearNoticeFromAll());

    const desc = document.createElement("span");
    desc.textContent = "Limpa imediatamente o recado ativo em todas as contas de jogadores registradas.";
    desc.style.cssText = "font-size: 12px; color: #d6dee6;";

    row.appendChild(clearAllBtn);
    row.appendChild(desc);
    box.appendChild(row);
    return;
  }

  if (cmd === "/recado" || cmd === "/urgente" || cmd === "/todos" || cmd === "/remover") {
    const targetRow = document.createElement("div");
    targetRow.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px;";

    const targetUidInput = document.createElement("input");
    targetUidInput.type = "text";
    targetUidInput.value = state.adminDraftUid || state.adminTargetUid || (state.user ? state.user.uid : "");
    targetUidInput.placeholder = "UID do jogador específico...";
    targetUidInput.style.cssText = "flex: 1 1 220px; padding: 6px 10px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    targetUidInput.addEventListener("input", () => {
      state.adminDraftUid = targetUidInput.value;
    });

    const useActiveUidBtn = document.createElement("button");
    useActiveUidBtn.type = "button";
    useActiveUidBtn.textContent = "Usar UID alvo atual";
    useActiveUidBtn.style.cssText = "padding: 6px 10px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: transparent; color: #ffd966; font-size: 11px; cursor: pointer;";
    useActiveUidBtn.addEventListener("click", () => {
      const active = sanitizeTargetUid(state.adminTargetUid || (state.user ? state.user.uid : ""));
      if (active) {
        state.adminDraftUid = active;
        targetUidInput.value = active;
      }
    });

    targetRow.appendChild(targetUidInput);
    targetRow.appendChild(useActiveUidBtn);
    box.appendChild(targetRow);

    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

    const msgInput = document.createElement("input");
    msgInput.type = "text";
    msgInput.maxLength = 600;
    msgInput.value = state.adminDraftNoticeText || "";
    msgInput.placeholder = cmd === "/todos"
      ? "Escreva a mensagem para TODOS os jogadores..."
      : "Escreva a mensagem para o UID informado...";
    msgInput.style.cssText = "flex: 1 1 200px; padding: 7px 10px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    msgInput.addEventListener("input", () => {
      state.adminDraftNoticeText = msgInput.value;
    });

    const prioSelect = document.createElement("select");
    prioSelect.style.cssText = "padding: 7px 9px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    [
      { value: "normal", label: "Normal" },
      { value: "urgent", label: "URGENTE" }
    ].forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p.value;
      opt.textContent = p.label;
      if ((cmd === "/urgente" ? "urgent" : state.adminDraftNoticePriority) === p.value) {
        opt.selected = true;
      }
      prioSelect.appendChild(opt);
    });
    prioSelect.addEventListener("change", () => {
      state.adminDraftNoticePriority = prioSelect.value;
    });

    const durSelect = document.createElement("select");
    durSelect.style.cssText = "padding: 7px 9px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #ffd966; font-size: 12px; font-weight: 600;";
    NOTICE_DURATION_PRESETS.forEach((opt) => {
      const optionEl = document.createElement("option");
      optionEl.value = String(opt.minutes);
      optionEl.textContent = opt.label;
      if (Number(state.adminDraftNoticeMinutes) === opt.minutes) optionEl.selected = true;
      durSelect.appendChild(optionEl);
    });
    durSelect.addEventListener("change", () => {
      state.adminDraftNoticeMinutes = normalizeNoticeMinutes(durSelect.value);
    });

    const sendSingleBtn = document.createElement("button");
    sendSingleBtn.type = "button";
    sendSingleBtn.textContent = "Enviar para UID";
    sendSingleBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: none; background: #c48b1b; color: #111; font-weight: 700; font-size: 12px; cursor: pointer;";
    sendSingleBtn.addEventListener("click", () =>
      handleAdminSendNotice({
        text: msgInput.value,
        minutes: durSelect.value,
        priority: prioSelect.value,
        targetUid: targetUidInput.value
      })
    );

    const sendAllBtn = document.createElement("button");
    sendAllBtn.type = "button";
    sendAllBtn.textContent = "Enviar para TODOS";
    sendAllBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: none; background: #2b8a6e; color: #fff; font-weight: 700; font-size: 12px; cursor: pointer;";
    sendAllBtn.addEventListener("click", () =>
      handleAdminSendNoticeToAll({
        text: msgInput.value,
        minutes: durSelect.value,
        priority: prioSelect.value
      })
    );

    const clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.textContent = "Remover recado";
    clearBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.25); background: transparent; color: #e4e4ec; font-size: 12px; cursor: pointer;";
    clearBtn.addEventListener("click", () => handleAdminClearNotice(undefined, targetUidInput.value));

    const clearAllBtn = document.createElement("button");
    clearAllBtn.type = "button";
    clearAllBtn.textContent = "Remover de TODOS";
    clearAllBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: 1px solid #c93b4b; background: #7a1f2b; color: #fff; font-weight: 700; font-size: 12px; cursor: pointer;";
    clearAllBtn.addEventListener("click", () => handleAdminClearNoticeFromAll());

    row.appendChild(msgInput);
    row.appendChild(prioSelect);
    row.appendChild(durSelect);
    row.appendChild(sendSingleBtn);
    row.appendChild(sendAllBtn);
    row.appendChild(clearBtn);
    row.appendChild(clearAllBtn);
    box.appendChild(row);

    const preview = document.createElement("div");
    preview.style.cssText = "margin-top: 8px; font-size: 12px; color: #ffe082;";
    if (!state.activeNotice || Date.now() >= (state.activeNotice.expiresAt || 0)) {
      preview.textContent = "Recado ativo na ficha exibida: nenhum recado ativo no momento.";
    } else {
      const tag = state.activeNotice.priority === "urgent" ? "[URGENTE]" : "[Normal]";
      preview.textContent = `Recado ativo ${tag} (${formatRemainingTimeLabel(state.activeNotice.expiresAt)}): "${state.activeNotice.msg}"`;
    }
    box.appendChild(preview);
    return;
  }

  if (cmd === "/ler") {
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";
    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.textContent = state.adminReadOnly
      ? "Somente leitura: ON (clique para liberar edição)"
      : "Somente leitura: OFF (clique para bloquear edição)";
    toggleBtn.style.cssText = "padding: 7px 12px; border-radius: 7px; border: 1px solid #ffd966; background: rgba(255,217,102,0.16); color: #ffd966; font-weight: 600; font-size: 12px; cursor: pointer;";
    toggleBtn.addEventListener("click", handleAdminToggleReadOnly);
    row.appendChild(toggleBtn);
    box.appendChild(row);
    return;
  }

  if (cmd === "/stats") {
    syncAdminQuickInputsFromSheet();
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

    const nvInput = document.createElement("input");
    nvInput.type = "number";
    nvInput.id = "admin-fn-nv";
    nvInput.value = state.adminDraftNv;
    nvInput.min = "1";
    nvInput.max = "99";
    nvInput.style.cssText = "width: 66px; padding: 6px 8px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    nvInput.addEventListener("input", () => {
      state.adminDraftNv = nvInput.value;
    });

    const rankSelect = document.createElement("select");
    rankSelect.id = "admin-fn-rank";
    rankSelect.style.cssText = "padding: 6px 8px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    ALLOWED_RANKS.forEach((rk) => {
      const opt = document.createElement("option");
      opt.value = rk;
      opt.textContent = `Rank ${rk}`;
      if (state.adminDraftRank === rk) opt.selected = true;
      rankSelect.appendChild(opt);
    });
    rankSelect.addEventListener("change", () => {
      state.adminDraftRank = rankSelect.value;
    });

    const slotsInput = document.createElement("input");
    slotsInput.type = "number";
    slotsInput.id = "admin-fn-slots";
    slotsInput.value = state.adminDraftSlots;
    slotsInput.min = "0";
    slotsInput.max = "200";
    slotsInput.style.cssText = "width: 74px; padding: 6px 8px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    slotsInput.addEventListener("input", () => {
      state.adminDraftSlots = slotsInput.value;
    });

    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.textContent = "Aplicar e salvar";
    applyBtn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: none; background: #356899; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer;";
    applyBtn.addEventListener("click", () =>
      handleAdminApplyQuickStats({
        nv: nvInput.value,
        rank: rankSelect.value,
        slots: slotsInput.value
      })
    );

    row.appendChild(nvInput);
    row.appendChild(rankSelect);
    row.appendChild(slotsInput);
    row.appendChild(applyBtn);
    box.appendChild(row);
    return;
  }

  if (cmd === "/modelo") {
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

    const sel = document.createElement("select");
    sel.style.cssText = "flex: 1 1 200px; padding: 7px 9px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.22); background: #0a0e12; color: #fff; font-size: 12px;";
    Object.entries(SHEET_TEMPLATES).forEach(([key, tpl]) => {
      const opt = document.createElement("option");
      opt.value = key;
      opt.textContent = tpl.label;
      if (state.adminDraftTemplate === key) opt.selected = true;
      sel.appendChild(opt);
    });
    sel.addEventListener("change", () => {
      state.adminDraftTemplate = sel.value;
    });

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Clonar modelo na ficha";
    btn.style.cssText = "padding: 7px 11px; border-radius: 7px; border: none; background: #6b4c9a; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer;";
    btn.addEventListener("click", () => handleAdminApplyTemplate(sel.value));

    row.appendChild(sel);
    row.appendChild(btn);
    box.appendChild(row);
    return;
  }

  if (cmd === "/diff") {
    const row = document.createElement("div");
    row.style.cssText = "display: flex; flex-direction: column; gap: 8px;";

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Atualizar alterações pendentes";
    btn.style.cssText = "align-self: flex-start; padding: 6px 10px; border-radius: 7px; border: 1px solid rgba(255,217,102,0.45); background: transparent; color: #ffd966; font-size: 12px; cursor: pointer;";
    btn.addEventListener("click", handleAdminShowDiff);

    const out = document.createElement("div");
    out.textContent = state.adminDiffText || "Clique para verificar alterações pendentes.";
    out.style.cssText = "font-size: 12px; color: #d6dee6; white-space: pre-wrap; word-break: break-word;";

    row.appendChild(btn);
    row.appendChild(out);
    box.appendChild(row);
    return;
  }

  if (cmd === "/json") {
    const col = document.createElement("div");
    col.style.cssText = "display: flex; flex-direction: column; gap: 8px;";

    const btnRow = document.createElement("div");
    btnRow.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px;";

    const expBtn = document.createElement("button");
    expBtn.type = "button";
    expBtn.textContent = "Exportar JSON";
    expBtn.style.cssText = "padding: 6px 10px; border-radius: 7px; border: none; background: #2b8a6e; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer;";

    const impBtn = document.createElement("button");
    impBtn.type = "button";
    impBtn.textContent = "Importar JSON colado";
    impBtn.style.cssText = "padding: 6px 10px; border-radius: 7px; border: none; background: #356899; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer;";

    const ta = document.createElement("textarea");
    ta.rows = 3;
    ta.value = state.adminDraftJson || "";
    ta.placeholder = "JSON exportado ou colado para importar...";
    ta.style.cssText = "width: 100%; padding: 8px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.2); background: #0a0e12; color: #d6dee6; font-family: monospace; font-size: 11px;";
    ta.addEventListener("input", () => {
      state.adminDraftJson = ta.value;
    });

    expBtn.addEventListener("click", () => {
      handleAdminExportJson();
      ta.value = state.adminDraftJson;
    });
    impBtn.addEventListener("click", () => handleAdminImportJson(ta.value));

    btnRow.appendChild(expBtn);
    btnRow.appendChild(impBtn);
    col.appendChild(btnRow);
    col.appendChild(ta);
    box.appendChild(col);
    return;
  }

  if (cmd === "/log") {
    const ul = document.createElement("ul");
    ul.style.cssText = "margin: 0; padding-left: 16px; max-height: 120px; overflow-y: auto; font-size: 11px; color: #d6dee6;";
    if (!state.adminLogs.length) {
      const li = document.createElement("li");
      li.textContent = "Nenhuma ação registrada nesta sessão.";
      ul.appendChild(li);
    } else {
      state.adminLogs.forEach((entry) => {
        const li = document.createElement("li");
        li.textContent = entry;
        li.style.marginBottom = "3px";
        ul.appendChild(li);
      });
    }
    box.appendChild(ul);
    return;
  }

  const helpList = document.createElement("ul");
  helpList.style.cssText = "margin: 0; padding-left: 16px; font-size: 12px; color: #d6dee6;";
  ADMIN_COMMAND_CATALOG.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = `${item.syntax} — ${item.desc}`;
    li.style.marginBottom = "3px";
    helpList.appendChild(li);
  });
  box.appendChild(helpList);
}

function updateAdminBarUI() {
  const bar = document.getElementById("admin-uid-bar");

  if (!isCurrentUserAdmin()) {
    state.adminReadOnly = false;
    state.adminActiveCommand = "";
    state.adminAllCommandsActive = false;
    applySheetReadOnlyState();
    updateAdminOnlineSectionVisibility();
    if (bar) {
      bar.hidden = true;
      bar.style.display = "none";
    }
    return;
  }

  ensureAdminBarElement();
  const activeBar = document.getElementById("admin-uid-bar");
  const activeBadge = document.getElementById("admin-target-status");

  if (activeBar) {
    activeBar.hidden = false;
    activeBar.style.display = "flex";
  }
  if (activeBadge) {
    const modeLabel = state.adminReadOnly ? " · SOMENTE LEITURA" : " · Edição ativa";
    if (state.adminTargetUid && state.adminTargetUid !== state.user.uid) {
      activeBadge.textContent = `Alvo: ${state.adminTargetUid}${modeLabel}`;
    } else {
      activeBadge.textContent = `Alvo: própria conta (${state.user.uid})${modeLabel}`;
    }
  }

  updateAdminOnlineSectionVisibility();
  applySheetReadOnlyState();
  syncAdminQuickInputsFromSheet();
  renderActiveCommandsStrip();
  renderAdminCommandFunctionsBelow();
}

function ensureAdminBarElement() {
  if (document.getElementById("admin-uid-bar")) return;
  const appFicha = document.getElementById("app-ficha");
  const mainEl = document.querySelector("main.container");
  const anchorParent = mainEl && mainEl.parentNode ? mainEl.parentNode : appFicha;
  if (!anchorParent) return;

  const bar = document.createElement("section");
  bar.id = "admin-uid-bar";
  bar.hidden = true;
  bar.style.display = "none";
  bar.setAttribute("aria-label", "Prompt de Comando do Administrador");
  bar.style.cssText = [
    "margin: 10px auto 12px",
    "padding: 12px 14px",
    "max-width: 1120px",
    "border-radius: 10px",
    "border: 1px solid rgba(255, 217, 102, 0.45)",
    "background: rgba(18, 24, 32, 0.96)",
    "color: #f2f4f8",
    "display: flex",
    "flex-direction: column",
    "gap: 8px"
  ].join(";");

  const topRow = document.createElement("div");
  topRow.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between;";

  const title = document.createElement("strong");
  title.textContent = "Prompt de Comando Admin";
  title.style.cssText = "color: #ffd966; font-size: 13px;";

  const rightHeader = document.createElement("div");
  rightHeader.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

  const statusSpan = document.createElement("span");
  statusSpan.id = "admin-target-status";
  statusSpan.style.cssText = "font-size: 12px; color: #b8c2cc; word-break: break-all;";

  const allCmdsBtn = document.createElement("button");
  allCmdsBtn.type = "button";
  allCmdsBtn.id = "admin-toggle-all-cmds-btn";
  allCmdsBtn.textContent = "Ativar todos os comandos";
  allCmdsBtn.style.cssText = [
    "padding: 6px 10px",
    "border-radius: 8px",
    "border: 1px solid rgba(255,255,255,0.25)",
    "background: transparent",
    "color: #e4e4ec",
    "font-size: 12px",
    "cursor: pointer"
  ].join(";");

  rightHeader.appendChild(statusSpan);
  rightHeader.appendChild(allCmdsBtn);
  topRow.appendChild(title);
  topRow.appendChild(rightHeader);

  const promptForm = document.createElement("form");
  promptForm.id = "admin-prompt-form";
  promptForm.style.cssText = "display: flex; flex-wrap: wrap; gap: 8px; align-items: center;";

  const promptInput = document.createElement("input");
  promptInput.type = "text";
  promptInput.id = "admin-prompt-input";
  promptInput.placeholder = "Digite um comando (ex: /uid, /recado 30 Oi, /todos 60 Aviso, /removertodos, /ler)...";
  promptInput.autocomplete = "off";
  promptInput.spellcheck = false;
  promptInput.setAttribute("aria-label", "Prompt de comando do administrador");
  promptInput.style.cssText = [
    "flex: 1 1 220px",
    "min-width: 170px",
    "padding: 8px 10px",
    "border-radius: 8px",
    "border: 1px solid rgba(255,217,102,0.35)",
    "background: rgba(10,14,18,0.92)",
    "color: #fff",
    "font-size: 13px"
  ].join(";");

  const execBtn = document.createElement("button");
  execBtn.type = "submit";
  execBtn.textContent = "Executar";
  execBtn.style.cssText = [
    "padding: 8px 14px",
    "border-radius: 8px",
    "border: none",
    "background: #2b8a6e",
    "color: #fff",
    "font-weight: 700",
    "font-size: 13px",
    "cursor: pointer"
  ].join(";");

  promptForm.appendChild(promptInput);
  promptForm.appendChild(execBtn);

  const allCmdsBox = document.createElement("div");
  allCmdsBox.id = "admin-all-commands-box";
  allCmdsBox.hidden = true;
  allCmdsBox.style.cssText = "padding: 8px 10px; border-radius: 8px; background: rgba(10,14,18,0.72); border: 1px solid rgba(255,255,255,0.12);";

  const functionsBelowPanel = document.createElement("div");
  functionsBelowPanel.id = "admin-command-functions-panel";
  functionsBelowPanel.hidden = true;
  functionsBelowPanel.style.cssText = "padding: 10px 12px; border-radius: 8px; background: rgba(10,14,18,0.82); border: 1px solid rgba(255,217,102,0.3);";

  bar.appendChild(topRow);
  bar.appendChild(promptForm);
  bar.appendChild(allCmdsBox);
  bar.appendChild(functionsBelowPanel);

  const releaseBanner = document.getElementById("site-release-notes-banner");
  if (releaseBanner && releaseBanner.parentNode === anchorParent) {
    anchorParent.insertBefore(bar, releaseBanner.nextSibling);
  } else if (mainEl && mainEl.parentNode === anchorParent) {
    anchorParent.insertBefore(bar, mainEl);
  } else {
    anchorParent.appendChild(bar);
  }

  allCmdsBtn.addEventListener("click", () => {
    state.adminAllCommandsActive = !state.adminAllCommandsActive;
    renderActiveCommandsStrip();
  });

  promptInput.addEventListener("input", () => {
    const resolved = resolveCommandNameFromInput(promptInput.value);
    state.adminActiveCommand = resolved;
    renderActiveCommandsStrip();
    renderAdminCommandFunctionsBelow();
  });

  promptForm.addEventListener("submit", handleAdminPromptSubmit);
}

async function handleAdminPromptSubmit(event) {
  event.preventDefault();
  if (event && event.isTrusted === false) return;
  if (!isCurrentUserAdmin()) return;

  const input = document.getElementById("admin-prompt-input");
  const raw = sanitizeText(input ? input.value : "", 700).trim();
  if (!raw) return;

  const parts = raw.split(/\s+/);
  const rawFirst = parts[0].toLowerCase();
  const cmd = resolveCommandNameFromInput(raw);
  state.adminActiveCommand = cmd;
  renderActiveCommandsStrip();

  if (cmd === "/removertodos") {
    await handleAdminClearNoticeFromAll();
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/uid" && parts[1]) {
    state.adminDraftUid = parts[1];
    await handleAdminLoadTargetUid(parts[1]);
    return;
  }

  if (cmd === "/minha") {
    await handleAdminReturnToOwnSheet();
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/ler") {
    const arg = (parts[1] || "").toLowerCase();
    if (arg === "on" && !state.adminReadOnly) handleAdminToggleReadOnly();
    else if (arg === "off" && state.adminReadOnly) handleAdminToggleReadOnly();
    else if (!arg) handleAdminToggleReadOnly();
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/todos" && parts.length >= 3) {
    const minutes = normalizeNoticeMinutes(parts[1]);
    const text = parts.slice(2).join(" ");
    const priority = rawFirst === "/todosurgente" ? "urgent" : state.adminDraftNoticePriority;
    state.adminDraftNoticeText = text;
    state.adminDraftNoticeMinutes = minutes;
    state.adminDraftNoticePriority = priority;
    await handleAdminSendNoticeToAll({ text, minutes, priority });
    renderAdminCommandFunctionsBelow();
    return;
  }

  if ((cmd === "/recado" || cmd === "/urgente") && parts.length >= 3) {
    let idx = 1;
    let explicitUid = "";
    const candidateUid = sanitizeTargetUid(parts[1]);
    if (candidateUid && parts.length >= 4) {
      explicitUid = candidateUid;
      idx = 2;
    }
    const minutes = normalizeNoticeMinutes(parts[idx]);
    const text = parts.slice(idx + 1).join(" ");
    const priority = cmd === "/urgente" ? "urgent" : state.adminDraftNoticePriority;
    if (explicitUid) state.adminDraftUid = explicitUid;
    state.adminDraftNoticeText = text;
    state.adminDraftNoticeMinutes = minutes;
    state.adminDraftNoticePriority = priority;
    await handleAdminSendNotice({
      text,
      minutes,
      priority,
      targetUid: explicitUid || undefined
    });
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/remover") {
    await handleAdminClearNotice(undefined, parts[1] || undefined);
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/modelo" && parts[1]) {
    state.adminDraftTemplate = parts[1].toLowerCase();
    await handleAdminApplyTemplate(parts[1].toLowerCase());
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/diff") {
    handleAdminShowDiff();
    renderAdminCommandFunctionsBelow();
    return;
  }

  if (cmd === "/json") {
    if ((parts[1] || "").toLowerCase() === "exportar") {
      handleAdminExportJson();
    }
    renderAdminCommandFunctionsBelow();
    return;
  }

  renderAdminCommandFunctionsBelow();
}

function handleAdminShowDiff() {
  const changes = computeSheetDiffList();
  state.adminDiffText = changes.length
    ? `Alterações detectadas (${changes.length}):\n• ${changes.slice(0, 25).join("\n• ")}`
    : "Nenhuma alteração pendente em relação à ficha carregada.";
  renderAdminCommandFunctionsBelow();
}

function handleAdminExportJson() {
  if (!isCurrentUserAdmin()) return;
  const payload = buildSanitizedCloudPayload();
  const exportObj = {
    alvoUid: getActiveTargetUid(),
    exportadoEm: new Date().toISOString(),
    fields: payload.fields
  };
  const serialized = JSON.stringify(exportObj, null, 2);
  state.adminDraftJson = serialized;

  try {
    const blob = new Blob([serialized], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ficha_arkan_${getActiveTargetUid() || "backup"}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch {
    // Fallback
  }

  appendAdminLog(`JSON exportado do UID ${getActiveTargetUid()}`);
  setStatusBanner("Backup JSON gerado com sucesso.", "success");
}

async function handleAdminImportJson(rawJsonText) {
  if (!isCurrentUserAdmin()) return;
  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Desative 'Somente leitura' antes de importar um JSON.", "warning");
    return;
  }

  const raw = String(rawJsonText ?? state.adminDraftJson ?? "").trim();
  if (!raw || raw.length > 500000) {
    setStatusBanner("Cole um JSON válido antes de importar.", "warning");
    return;
  }

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || !parsed.fields || typeof parsed.fields !== "object") {
      setStatusBanner("Formato JSON inválido: objeto 'fields' ausente.", "error");
      return;
    }

    const safeFields = createSafeRecord();
    Object.entries(parsed.fields).slice(0, 1500).forEach(([k, v]) => {
      if (!isValidFieldKey(k)) return;
      if (typeof v === "boolean") safeFields[k] = v;
      else if (typeof v === "string" || typeof v === "number") safeFields[k] = String(v).slice(0, 30000);
    });

    resetSheetFieldsToDefault();
    applySheetData({ fields: safeFields }, true);
    saveCurrentFormIntoActiveSlotMemory();
    appendAdminLog(`JSON importado e ficha substituída para UID ${getActiveTargetUid()}`);
    await persistSheet(true);
  } catch (err) {
    const msg = recordTechnicalError("Importar JSON Admin", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminApplyTemplate(templateKey) {
  if (!isCurrentUserAdmin()) return;
  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Desative 'Somente leitura' antes de aplicar um modelo.", "warning");
    return;
  }

  const tpl = Object.prototype.hasOwnProperty.call(SHEET_TEMPLATES, templateKey)
    ? SHEET_TEMPLATES[templateKey]
    : null;
  if (!tpl) {
    setStatusBanner("Modelo inválido. Use: iniciante, veterano ou elite.", "warning");
    return;
  }

  const currentData = collectSheetData();
  const mergedFields = createSafeRecord();
  Object.entries(currentData.fields).forEach(([k, v]) => {
    if (isValidFieldKey(k)) mergedFields[k] = v;
  });
  Object.entries(tpl.fields).forEach(([k, v]) => {
    if (isValidFieldKey(k)) mergedFields[k] = v;
  });

  applySheetData({ fields: mergedFields }, true);
  saveCurrentFormIntoActiveSlotMemory();
  appendAdminLog(`Modelo "${tpl.label}" aplicado ao UID ${getActiveTargetUid()}`);
  await persistSheet(true);
}

function handleAdminToggleReadOnly(event) {
  if (event && event.isTrusted === false) return;
  if (!isCurrentUserAdmin()) return;

  state.adminReadOnly = !state.adminReadOnly;
  if (state.adminReadOnly && state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }
  updateAdminBarUI();
  appendAdminLog(`Somente leitura alterado para ${state.adminReadOnly ? "ON" : "OFF"}`);
  setStatusBanner(
    state.adminReadOnly
      ? "Modo somente leitura ativado: edição e auto-salvamento pausados."
      : "Modo somente leitura desativado: edição liberada.",
    "info"
  );
}

async function handleAdminApplyQuickStats(overrideValues) {
  if (!isCurrentUserAdmin()) return;

  const nvVal = overrideValues && overrideValues.nv !== undefined ? overrideValues.nv : state.adminDraftNv;
  const rankVal = overrideValues && overrideValues.rank !== undefined ? overrideValues.rank : state.adminDraftRank;
  const slotsVal = overrideValues && overrideValues.slots !== undefined ? overrideValues.slots : state.adminDraftSlots;

  const sheetNv = document.getElementById("nv-val");
  const sheetRank = document.getElementById("rank-val");
  const sheetSlots = document.getElementById("espacos-max");

  if (sheetNv) sheetNv.value = normalizeNumericValue("nv-val", nvVal);
  if (sheetRank) sheetRank.value = normalizeRankValue(rankVal);
  if (sheetSlots) sheetSlots.value = normalizeNumericValue("espacos-max", slotsVal);

  recalculateSkillsTable();
  appendAdminLog(`Ajuste rápido salvo no UID ${getActiveTargetUid()}`);
  await persistSheet(true);
}

async function handleAdminLoadTargetUid(rawUidOverride) {
  if (!isCurrentUserAdmin()) {
    setStatusBanner("Apenas o administrador autorizado pode carregar fichas por UID.", "error");
    return;
  }

  const uid = sanitizeTargetUid(rawUidOverride !== undefined ? rawUidOverride : state.adminDraftUid);
  if (!uid) {
    setStatusBanner("Informe um UID válido para carregar a ficha do jogador.", "warning");
    return;
  }

  const gen = state.sessionGen;
  state.adminDraftUid = uid;
  state.adminTargetUid = uid;
  saveAdminTargetUidToStorage(uid);
  recordRecentAdminUid(uid);
  state.lastSavedSnapshot = "";
  updateAdminBarUI();
  startNoticeRealtimeListener(uid);
  appendAdminLog(`Ficha carregada do UID ${uid}`);
  setStatusBanner(`Carregando ficha do UID ${uid}...`, "info");
  await loadFromFirestore(uid, uid !== state.user.uid, gen);
  renderAdminCommandFunctionsBelow();
}

async function handleAdminReturnToOwnSheet(event) {
  if (event && event.isTrusted === false) return;
  if (!state.user || !state.user.uid) return;

  const gen = state.sessionGen;
  state.adminTargetUid = "";
  state.adminDraftUid = "";
  saveAdminTargetUidToStorage("");
  state.lastSavedSnapshot = "";
  updateAdminBarUI();
  startNoticeRealtimeListener(state.user.uid);
  appendAdminLog("Retornou para a própria ficha do Admin");
  setStatusBanner("Voltando para a sua própria ficha...", "info");
  await loadFromFirestore(state.user.uid, false, gen);
  renderAdminCommandFunctionsBelow();
}

async function writeNoticeToSingleUid(targetUid, encodedPayload) {
  return patchDocumentFieldsSafe(targetUid, (nextFields) => {
    nextFields[ADMIN_NOTICE_FIELD_KEY] = encodedPayload;
  });
}

async function handleAdminSendNotice(overrideData) {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db) {
    setStatusBanner("Apenas o admin conectado ao Firebase pode enviar recados.", "error");
    return;
  }

  const targetUid = sanitizeTargetUid(
    overrideData && overrideData.targetUid !== undefined
      ? overrideData.targetUid
      : (state.adminDraftUid || state.adminTargetUid || state.user.uid)
  );
  if (!targetUid) {
    setStatusBanner("Informe ou carregue um UID válido para enviar a mensagem específica.", "warning");
    return;
  }

  const rawText = overrideData && overrideData.text !== undefined ? overrideData.text : state.adminDraftNoticeText;
  const rawMin = overrideData && overrideData.minutes !== undefined ? overrideData.minutes : state.adminDraftNoticeMinutes;
  const rawPrio = overrideData && overrideData.priority !== undefined ? overrideData.priority : state.adminDraftNoticePriority;

  const minutes = normalizeNoticeMinutes(rawMin);
  const priority = normalizeNoticePriority(rawPrio);
  const encodedPayload = buildEncodedNoticePayload(rawText, minutes, priority);
  if (!encodedPayload) {
    setStatusBanner("Escreva uma mensagem antes de enviar.", "warning");
    return;
  }

  state.adminDraftUid = targetUid;
  state.adminTargetUid = targetUid;
  saveAdminTargetUidToStorage(targetUid);
  recordRecentAdminUid(targetUid);
  updateAdminBarUI();
  startNoticeRealtimeListener(targetUid);

  try {
    const nextFields = await writeNoticeToSingleUid(targetUid, encodedPayload);
    state.lastCloudWriteAt = Date.now();
    state.adminDraftNoticeText = "";

    if (getActiveTargetUid() === targetUid) {
      state.activeNotice = parseActiveNoticeFromFields(nextFields);
      scheduleNoticeExpiryCheck();
      renderPlayerNoticeBanner();
    }

    renderAdminCommandFunctionsBelow();
    appendAdminLog(`Recado (${priority === "urgent" ? "Urgente" : "Normal"}, ${formatDurationLabel(minutes)}) enviado para UID ${targetUid}`);
    setStatusBanner(
      `Mensagem enviada em tempo real para o UID ${targetUid} (duração: ${formatDurationLabel(minutes)}).`,
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Enviar Recado Admin", err, `Destino: ${targetUid}`);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminSendNoticeToAll(overrideData) {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Apenas o admin conectado ao Firebase pode enviar mensagens para todos.", "error");
    return;
  }

  const rawText = overrideData && overrideData.text !== undefined ? overrideData.text : state.adminDraftNoticeText;
  const rawMin = overrideData && overrideData.minutes !== undefined ? overrideData.minutes : state.adminDraftNoticeMinutes;
  const rawPrio = overrideData && overrideData.priority !== undefined ? overrideData.priority : state.adminDraftNoticePriority;

  const minutes = normalizeNoticeMinutes(rawMin);
  const priority = normalizeNoticePriority(rawPrio);
  const encodedPayload = buildEncodedNoticePayload(rawText, minutes, priority);
  if (!encodedPayload) {
    setStatusBanner("Escreva uma mensagem antes de enviar para todos os jogadores.", "warning");
    return;
  }

  const { collection, getDocs } = state.firebaseModules.firestoreMod;

  try {
    const uidSet = new Set();
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    snapAll.forEach((docSnap) => {
      const cleanId = sanitizeTargetUid(docSnap.id);
      if (cleanId && cleanId !== ADMIN_UID && !cleanId.startsWith("__")) {
        uidSet.add(cleanId);
      }
    });

    (state.adminRecentUids || []).forEach((recentId) => {
      const cleanId = sanitizeTargetUid(recentId);
      if (cleanId && cleanId !== ADMIN_UID) {
        uidSet.add(cleanId);
      }
    });

    const allTargetUids = Array.from(uidSet);
    if (!allTargetUids.length) {
      setStatusBanner("Nenhum jogador encontrado na coleção para receber a mensagem global.", "warning");
      return;
    }

    const results = await Promise.allSettled(
      allTargetUids.map((uid) => writeNoticeToSingleUid(uid, encodedPayload))
    );
    const sentCount = results.filter((r) => r.status === "fulfilled").length;

    state.lastCloudWriteAt = Date.now();
    state.adminDraftNoticeText = "";

    const activeUid = getActiveTargetUid();
    if (activeUid && allTargetUids.includes(activeUid)) {
      state.activeNotice = parseActiveNoticeFromFields({ [ADMIN_NOTICE_FIELD_KEY]: encodedPayload });
      scheduleNoticeExpiryCheck();
      renderPlayerNoticeBanner();
    }

    renderAdminCommandFunctionsBelow();
    appendAdminLog(`Recado (${priority === "urgent" ? "Urgente" : "Normal"}, ${formatDurationLabel(minutes)}) enviado para ${sentCount} jogador(es)`);
    setStatusBanner(
      sentCount === allTargetUids.length
        ? `Mensagem enviada em tempo real para ${sentCount} jogador(es) (duração: ${formatDurationLabel(minutes)}).`
        : `Mensagem enviada para ${sentCount} de ${allTargetUids.length} jogador(es).`,
      sentCount > 0 ? "success" : "error"
    );
  } catch (err) {
    const msg = recordTechnicalError("Enviar Recado Global", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminClearNoticeFromAll() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Apenas o admin conectado ao Firebase pode remover recados de todos.", "error");
    return;
  }

  const { collection, getDocs } = state.firebaseModules.firestoreMod;

  try {
    const uidSet = new Set();
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    snapAll.forEach((docSnap) => {
      const cleanId = sanitizeTargetUid(docSnap.id);
      if (cleanId && cleanId !== ADMIN_UID && !cleanId.startsWith("__")) {
        uidSet.add(cleanId);
      }
    });

    (state.adminRecentUids || []).forEach((recentId) => {
      const cleanId = sanitizeTargetUid(recentId);
      if (cleanId && cleanId !== ADMIN_UID) {
        uidSet.add(cleanId);
      }
    });

    const targetList = Array.from(uidSet);
    if (!targetList.length) {
      setStatusBanner("Nenhum usuário encontrado para remover recados.", "info");
      return;
    }

    const results = await Promise.allSettled(
      targetList.map((cleanId) => patchDocumentFieldsSafe(cleanId, null, [ADMIN_NOTICE_FIELD_KEY]))
    );
    const cleared = results.filter((r) => r.status === "fulfilled").length;

    state.lastCloudWriteAt = Date.now();
    const activeUid = getActiveTargetUid();
    if (activeUid && targetList.includes(activeUid)) {
      state.activeNotice = null;
      scheduleNoticeExpiryCheck();
      renderPlayerNoticeBanner();
    }

    renderAdminCommandFunctionsBelow();
    appendAdminLog(`Recados removidos de ${cleared} usuário(es) (/removertodos)`);
    setStatusBanner(
      cleared === targetList.length
        ? `Recados removidos de todos os ${cleared} usuário(es).`
        : `Recados removidos de ${cleared} de ${targetList.length} usuário(es).`,
      cleared > 0 ? "success" : "warning"
    );
  } catch (err) {
    const msg = recordTechnicalError("Remover Recados de Todos", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminClearNotice(event, explicitUidOverride) {
  if (event && event.isTrusted === false) return;
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) return;

  const rawUid = explicitUidOverride !== undefined
    ? explicitUidOverride
    : (state.adminDraftUid || state.adminTargetUid || state.user.uid);

  if (String(rawUid || "").trim().toLowerCase() === "todos") {
    await handleAdminClearNoticeFromAll();
    return;
  }

  const targetUid = sanitizeTargetUid(rawUid);
  if (!targetUid) {
    setStatusBanner("Informe um UID válido para remover o recado.", "warning");
    return;
  }

  try {
    await patchDocumentFieldsSafe(targetUid, null, [ADMIN_NOTICE_FIELD_KEY]);
    state.lastCloudWriteAt = Date.now();

    if (getActiveTargetUid() === targetUid) {
      state.activeNotice = null;
      scheduleNoticeExpiryCheck();
      renderPlayerNoticeBanner();
    }

    renderAdminCommandFunctionsBelow();
    appendAdminLog(`Recado removido do UID ${targetUid}`);
    setStatusBanner(`Recado removido do UID ${targetUid}.`, "success");
  } catch (err) {
    const msg = recordTechnicalError("Remover Recado Admin", err, `UID: ${targetUid}`);
    setStatusBanner(msg, "error");
  }
}

/* --------------------------------------------------------------------------
   Cálculo Automático da Tabela de Perícias (#tabela-pericias) + Sobrecarga
   -------------------------------------------------------------------------- */
function getSkillAttributeBonus(attrText) {
  const normalized = sanitizeSingleLine(attrText || "", 24)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

  const inputId = Object.prototype.hasOwnProperty.call(ATTR_LABEL_TO_INPUT_ID, normalized)
    ? ATTR_LABEL_TO_INPUT_ID[normalized]
    : "";
  if (!inputId) return 0;

  const attrInput = document.getElementById(inputId);
  if (!attrInput) return 0;

  const parsed = Number(attrInput.value);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : 0;
}

function getSkillGradeBonus(gradeText) {
  const normalized = sanitizeSingleLine(gradeText || "", 24)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

  return Object.prototype.hasOwnProperty.call(SKILL_GRADE_BONUS, normalized)
    ? SKILL_GRADE_BONUS[normalized]
    : 0;
}

function recalculateSkillsTable() {
  recalculateAutoStatusValues();
  const isOverloaded = evaluateOverloadState();

  const rows = document.querySelectorAll("#tabela-pericias tbody tr");
  rows.forEach((row) => {
    const gradeSelect = row.querySelector("select");
    const skillNameCell = row.querySelector(".pericia-nome");
    const attrCell = row.querySelector(".attr-tag");
    const numberInputs = row.querySelectorAll('input[type="number"]');
    if (!gradeSelect || !attrCell || numberInputs.length < 3) return;

    const benefitsInput = numberInputs[0];
    const othersInput = numberInputs[1];
    const totalInput = numberInputs[2];

    const gradeBonus = getSkillGradeBonus(gradeSelect.value);
    const attrBonus = getSkillAttributeBonus(attrCell.textContent);
    const benefitsBonus = Number.isFinite(Number(benefitsInput.value)) ? Math.trunc(Number(benefitsInput.value)) : 0;
    const othersBonus = Number.isFinite(Number(othersInput.value)) ? Math.trunc(Number(othersInput.value)) : 0;

    const skillLabel = skillNameCell ? String(skillNameCell.textContent || "") : "";
    const hasLoadPenaltyFlag = skillLabel.includes("*");
    const overloadPenalty = isOverloaded && hasLoadPenaltyFlag ? OVERLOAD_SKILL_PENALTY : 0;

    totalInput.value = String(gradeBonus + attrBonus + benefitsBonus + othersBonus + overloadPenalty);
  });
}

/* --------------------------------------------------------------------------
   Seleção Manual de Guia/Seção (Sem Auto-Interligação) e Tema por Nen
   -------------------------------------------------------------------------- */
function getSectionLabelById(sectionId) {
  const found = TRACKED_SECTIONS.find((sec) => sec.id === sectionId);
  return found ? found.label : "Dados do Agente";
}

function setActiveSectionIndicator(sectionId, options = {}) {
  if (!sectionId) return;
  const { syncPresence = false } = options;

  state.activeSectionId = sectionId;

  const indicatorEl = document.getElementById("secao-atual-topo");
  if (indicatorEl) {
    renderSafeText(indicatorEl, getSectionLabelById(sectionId), 60);
  }

  const navButtons = document.querySelectorAll(".topo .aba-btn[data-secao-alvo]");
  navButtons.forEach((btn) => {
    const isMatch = btn.getAttribute("data-secao-alvo") === sectionId;
    btn.classList.toggle("aba-btn-ativa", isMatch);
    if (isMatch) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });

  if (syncPresence && state.user && !state.offlineMode) {
    sendPresenceHeartbeat();
  }
}

function normalizeNenCategory(rawValue) {
  if (typeof rawValue !== "string") return "";
  const normalized = rawValue
    .trim()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

  return Object.prototype.hasOwnProperty.call(NEN_CATEGORIES_MAP, normalized)
    ? NEN_CATEGORIES_MAP[normalized]
    : "";
}

function highlightNenReferenceTables(categoryKey) {
  const rows = document.querySelectorAll(".tabela-nen tbody tr");
  rows.forEach((row) => {
    const firstCell = row.querySelector("td");
    const rowCat = firstCell ? normalizeNenCategory(firstCell.textContent || "") : "";
    const isMatch = Boolean(categoryKey) && rowCat === categoryKey;
    row.classList.toggle("nen-linha-ativa", isMatch);
  });
}

function applyNenTheme(rawCategoryValue) {
  const categoryKey = normalizeNenCategory(rawCategoryValue);
  state.nenCategory = categoryKey;

  if (state.themeRafId !== null) {
    window.cancelAnimationFrame(state.themeRafId);
    state.themeRafId = null;
  }

  state.themeRafId = window.requestAnimationFrame(() => {
    state.themeRafId = null;
    const htmlEl = document.documentElement;
    if (categoryKey) {
      htmlEl.setAttribute("data-nen-categoria", categoryKey);
    } else {
      htmlEl.removeAttribute("data-nen-categoria");
    }
    highlightNenReferenceTables(categoryKey);
    updateNenHexagonDiagram(categoryKey);
  });
}

/* --------------------------------------------------------------------------
   Modo de Entrada (Ecrã Inicial Dedicado vs Ficha) + LGPD
   -------------------------------------------------------------------------- */
function setEntradaStatus(message) {
  const el = document.getElementById("entrada-status");
  if (!el) return;
  const clean = sanitizeText(message, 420);
  el.textContent = clean;
  el.hidden = !clean;
}

function showEntradaScreen(statusMessage = "") {
  const entradaEl = document.getElementById("entrada-screen");
  const appEl = document.getElementById("app-ficha");
  if (entradaEl) entradaEl.hidden = false;
  if (appEl) appEl.hidden = true;
  setEntradaStatus(statusMessage);
}

function showFichaApp() {
  const entradaEl = document.getElementById("entrada-screen");
  const appEl = document.getElementById("app-ficha");
  if (entradaEl) entradaEl.hidden = true;
  if (appEl) appEl.hidden = false;
  setEntradaStatus("");
  renderSiteReleaseNotesBanner();
  renderPlayerNoticeBanner();
  renderUserSupportTickets();
  renderTopTicketTimerAndAutoNotice();
  startTicketLiveClock();
}

function loadCookieConsent() {
  try {
    state.cookieConsentAccepted = localStorage.getItem(STORAGE_KEYS.COOKIE_CONSENT) === "accepted";
  } catch {
    state.cookieConsentAccepted = false;
  }
}

function saveCookieConsent() {
  state.cookieConsentAccepted = true;
  try {
    localStorage.setItem(STORAGE_KEYS.COOKIE_CONSENT, "accepted");
  } catch {
    // Falha ignorada se storage estiver bloqueado
  }
  updateLgpdBanner();
  if (state.user && !state.offlineMode) {
    writeLocalSheetCopy(collectSheetData());
  }
}

function updateLgpdBanner() {
  const banner = document.getElementById("lgpd-banner");
  if (!banner) return;
  const shouldShow = Boolean(state.user) && !state.offlineMode && !state.cookieConsentAccepted;
  banner.hidden = !shouldShow;
}

function setStatusBanner(message, type = "info") {
  const banner = document.getElementById("status-banner");
  if (!banner) return;
  const clean = sanitizeText(message, 460);
  banner.textContent = clean;
  banner.dataset.statusType = type;
  banner.hidden = !clean;
}

function setAuthMode(mode) {
  state.authMode = mode === "register" ? "register" : "login";
  const submitBtn = document.getElementById("auth-submit-btn");
  const toggleBtn = document.getElementById("auth-toggle-mode");
  const passInput = document.getElementById("auth-password");

  if (state.authMode === "register") {
    if (submitBtn) submitBtn.textContent = "Cadastrar e entrar";
    if (toggleBtn) toggleBtn.textContent = "Já tenho conta (Entrar)";
    if (passInput) passInput.setAttribute("autocomplete", "new-password");
  } else {
    if (submitBtn) submitBtn.textContent = "Entrar";
    if (toggleBtn) toggleBtn.textContent = "Criar nova conta";
    if (passInput) passInput.setAttribute("autocomplete", "current-password");
  }
}

function updatePasswordVisibilityUI() {
  const passInput = document.getElementById("auth-password");
  const toggleVisBtn = document.getElementById("auth-toggle-password");
  if (!passInput || !toggleVisBtn) return;

  passInput.type = state.showPassword ? "text" : "password";
  toggleVisBtn.textContent = state.showPassword ? "Ocultar" : "Mostrar";
  toggleVisBtn.setAttribute("aria-pressed", state.showPassword ? "true" : "false");
}

function hideConfirmationBoxes() {
  const delBox = document.getElementById("auth-delete-confirm-box");
  const clearBox = document.getElementById("sheet-clear-confirm-box");
  if (delBox) delBox.hidden = true;
  if (clearBox) clearBox.hidden = true;
}

function updateAuthUI() {
  const loggedInBox = document.getElementById("auth-logged-in");
  const offlineBox = document.getElementById("offline-session-box");
  const emailLabel = document.getElementById("auth-user-email");

  hideConfirmationBoxes();

  if (state.user) {
    state.offlineMode = false;
    if (loggedInBox) loggedInBox.hidden = false;
    if (offlineBox) offlineBox.hidden = true;
    if (emailLabel) {
      renderSafeText(emailLabel, state.user.email || state.user.uid || "Usuário autenticado", 140);
    }
    syncSlotDropdownUI();
    updateAdminBarUI();
    updateLgpdBanner();
    renderSiteReleaseNotesBanner();
    renderPlayerNoticeBanner();
    renderUserSupportTickets();
    renderTopTicketTimerAndAutoNotice();
    startTicketLiveClock();
    showFichaApp();
    return;
  }

  stopNoticeRealtimeListener();
  stopPresenceHeartbeat();
  state.adminTargetUid = "";
  state.adminDraftUid = "";
  state.adminReadOnly = false;
  state.adminActiveCommand = "";
  state.adminAllCommandsActive = false;
  state.activeNotice = null;
  if (state.noticeExpiryTimer) {
    clearTimeout(state.noticeExpiryTimer);
    state.noticeExpiryTimer = null;
  }
  saveAdminTargetUidToStorage("");
  updateAdminBarUI();
  updateLgpdBanner();

  if (state.offlineMode) {
    if (loggedInBox) loggedInBox.hidden = true;
    if (offlineBox) offlineBox.hidden = false;
    renderSiteReleaseNotesBanner();
    renderPlayerNoticeBanner();
    renderUserSupportTickets();
    renderTopTicketTimerAndAutoNotice();
    startTicketLiveClock();
    showFichaApp();
    return;
  }

  if (loggedInBox) loggedInBox.hidden = true;
  if (offlineBox) offlineBox.hidden = true;
  renderTopTicketTimerAndAutoNotice();
  showEntradaScreen("");
}

/* --------------------------------------------------------------------------
   Coleta, Higienização e Aplicação dos Dados da Ficha
   -------------------------------------------------------------------------- */
function buildFieldKey(ctrl, index) {
  if (ctrl && ctrl.id) {
    return `id:${sanitizeSingleLine(ctrl.id, 64)}`;
  }
  return `idx:${index}`;
}

function collectSheetData() {
  recalculateSkillsTable();
  syncAbilitiesToHiddenInput();

  const fields = createSafeRecord();
  const mainEl = document.querySelector("main.container");
  if (!mainEl) {
    return { fields, atualizadoEm: new Date().toISOString() };
  }

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl, index) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (
      ctrl.id === "hab-nome-input" ||
      ctrl.id === "hab-tipo-input" ||
      ctrl.id === "hab-custo-input" ||
      ctrl.id === "hab-desc-input" ||
      ctrl.id === "guilda-gasto-valor" ||
      ctrl.id === "guilda-gasto-motivo" ||
      ctrl.id === "suporte-mensagem"
    ) {
      return;
    }

    const key = buildFieldKey(ctrl, index);
    if (!isValidFieldKey(key)) return;

    if (ctrl.type === "checkbox") {
      fields[key] = Boolean(ctrl.checked);
    } else {
      const normalized = normalizeControlValue(ctrl, ctrl.value);
      if (ctrl.value !== normalized && document.activeElement !== ctrl) {
        ctrl.value = normalized;
      }
      fields[key] = normalized;
    }
  });

  if (state.user && !state.offlineMode) {
    const activeId = state.accountSlots.activeSlotId || "slot-1";
    const existingName = state.accountSlots.slots[activeId]?.name || "Agente Principal";
    const agentName = sanitizeSingleLine(fields["id:nome"] || "", 45) || existingName;

    state.accountSlots.slots[activeId] = {
      name: agentName,
      fields
    };
    fields[MULTI_SLOTS_FIELD_KEY] = JSON.stringify(state.accountSlots);

    const presenceStr = buildPresencePayload();
    if (presenceStr) {
      fields[PRESENCE_FIELD_KEY] = presenceStr;
    }

    if (state.supportTickets.length > 0) {
      fields[SUPPORT_FIELD_KEY] = JSON.stringify(state.supportTickets.slice(0, 10));
    }

    if (state.activeNotice && Date.now() < (state.activeNotice.expiresAt || 0)) {
      const remainingMin = Math.max(1, Math.ceil((state.activeNotice.expiresAt - Date.now()) / 60000));
      fields[ADMIN_NOTICE_FIELD_KEY] = JSON.stringify({
        msg: state.activeNotice.msg,
        minutes: remainingMin,
        hours: Number((remainingMin / 60).toFixed(2)),
        priority: state.activeNotice.priority || "normal",
        sentAt: Date.now(),
        expiresAt: state.activeNotice.expiresAt
      });
    }
  }

  return {
    fields,
    atualizadoEm: new Date().toISOString()
  };
}

function buildSanitizedCloudPayload() {
  const raw = collectSheetData();
  const cleanFields = createSafeRecord();

  if (raw && raw.fields && typeof raw.fields === "object") {
    Object.entries(raw.fields).forEach(([key, val]) => {
      if (!isValidFieldKey(key)) return;
      if (typeof val === "boolean") {
        cleanFields[key] = val;
      } else if (typeof val === "string") {
        cleanFields[key] = val.slice(0, 30000);
      } else if (typeof val === "number" && Number.isFinite(val)) {
        cleanFields[key] = String(Math.trunc(val));
      }
    });
  }

  return {
    fields: cleanFields,
    atualizadoEm: new Date().toISOString()
  };
}

function applySheetData(data, preserveExistingNotice = false) {
  if (!data || typeof data !== "object") return;
  const fields = data.fields && typeof data.fields === "object" ? data.fields : null;
  if (!fields) return;

  if (Object.prototype.hasOwnProperty.call(fields, MULTI_SLOTS_FIELD_KEY)) {
    try {
      const parsedSlots = JSON.parse(String(fields[MULTI_SLOTS_FIELD_KEY] || "{}"));
      if (parsedSlots && typeof parsedSlots === "object" && parsedSlots.slots && typeof parsedSlots.slots === "object") {
        const safeSlots = createSafeRecord();
        Object.entries(parsedSlots.slots).slice(0, MAX_ACCOUNT_SLOTS).forEach(([sId, sVal], idx) => {
          if (isForbiddenKey(sId) || !sVal || typeof sVal !== "object") return;
          const sFields = createSafeRecord();
          if (sVal.fields && typeof sVal.fields === "object") {
            Object.entries(sVal.fields).forEach(([fk, fv]) => {
              if (isValidFieldKey(fk) && fk !== MULTI_SLOTS_FIELD_KEY && fk !== ADMIN_NOTICE_FIELD_KEY) {
                if (typeof fv === "boolean" || typeof fv === "string") {
                  sFields[fk] = fv;
                }
              }
            });
          }
          safeSlots[sId] = {
            name: sanitizeSingleLine(String(sVal.name || `Agente ${idx + 1}`), 45) || `Agente ${idx + 1}`,
            fields: sFields
          };
        });

        const keys = Object.keys(safeSlots);
        if (keys.length > 0) {
          const requestedActive = sanitizeSingleLine(String(parsedSlots.activeSlotId || ""), 64);
          state.accountSlots = {
            activeSlotId: Object.prototype.hasOwnProperty.call(safeSlots, requestedActive) ? requestedActive : keys[0],
            slots: safeSlots
          };
          syncSlotDropdownUI();
        }
      }
    } catch {
      // Mantém slots padrão se JSON inválido
    }
  }

  if (Object.prototype.hasOwnProperty.call(fields, SUPPORT_FIELD_KEY)) {
    const cloudTickets = parseSupportTicketsFromFields(fields, state.user?.uid || "");
    if (cloudTickets.length > 0) {
      state.supportTickets = cloudTickets;
      persistSupportTicketsLocal();
      renderUserSupportTickets();
      renderTopTicketTimerAndAutoNotice();
    }
  }

  if (!preserveExistingNotice) {
    state.activeNotice = parseActiveNoticeFromFields(fields);
    scheduleNoticeExpiryCheck();
  }

  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl, index) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (
      ctrl.id === "hab-nome-input" ||
      ctrl.id === "hab-tipo-input" ||
      ctrl.id === "hab-custo-input" ||
      ctrl.id === "hab-desc-input" ||
      ctrl.id === "guilda-gasto-valor" ||
      ctrl.id === "guilda-gasto-motivo" ||
      ctrl.id === "suporte-mensagem"
    ) {
      return;
    }

    const key = buildFieldKey(ctrl, index);
    if (!isValidFieldKey(key) || !Object.prototype.hasOwnProperty.call(fields, key)) return;

    const val = fields[key];
    if (ctrl.type === "checkbox") {
      ctrl.checked = Boolean(val);
    } else if (typeof val === "string" || typeof val === "number") {
      ctrl.value = normalizeControlValue(ctrl, String(val));
    }
  });

  parseAbilitiesFromHiddenInput();
  renderNenAbilitiesList();

  const nenSelect = document.getElementById("categoria-principal-nen");
  applyNenTheme(nenSelect ? nenSelect.value : "");
  recalculateSkillsTable();
  captureBaselineFields(fields);
  renderSiteReleaseNotesBanner();
  renderPlayerNoticeBanner();
  renderTopTicketTimerAndAutoNotice();
  syncAdminQuickInputsFromSheet();
  renderAdminCommandFunctionsBelow();
  applySheetReadOnlyState();
}

function resetSheetFieldsToDefault() {
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (
      ctrl.id === "hab-nome-input" ||
      ctrl.id === "hab-tipo-input" ||
      ctrl.id === "hab-custo-input" ||
      ctrl.id === "hab-desc-input" ||
      ctrl.id === "guilda-gasto-valor" ||
      ctrl.id === "guilda-gasto-motivo" ||
      ctrl.id === "suporte-mensagem"
    ) {
      return;
    }

    if (ctrl.type === "checkbox") {
      ctrl.checked = false;
    } else if (ctrl.tagName === "SELECT") {
      ctrl.selectedIndex = 0;
    } else if (ctrl.type === "number") {
      ctrl.value = Object.prototype.hasOwnProperty.call(NUMERIC_BOUNDS, ctrl.id)
        ? NUMERIC_BOUNDS[ctrl.id].fallback
        : "0";
    } else if (ctrl.id === "rank-val") {
      ctrl.value = "E";
    } else if (ctrl.id === "habilidades-nen-json") {
      ctrl.value = "[]";
    } else {
      ctrl.value = "";
    }
  });

  state.nenAbilities = [];
  state.lastAbilityFeedback = createSafeRecord();
  renderNenAbilitiesList();
  applyNenTheme("");
  recalculateSkillsTable();
  captureBaselineFields(createSafeRecord());
  applySheetReadOnlyState();
}

/* --------------------------------------------------------------------------
   Armazenamento Local (apenas quando autenticado + LGPD aceito)
   -------------------------------------------------------------------------- */
function canUsePersistentLocalStorage() {
  return Boolean(state.user) && !state.offlineMode && state.cookieConsentAccepted;
}

function clearLocalSheetCopy() {
  try {
    localStorage.removeItem(STORAGE_KEYS.LOCAL_SHEET);
  } catch {
    // Falha ignorada
  }
}

function writeLocalSheetCopy(data) {
  if (!canUsePersistentLocalStorage()) {
    clearLocalSheetCopy();
    return;
  }
  try {
    const serialized = JSON.stringify({
      uid: state.user.uid,
      fields: data.fields,
      atualizadoEm: data.atualizadoEm || new Date().toISOString()
    });
    localStorage.setItem(STORAGE_KEYS.LOCAL_SHEET, serialized);
  } catch {
    // Falha ignorada se cota excedida
  }
}

function readLocalSheetCopyForUser(uid) {
  if (!canUsePersistentLocalStorage() || !uid) return null;
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.LOCAL_SHEET);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || parsed.uid !== uid) return null;
    return parsed;
  } catch {
    return null;
  }
}

/* --------------------------------------------------------------------------
   Firebase Authentication & Cloud Firestore (com Retry e Sem Alarme na Abertura)
   -------------------------------------------------------------------------- */
async function loadFirebaseSdk() {
  if (
    state.firebaseModules &&
    state.firebaseModules.appMod &&
    state.firebaseModules.authMod &&
    state.firebaseModules.firestoreMod
  ) {
    return state.firebaseModules;
  }

  const baseUrl = `https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}`;
  let lastError = null;

  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      const [appMod, authMod, firestoreMod] = await Promise.all([
        import(`${baseUrl}/firebase-app.js`),
        import(`${baseUrl}/firebase-auth.js`),
        import(`${baseUrl}/firebase-firestore.js`)
      ]);

      state.firebaseModules = { appMod, authMod, firestoreMod };
      return state.firebaseModules;
    } catch (err) {
      lastError = err;
      if (attempt < 2) {
        await new Promise((resolve) => setTimeout(resolve, 600));
      }
    }
  }

  throw lastError || new Error("Falha ao carregar módulos do Firebase.");
}

async function initFirebase() {
  try {
    if (state.firebaseReady && state.auth && state.db && state.firebaseModules) {
      const { signInWithEmailAndPassword, createUserWithEmailAndPassword, signOut, deleteUser } =
        state.firebaseModules.authMod;
      return { signInWithEmailAndPassword, createUserWithEmailAndPassword, signOut, deleteUser };
    }

    const { appMod, authMod, firestoreMod } = await loadFirebaseSdk();
    const { initializeApp, getApps, getApp } = appMod;
    const {
      getAuth,
      setPersistence,
      browserLocalPersistence,
      onAuthStateChanged,
      signInWithEmailAndPassword,
      createUserWithEmailAndPassword,
      signOut,
      deleteUser
    } = authMod;
    const {
      getFirestore,
      doc,
      getDoc,
      setDoc,
      deleteDoc,
      collection,
      getDocs,
      onSnapshot
    } = firestoreMod;

    const app = getApps().length ? getApp() : initializeApp(FIREBASE_CONFIG);
    const auth = getAuth(app);
    try {
      await setPersistence(auth, browserLocalPersistence);
    } catch (persistErr) {
      recordTechnicalError("Persistência Auth", persistErr);
    }
    const db = getFirestore(app);

    state.auth = auth;
    state.db = db;
    state.firebaseModules = {
      appMod,
      authMod,
      firestoreMod: { doc, getDoc, setDoc, deleteDoc, collection, getDocs, onSnapshot }
    };
    state.firebaseReady = true;

    if (!state._authListenerAttached) {
      state._authListenerAttached = true;
      onAuthStateChanged(auth, async (user) => {
        const gen = bumpSessionGeneration();
        state.isSwitchingSession = true;
        try {
          if (user) {
            state.user = user;
            state.offlineMode = false;
            resetSessionScopedState();
            resetSheetFieldsToDefault();
            state.adminRecentUids = loadRecentAdminUidsFromStorage();

            const savedTarget = user.uid === ADMIN_UID ? loadAdminTargetUidFromStorage() : "";
            state.adminTargetUid = savedTarget;
            state.adminDraftUid = savedTarget;

            updateAuthUI();
            if (gen !== state.sessionGen) return;

            state.isSwitchingSession = false;
            const targetUid = getActiveTargetUid();
            startNoticeRealtimeListener(targetUid);
            startPresenceHeartbeat();
            await loadFromFirestore(targetUid, Boolean(savedTarget && savedTarget !== user.uid), gen);
          } else {
            state.user = null;
            resetSessionScopedState();
            clearLocalSheetCopy();
            updateAuthUI();
          }
        } catch (authStateErr) {
          if (gen !== state.sessionGen) return;
          const msg = recordTechnicalError("Estado de Autenticação", authStateErr);
          setStatusBanner(msg, "error");
          if (!state.user) {
            setEntradaStatus(msg);
          }
        } finally {
          if (gen === state.sessionGen) {
            state.isSwitchingSession = false;
          }
        }
      });
    }

    return {
      signInWithEmailAndPassword,
      createUserWithEmailAndPassword,
      signOut,
      deleteUser
    };
  } catch (err) {
    state.firebaseReady = false;
    recordTechnicalError("Inicialização Firebase", err);
    return null;
  }
}

function mapFirebaseAuthError(err) {
  const code = err && typeof err.code === "string" ? err.code : "";
  switch (code) {
    case "auth/invalid-email":
      return "E-mail inválido.";
    case "auth/user-not-found":
    case "auth/wrong-password":
    case "auth/invalid-credential":
      return "E-mail ou senha incorretos.";
    case "auth/email-already-in-use":
      return "Este e-mail já está cadastrado.";
    case "auth/weak-password":
      return "A senha deve ter pelo menos 6 caracteres.";
    case "auth/network-request-failed":
      return "Falha de rede ao conectar ao Firebase.";
    case "auth/too-many-requests":
      return "Muitas tentativas. Aguarde um momento e tente novamente.";
    case "auth/requires-recent-login":
      return "Por segurança, faça login novamente antes de excluir a conta.";
    default:
      return "Não foi possível concluir a autenticação.";
  }
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  if (event && event.isTrusted === false) return;

  if (navigator.onLine === false) {
    const msg = recordTechnicalError("Login / Cadastro", {
      code: "offline-browser",
      message: "Navegador sem conexão com a internet."
    });
    setEntradaStatus(msg);
    return;
  }

  const emailEl = document.getElementById("auth-email");
  const passEl = document.getElementById("auth-password");
  const submitBtn = document.getElementById("auth-submit-btn");

  const email = sanitizeSingleLine(emailEl ? emailEl.value : "", 160);
  const password = passEl ? String(passEl.value) : "";

  if (!email || !password) {
    setEntradaStatus("Preencha o e-mail e a senha.");
    return;
  }
  if (password.length < 6) {
    setEntradaStatus("A senha deve ter pelo menos 6 caracteres.");
    return;
  }

  if (submitBtn) submitBtn.disabled = true;
  state.isSwitchingSession = true;
  setEntradaStatus(state.authMode === "register" ? "Criando conta..." : "Entrando...");

  try {
    const authApi = await initFirebase();
    if (!authApi || !state.auth) {
      const msg = recordTechnicalError("Autenticação Firebase", {
        code: "firebase-init-failed",
        message: "Não foi possível inicializar o serviço de autenticação."
      });
      setEntradaStatus(msg);
      return;
    }

    if (state.authMode === "register") {
      await authApi.createUserWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Conta criada e sessão iniciada!", "success");
    } else {
      await authApi.signInWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Login realizado com sucesso!", "success");
    }
  } catch (err) {
    const msg = recordTechnicalError(
      state.authMode === "register" ? "Cadastro Firebase" : "Login Firebase",
      err,
      `E-mail: ${email}`
    );
    setEntradaStatus(msg);
  } finally {
    state.isSwitchingSession = false;
    if (submitBtn) submitBtn.disabled = false;
  }
}

function handleEnterOfflineMode(event) {
  if (event && event.isTrusted === false) return;
  bumpSessionGeneration();
  state.isSwitchingSession = false;
  clearAuthSensitiveInputs();
  state.user = null;
  state.offlineMode = true;
  resetSessionScopedState();
  clearLocalSheetCopy();
  resetSheetFieldsToDefault();
  updateAuthUI();
  setStatusBanner(
    "Modo offline/local ativo: as informações não ficam salvas se você carregar a página novamente.",
    "warning"
  );
}

async function handleLogout(event) {
  if (event && event.isTrusted === false) return;
  bumpSessionGeneration();
  state.isSwitchingSession = true;
  clearAuthSensitiveInputs();
  clearLocalSheetCopy();
  state.offlineMode = false;
  state.user = null;
  resetSessionScopedState();
  resetSheetFieldsToDefault();
  updateAuthUI();

  try {
    const authApi = await initFirebase();
    if (authApi && state.auth) {
      await authApi.signOut(state.auth);
    }
  } catch (err) {
    recordTechnicalError("Logout Firebase", err);
  } finally {
    state.isSwitchingSession = false;
    setStatusBanner("Você saiu da conta.", "info");
  }
}

function handleBackToEntryScreen(event) {
  if (event && event.isTrusted === false) return;
  if (state.user && !state.offlineMode) {
    handleLogout(event);
    return;
  }
  bumpSessionGeneration();
  state.isSwitchingSession = false;
  clearAuthSensitiveInputs();
  clearLocalSheetCopy();
  state.offlineMode = false;
  resetSessionScopedState();
  resetSheetFieldsToDefault();
  updateAuthUI();
}

function handleGoToCloudLoginFromOffline(event) {
  if (event && event.isTrusted === false) return;
  bumpSessionGeneration();
  state.isSwitchingSession = false;
  clearAuthSensitiveInputs();
  clearLocalSheetCopy();
  state.offlineMode = false;
  state.user = null;
  resetSessionScopedState();
  resetSheetFieldsToDefault();
  setAuthMode("login");
  updateAuthUI();
}

async function handleDeleteAccount(event) {
  if (event && event.isTrusted === false) return;
  if (!state.user || state.isDeleting) return;
  state.isDeleting = true;

  const confirmBtn = document.getElementById("auth-delete-confirm-btn");
  if (confirmBtn) confirmBtn.disabled = true;

  try {
    const authApi = await initFirebase();
    if (!authApi || !state.auth || !state.auth.currentUser) {
      const msg = recordTechnicalError("Excluir Conta", {
        code: "auth/no-current-user",
        message: "Sessão Firebase não encontrada para exclusão."
      });
      setStatusBanner(msg, "error");
      return;
    }

    const currentUser = state.auth.currentUser;
    const uid = currentUser.uid;

    bumpSessionGeneration();
    state.isSwitchingSession = true;

    if (state.firebaseReady && state.db && state.firebaseModules) {
      const { doc, deleteDoc } = state.firebaseModules.firestoreMod;
      await deleteDoc(doc(state.db, FIRESTORE_COLLECTION, uid));
    }

    await authApi.deleteUser(currentUser);

    clearAuthSensitiveInputs();
    clearLocalSheetCopy();
    state.user = null;
    state.offlineMode = false;
    resetSessionScopedState();
    resetSheetFieldsToDefault();
    updateAuthUI();
    setStatusBanner("Conta e ficha excluídas permanentemente.", "success");
  } catch (err) {
    const msg = recordTechnicalError("Excluir Conta Firebase", err);
    setStatusBanner(msg, "error");
  } finally {
    state.isSwitchingSession = false;
    state.isDeleting = false;
    if (confirmBtn) confirmBtn.disabled = false;
  }
}

async function handleClearCurrentSheet(event) {
  if (event && event.isTrusted === false) return;
  if (state.isDeleting) return;

  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Desative 'Somente leitura' antes de excluir uma ficha.", "warning");
    return;
  }

  const gen = state.sessionGen;
  const boundUser = state.user;
  const boundOffline = state.offlineMode;
  const targetUid = boundUser && !boundOffline ? getActiveTargetUid() : "";

  state.isDeleting = true;
  const confirmBtn = document.getElementById("sheet-clear-confirm-btn");
  if (confirmBtn) confirmBtn.disabled = true;

  try {
    if (state.saveTimer) {
      clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }

    resetSheetFieldsToDefault();
    saveCurrentFormIntoActiveSlotMemory();
    clearLocalSheetCopy();
    state.lastSavedSnapshot = "";
    hideConfirmationBoxes();

    if (boundUser && !boundOffline) {
      if (state.firebaseReady && state.db && state.firebaseModules && targetUid) {
        const emptyPayload = buildSanitizedCloudPayload();
        await enqueueFirestoreWrite(targetUid, async () => {
          const { doc, setDoc } = state.firebaseModules.firestoreMod;
          await setDoc(doc(state.db, FIRESTORE_COLLECTION, targetUid), emptyPayload);
        });
        if (gen === state.sessionGen && state.user?.uid === boundUser.uid && !state.offlineMode) {
          state.lastCloudWriteAt = Date.now();
          state.lastSavedSnapshot = JSON.stringify(emptyPayload.fields);
          captureBaselineFields(emptyPayload.fields);
        }
      }
      if (gen === state.sessionGen && state.user?.uid === boundUser.uid && !state.offlineMode) {
        setStatusBanner(
          isCurrentUserAdmin() && state.adminTargetUid
            ? `Ficha do UID ${targetUid} apagada na nuvem.`
            : "Ficha apagada da tela, do navegador e da nuvem. Sua conta continua ativa.",
          "success"
        );
      }
    } else if (gen === state.sessionGen) {
      setStatusBanner("Ficha apagada da tela local.", "info");
    }
  } catch (err) {
    if (gen === state.sessionGen) {
      const msg = recordTechnicalError("Excluir Ficha", err);
      setStatusBanner(msg, "error");
    }
  } finally {
    state.isDeleting = false;
    if (confirmBtn) confirmBtn.disabled = false;
  }
}

async function loadFromFirestore(targetUidOverride = "", isAdminInspectingOther = false, expectedGen = state.sessionGen) {
  if (!state.user || state.offlineMode || expectedGen !== state.sessionGen) return;
  const targetUid = sanitizeTargetUid(targetUidOverride) || state.user.uid;

  if (!state.firebaseReady || !state.db || !state.firebaseModules) {
    if (!isAdminInspectingOther && expectedGen === state.sessionGen) {
      const localFallback = readLocalSheetCopyForUser(state.user.uid);
      if (localFallback) {
        applySheetData(localFallback);
        state.lastSavedSnapshot = JSON.stringify(localFallback.fields || {});
        setStatusBanner("Firebase indisponível: carregada cópia local deste navegador.", "warning");
      }
    }
    return;
  }

  try {
    const { doc, getDoc } = state.firebaseModules.firestoreMod;
    const docRef = doc(state.db, FIRESTORE_COLLECTION, targetUid);
    const snap = await getDoc(docRef);
    if (expectedGen !== state.sessionGen || !state.user || state.offlineMode) return;

    if (snap.exists()) {
      const cloudData = snap.data();
      applySheetData(cloudData);
      state.lastSavedSnapshot = JSON.stringify((cloudData && cloudData.fields) || {});
      if (!isAdminInspectingOther) {
        writeLocalSheetCopy(cloudData);
      }
      setStatusBanner(
        isAdminInspectingOther
          ? `Ficha do jogador (${targetUid}) carregada da nuvem.`
          : "Ficha carregada da nuvem.",
        "success"
      );
    } else {
      resetSheetFieldsToDefault();
      state.lastSavedSnapshot = "";
      if (!isAdminInspectingOther) {
        const localData = readLocalSheetCopyForUser(state.user.uid);
        if (localData) {
          applySheetData(localData);
          setStatusBanner("Nenhuma ficha na nuvem ainda: carregada cópia local.", "info");
        } else {
          setStatusBanner("Nenhuma ficha salva ainda. Preencha e salve sua ficha.", "info");
        }
      } else {
        setStatusBanner(`Nenhuma ficha encontrada na nuvem para o UID ${targetUid}.`, "info");
      }
    }
  } catch (err) {
    if (expectedGen !== state.sessionGen || !state.user || state.offlineMode) return;
    const msg = recordTechnicalError("Carregar Ficha Firestore", err, `Alvo: ${targetUid}`);
    if (!isAdminInspectingOther) {
      const localFallback = readLocalSheetCopyForUser(state.user.uid);
      if (localFallback) {
        applySheetData(localFallback);
        setStatusBanner(`${msg} | Carregada cópia local.`, "warning");
        return;
      }
    }
    setStatusBanner(msg, "error");
  }
}

async function persistSheet(showFeedback = false) {
  if (isInspectionReadOnlyActive()) {
    if (showFeedback) {
      setStatusBanner("Modo somente leitura ativo: alterações não são salvas.", "warning");
    }
    return;
  }

  if (!state.user || state.offlineMode || state.isSwitchingSession) {
    if (showFeedback) {
      setStatusBanner(
        state.offlineMode
          ? "Modo offline/local: alterações ficam apenas nesta sessão e não são salvas ao recarregar."
          : "Faça login ou entre no modo offline/local para usar a ficha.",
        "warning"
      );
    }
    return;
  }

  if (navigator.onLine === false) {
    if (showFeedback) {
      const msg = recordTechnicalError("Salvar Ficha", {
        code: "offline-browser",
        message: "Sem conexão com a internet para salvar na nuvem."
      });
      setStatusBanner(msg, "error");
    }
    return;
  }

  const gen = state.sessionGen;
  const boundAuthUid = state.user.uid;
  const payload = buildSanitizedCloudPayload();
  const snapshot = JSON.stringify(payload.fields);

  if (!showFeedback && snapshot === state.lastSavedSnapshot) {
    return;
  }

  const now = Date.now();
  const elapsedSinceWrite = now - state.lastCloudWriteAt;
  if (!showFeedback && elapsedSinceWrite < MIN_CLOUD_SAVE_INTERVAL_MS) {
    scheduleAutoSave(MIN_CLOUD_SAVE_INTERVAL_MS - elapsedSinceWrite + 150);
    return;
  }

  const targetUid = getActiveTargetUid();
  if (!targetUid) return;
  const isAdminInspectingOther = Boolean(isCurrentUserAdmin() && targetUid !== boundAuthUid);

  if (!isAdminInspectingOther) {
    writeLocalSheetCopy(payload);
  }

  if (!state.firebaseReady || !state.db || !state.firebaseModules) {
    if (showFeedback) {
      const msg = recordTechnicalError("Salvar Ficha Firestore", {
        code: "firestore-not-ready",
        message: "Cliente Firestore não inicializado."
      });
      setStatusBanner(msg, "error");
    }
    return;
  }

  if (state.isSaving) {
    scheduleAutoSave(900);
    return;
  }

  state.isSaving = true;
  state.lastCloudWriteAt = Date.now();

  try {
    await enqueueFirestoreWrite(targetUid, async () => {
      if (gen !== state.sessionGen || !state.user || state.user.uid !== boundAuthUid || state.offlineMode) return;
      const { doc, setDoc } = state.firebaseModules.firestoreMod;
      await setDoc(doc(state.db, FIRESTORE_COLLECTION, targetUid), payload);
    });

    if (gen !== state.sessionGen || !state.user || state.user.uid !== boundAuthUid || state.offlineMode) return;
    state.lastSavedSnapshot = snapshot;
    captureBaselineFields(payload.fields);
    if (showFeedback) {
      setStatusBanner(
        isAdminInspectingOther
          ? `Ficha do UID ${targetUid} salva na nuvem!`
          : "Ficha salva na nuvem com sucesso!",
        "success"
      );
    }
  } catch (err) {
    if (gen !== state.sessionGen || !state.user || state.user.uid !== boundAuthUid || state.offlineMode) return;
    const msg = recordTechnicalError("Salvar Ficha Firestore", err, `Alvo: ${targetUid}`);
    if (showFeedback) {
      setStatusBanner(msg, "error");
    }
  } finally {
    state.isSaving = false;
  }
}

function scheduleAutoSave(delayMs = 1500) {
  if (isInspectionReadOnlyActive() || state.isSwitchingSession) return;
  if (!state.user || state.offlineMode) return;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
  }
  state.saveTimer = setTimeout(() => {
    state.saveTimer = null;
    persistSheet(false);
  }, delayMs);
}

/* --------------------------------------------------------------------------
   Eventos e Inicialização
   -------------------------------------------------------------------------- */
function bindEvents() {
  const authForm = document.getElementById("auth-form");
  const toggleModeBtn = document.getElementById("auth-toggle-mode");
  const togglePassBtn = document.getElementById("auth-toggle-password");
  const offlineBtn = document.getElementById("btn-entrar-offline");
  const backEntryBtn = document.getElementById("btn-voltar-entrada");
  const goCloudFromOfflineBtn = document.getElementById("btn-ir-login-nuvem");
  const syncBtn = document.getElementById("auth-sync-btn");
  const logoutBtn = document.getElementById("auth-logout-btn");
  const deleteOpenBtn = document.getElementById("auth-delete-open-btn");
  const deleteCancelBtn = document.getElementById("auth-delete-cancel-btn");
  const deleteConfirmBtn = document.getElementById("auth-delete-confirm-btn");
  const clearOpenBtn = document.getElementById("sheet-clear-open-btn");
  const clearCancelBtn = document.getElementById("sheet-clear-cancel-btn");
  const clearConfirmBtn = document.getElementById("sheet-clear-confirm-btn");
  const clearOfflineBtn = document.getElementById("sheet-clear-offline-btn");
  const saveSheetBtn = document.getElementById("btn-save-sheet");
  const lgpdBtn = document.getElementById("lgpd-accept-btn");
  const nenSelect = document.getElementById("categoria-principal-nen");
  const rodapeDetailsBtn = document.getElementById("btn-rodape-detalhes");

  const slotSelect = document.getElementById("ficha-slot-select");
  const newSlotBtn = document.getElementById("btn-novo-slot-ficha");
  const delSlotBtn = document.getElementById("btn-excluir-slot-ficha");
  const addAbilityBtn = document.getElementById("btn-adicionar-habilidade");
  const exportJsonBtn = document.getElementById("btn-exportar-json-usuario");
  const importJsonBtn = document.getElementById("btn-importar-json-usuario");
  const importJsonInput = document.getElementById("input-arquivo-json-usuario");
  const printPdfBtn = document.getElementById("btn-imprimir-ficha-pdf");
  const spendCoinsBtn = document.getElementById("btn-guilda-gastar-moedas");
  const refreshOnlineBtn = document.getElementById("btn-atualizar-online");

  const openSupportEntryBtn = document.getElementById("btn-abrir-suporte-entrada");
  const openSupportNavBtn = document.getElementById("btn-abrir-suporte");
  const openSupportSessionBtn = document.getElementById("btn-abrir-suporte-sessao");
  const openSupportOfflineBtn = document.getElementById("btn-abrir-suporte-offline");
  const openSupportFooterBtn = document.getElementById("btn-abrir-suporte-rodape");
  const closeSupportBtn = document.getElementById("btn-fechar-suporte");
  const supportForm = document.getElementById("suporte-form");
  const copySupportBtn = document.getElementById("btn-copiar-suporte");
  const supportModal = document.getElementById("suporte-modal");

  if (authForm) authForm.addEventListener("submit", handleAuthSubmit);
  if (toggleModeBtn) {
    toggleModeBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      setAuthMode(state.authMode === "login" ? "register" : "login");
      setEntradaStatus("");
    });
  }
  if (togglePassBtn) {
    togglePassBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      state.showPassword = !state.showPassword;
      updatePasswordVisibilityUI();
    });
  }
  if (offlineBtn) offlineBtn.addEventListener("click", handleEnterOfflineMode);
  if (backEntryBtn) backEntryBtn.addEventListener("click", handleBackToEntryScreen);
  if (goCloudFromOfflineBtn) goCloudFromOfflineBtn.addEventListener("click", handleGoToCloudLoginFromOffline);

  if (syncBtn) {
    syncBtn.addEventListener("click", async (ev) => {
      if (ev && ev.isTrusted === false) return;
      if (state.saveTimer) {
        clearTimeout(state.saveTimer);
        state.saveTimer = null;
      }
      await persistSheet(true);
    });
  }

  if (logoutBtn) logoutBtn.addEventListener("click", handleLogout);

  if (deleteOpenBtn) {
    deleteOpenBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      const delBox = document.getElementById("auth-delete-confirm-box");
      const clearBox = document.getElementById("sheet-clear-confirm-box");
      if (clearBox) clearBox.hidden = true;
      if (delBox) delBox.hidden = false;
    });
  }
  if (deleteCancelBtn) {
    deleteCancelBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      hideConfirmationBoxes();
    });
  }
  if (deleteConfirmBtn) deleteConfirmBtn.addEventListener("click", handleDeleteAccount);

  if (clearOpenBtn) {
    clearOpenBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      const clearBox = document.getElementById("sheet-clear-confirm-box");
      const delBox = document.getElementById("auth-delete-confirm-box");
      if (delBox) delBox.hidden = true;
      if (clearBox) clearBox.hidden = false;
    });
  }
  if (clearCancelBtn) {
    clearCancelBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      hideConfirmationBoxes();
    });
  }
  if (clearConfirmBtn) clearConfirmBtn.addEventListener("click", handleClearCurrentSheet);
  if (clearOfflineBtn) clearOfflineBtn.addEventListener("click", handleClearCurrentSheet);

  if (saveSheetBtn) {
    saveSheetBtn.addEventListener("click", async (ev) => {
      if (ev && ev.isTrusted === false) return;
      if (state.saveTimer) {
        clearTimeout(state.saveTimer);
        state.saveTimer = null;
      }
      await persistSheet(true);
    });
  }

  if (lgpdBtn) {
    lgpdBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      saveCookieConsent();
    });
  }
  window.__aceitarLgpdArkan = saveCookieConsent;

  if (rodapeDetailsBtn) {
    rodapeDetailsBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      const painel = document.getElementById("rodape-painel-lgpd");
      const rodape = document.getElementById("rodape-criador");
      if (!painel) return;
      const isExpanded = rodapeDetailsBtn.getAttribute("aria-expanded") === "true";
      const nextExpanded = !isExpanded;
      painel.hidden = !nextExpanded;
      rodapeDetailsBtn.setAttribute("aria-expanded", nextExpanded ? "true" : "false");
      if (rodape) rodape.classList.toggle("rodape-destacado", nextExpanded);
    });
  }

  [
    openSupportEntryBtn,
    openSupportNavBtn,
    openSupportSessionBtn,
    openSupportOfflineBtn,
    openSupportFooterBtn
  ].forEach((btn) => {
    if (!btn) return;
    btn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      openSupportModal();
    });
  });

  if (closeSupportBtn) {
    closeSupportBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      closeSupportModal();
    });
  }
  if (supportModal) {
    supportModal.addEventListener("click", (ev) => {
      if (ev.target === supportModal) closeSupportModal();
    });
  }
  if (supportForm) supportForm.addEventListener("submit", handleSupportFormSubmit);
  if (copySupportBtn) {
    copySupportBtn.addEventListener("click", (ev) => {
      if (ev && ev.isTrusted === false) return;
      handleCopySupportDiagnostic();
    });
  }

  if (slotSelect) {
    slotSelect.addEventListener("change", () => handleSwitchAccountSlot(slotSelect.value));
  }
  if (newSlotBtn) newSlotBtn.addEventListener("click", handleCreateNewAccountSlot);
  if (delSlotBtn) delSlotBtn.addEventListener("click", handleDeleteCurrentAccountSlot);
  if (addAbilityBtn) addAbilityBtn.addEventListener("click", handleAddNenAbility);

  if (exportJsonBtn) exportJsonBtn.addEventListener("click", handleUserExportJson);
  if (importJsonBtn && importJsonInput) {
    importJsonBtn.addEventListener("click", () => importJsonInput.click());
    importJsonInput.addEventListener("change", handleUserImportJsonFile);
  }
  if (printPdfBtn) {
    printPdfBtn.addEventListener("click", () => {
      recalculateSkillsTable();
      window.print();
    });
  }

  if (spendCoinsBtn) {
    spendCoinsBtn.addEventListener("click", () => {
      const valEl = document.getElementById("guilda-gasto-valor");
      const reasonEl = document.getElementById("guilda-gasto-motivo");
      const amount = Math.max(1, Math.trunc(Number(valEl?.value) || 0));
      const reason = sanitizeSingleLine(reasonEl?.value || "Gasto na Guilda", 80) || "Gasto na Guilda";
      if (spendGuildCoins(amount, reason) && reasonEl) {
        reasonEl.value = "";
      }
    });
  }

  if (refreshOnlineBtn) {
    refreshOnlineBtn.addEventListener("click", () => {
      refreshAdminOnlineUsersTable();
      refreshAdminSupportInbox();
    });
  }

  document.querySelectorAll(".nen-node[data-nen-node]").forEach((nodeEl) => {
    const activateNode = () => {
      const catKey = nodeEl.getAttribute("data-nen-node") || "";
      const label = NEN_LABELS[catKey];
      if (!label || !nenSelect) return;
      nenSelect.value = label;
      applyNenTheme(label);
      scheduleAutoSave();
    };
    nodeEl.addEventListener("click", activateNode);
    nodeEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        activateNode();
      }
    });
  });

  if (nenSelect) {
    nenSelect.addEventListener("change", () => {
      applyNenTheme(nenSelect.value);
      scheduleAutoSave();
    });
  }

  const navLinks = document.querySelectorAll(".topo .aba-btn[data-secao-alvo]");
  navLinks.forEach((link) => {
    link.addEventListener("click", (ev) => {
      const targetId = link.getAttribute("data-secao-alvo");
      if (!targetId) return;
      ev.preventDefault();
      setActiveSectionIndicator(targetId, { syncPresence: true });
      const targetEl = document.getElementById(targetId);
      if (targetEl) {
        targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });

  const mainEl = document.querySelector("main.container");
  if (mainEl) {
    mainEl.addEventListener("input", (event) => {
      const ctrl = event.target;
      if (!ctrl || ctrl.closest("#login-firebase")) return;
      if (
        ctrl.id === "hab-nome-input" ||
        ctrl.id === "hab-tipo-input" ||
        ctrl.id === "hab-custo-input" ||
        ctrl.id === "hab-desc-input" ||
        ctrl.id === "guilda-gasto-valor" ||
        ctrl.id === "guilda-gasto-motivo" ||
        ctrl.id === "suporte-mensagem"
      ) {
        return;
      }
      if (isInspectionReadOnlyActive()) return;

      if (
        ctrl.closest("#tabela-pericias") ||
        ctrl.closest(".atributos-grid") ||
        ctrl.closest(".grid-nv") ||
        ctrl.closest(".barra-carga") ||
        ctrl.closest(".coluna-defesa") ||
        ctrl.id === "auto-calc-status"
      ) {
        recalculateSkillsTable();
      }
      syncAdminQuickInputsFromSheet();
      scheduleAutoSave();
    });

    mainEl.addEventListener("change", (event) => {
      const ctrl = event.target;
      if (!ctrl || ctrl.closest("#login-firebase")) return;
      if (
        ctrl.id === "hab-nome-input" ||
        ctrl.id === "hab-tipo-input" ||
        ctrl.id === "hab-custo-input" ||
        ctrl.id === "hab-desc-input" ||
        ctrl.id === "guilda-gasto-valor" ||
        ctrl.id === "guilda-gasto-motivo" ||
        ctrl.id === "suporte-mensagem"
      ) {
        return;
      }
      if (isInspectionReadOnlyActive()) return;

      if (ctrl.id === "categoria-principal-nen") {
        applyNenTheme(ctrl.value);
      } else if (
        ctrl.closest("#tabela-pericias") ||
        ctrl.closest(".atributos-grid") ||
        ctrl.closest(".grid-nv") ||
        ctrl.closest(".barra-carga") ||
        ctrl.closest(".coluna-defesa") ||
        ctrl.id === "auto-calc-status"
      ) {
        recalculateSkillsTable();
      }
      syncAdminQuickInputsFromSheet();
      scheduleAutoSave();
    });
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      if (state.saveTimer) {
        clearTimeout(state.saveTimer);
        state.saveTimer = null;
      }
      if (!state.isSwitchingSession && state.user && !state.offlineMode) {
        persistSheet(false);
      }
    } else if (document.visibilityState === "visible" && state.user && !state.offlineMode && !state.isSwitchingSession) {
      sendPresenceHeartbeat();
      if (isCurrentUserAdmin()) {
        refreshAdminOnlineUsersTable();
        refreshAdminSupportInbox();
      }
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initConsoleSecurityGuard();
  initGlobalErrorHandlers();
  ensureErrorDiagnosticBox();
  hardenExternalLinks();
  loadCookieConsent();
  loadSupportTicketsLocal();
  setAuthMode("login");
  updatePasswordVisibilityUI();
  renderGuildShopCatalog();
  syncSlotDropdownUI();
  renderNenAbilitiesList();
  applyNenTheme("");
  recalculateSkillsTable();
  captureBaselineFields(createSafeRecord());
  ensureSiteReleaseNotesBannerElement();
  ensureAdminBarElement();
  ensurePlayerNoticeBannerElement();
  ensureTopTicketHudElement();
  ensureAdminSupportInboxElement();
  renderSiteReleaseNotesBanner();
  renderPlayerNoticeBanner();
  renderTopTicketTimerAndAutoNotice();
  updateAuthUI();
  setActiveSectionIndicator("dados-agente", { syncPresence: false });
  bindEvents();
  initFirebase();
});
