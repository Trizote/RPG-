/* ==========================================================================
   Ordem de Arkan - Ficha de Agente (script.js)
   Segurança front-end (XSS, Prototype Pollution, validação de faixa/tipo,
   anti-spam de escrita, higiene de sessão, sessionGen guard, isTrusted guard
   e console guard)
   + Firebase Authentication & Cloud Firestore + Persistência de Sessão Estável
   + Isolamento real por guia/aba (incluindo abas duplicadas via TAB_RUNTIME_ID)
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
   + Canal de Suporte + Tabela de Usuários Online + Chamados (Concluir / Excluir)
   + Timer ao vivo, mensagens automáticas de status (Espera / Executando / Concluído 30m)
     e notificação ntfy.sh ao abrir chamado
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

const STORAGE_KEYS = Object.freeze({
  SESSION_INSTANCE_ID: "ordem_de_arkan_session_id_v1",
  LOCAL_SHEET: "ordem_de_arkan_agente_v1",
  COOKIE_CONSENT: "ordem_de_arkan_lgpd_v1",
  ADMIN_TARGET_UID: "ordem_de_arkan_admin_target_uid_v1",
  ADMIN_RECENT_UIDS: "ordem_de_arkan_admin_recent_uids_v1",
  DISMISSED_RELEASE_NOTE: "ordem_de_arkan_dismissed_release_v2",
  SUPPORT_TICKETS: "ordem_de_arkan_support_tickets_v1"
});

// Mantenha aqui APENAS os itens da atualização atual e altere `version` a cada nova publicação
const SITE_RELEASE_NOTE = Object.freeze({
  version: "2026-12-07-hud-e-novidades-limpas",
  title: "Novidades da Atualização",
  subtitle: "Dezembro de 2026",
  items: Object.freeze([
    "Aviso de chamado e cronômetros atualizados sem piscar ou recarregar a cada segundo.",
    "Nota de atualizações exibindo apenas os itens da versão atual, sem acumular avisos antigos."
  ])
});

const ADMIN_UID = "TcudbnuOMcTySJWhz0JHaNDuNU22";
const UID_REGEX = /^[a-zA-Z0-9_-]{10,128}$/;
const ADMIN_NOTICE_FIELD_KEY = "id:admin_recado_payload";
const MULTI_SLOTS_FIELD_KEY = "id:multi_fichas_registry";
const PRESENCE_FIELD_KEY = "id:presenca_online_meta";
const SUPPORT_FIELD_KEY = "id:suporte_chamados_meta";
const NTFY_CHAMADOS_TOPIC = "arkan-chamados-9x8k2p";
const COMPLETED_NOTICE_DURATION_MS = 30 * 60 * 1000;
const MAX_ACCOUNT_SLOTS = 8;
const MAX_NOTICE_HOURS = 24;
const MAX_NOTICE_MINUTES = MAX_NOTICE_HOURS * 60;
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

let lastRenderedHudSignature = "";
let lastRenderedNoticeSignature = "";
let lastRenderedReleaseNoteSignature = "";

function createDefaultAccountSlots() {
  return {
    activeSlotId: "slot-1",
    slots: {
      "slot-1": { name: "Agente Principal", fields: createSafeRecord() }
    }
  };
}

function generateSessionId() {
  try {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return `sess_${crypto.randomUUID().replace(/-/g, "")}`;
    }
  } catch {
    // Fallback abaixo
  }
  return `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

const TAB_RUNTIME_ID = generateSessionId();

function writeSessionRecordToStorage(sessionId) {
  try {
    sessionStorage.setItem(
      STORAGE_KEYS.SESSION_INSTANCE_ID,
      JSON.stringify({ tabId: TAB_RUNTIME_ID, sessionId })
    );
  } catch {
    // Ignora falha de storage
  }
}

function getOrCreateSessionId() {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEYS.SESSION_INSTANCE_ID) || "";
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (
          parsed &&
          typeof parsed === "object" &&
          parsed.tabId === TAB_RUNTIME_ID &&
          /^[a-zA-Z0-9_-]{8,80}$/.test(String(parsed.sessionId || ""))
        ) {
          return String(parsed.sessionId);
        }
      } catch {
        // Rotaciona se formato inválido
      }
    }

    const freshSid = generateSessionId();
    writeSessionRecordToStorage(freshSid);
    return freshSid;
  } catch {
    return generateSessionId();
  }
}

function getSessionScopedKey(baseKey, sessionId = state.sessionId) {
  const safeSid = /^[a-zA-Z0-9_-]{8,80}$/.test(String(sessionId || ""))
    ? String(sessionId)
    : "default_sess";
  return `${baseKey}::${safeSid}`;
}

const state = {
  sessionId: getOrCreateSessionId(),
  sessionGen: 1,
  user: null,
  offlineMode: false,
  firebaseReady: false,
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
  scrollRafId: null,
  themeRafId: null,
  saveTimer: null,
  heartbeatTimer: null,
  ticketClockTimer: null,
  ticketAutoNotice: null,
  ticketAutoNoticeTimer: null,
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
  nenAbilities: [],
  lastAbilityFeedback: createSafeRecord(),
  supportTickets: [],
  adminInboxTickets: [],
  accountSlots: createDefaultAccountSlots()
};

function clearIsolatedSessionStorage(sessionId = state.sessionId) {
  [
    STORAGE_KEYS.LOCAL_SHEET,
    STORAGE_KEYS.ADMIN_TARGET_UID,
    STORAGE_KEYS.ADMIN_RECENT_UIDS,
    STORAGE_KEYS.SUPPORT_TICKETS
  ].forEach((baseKey) => {
    try {
      sessionStorage.removeItem(getSessionScopedKey(baseKey, sessionId));
    } catch {
      // Ignora falha de storage
    }
  });
}

function resetIsolatedSessionState(options = {}) {
  const keepOffline = Boolean(options.keepOffline);
  const previousSessionId = state.sessionId;

  state.sessionGen += 1;

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }
  stopPresenceHeartbeat();
  stopNoticeRealtimeListener();

  if (state.noticeExpiryTimer) {
    clearTimeout(state.noticeExpiryTimer);
    state.noticeExpiryTimer = null;
  }
  if (state.ticketAutoNoticeTimer) {
    clearTimeout(state.ticketAutoNoticeTimer);
    state.ticketAutoNoticeTimer = null;
  }

  clearIsolatedSessionStorage(previousSessionId);

  if (options.rotateSessionId) {
    const nextSessionId = generateSessionId();
    writeSessionRecordToStorage(nextSessionId);
    state.sessionId = nextSessionId;
  }

  state.offlineMode = keepOffline;
  state.isSaving = false;
  state.lastSavedSnapshot = "";
  state.baselineFields = createSafeRecord();
  state.lastCloudWriteAt = 0;
  state.lastErrorLog = [];
  state.adminTargetUid = "";
  state.adminRecentUids = [];
  state.adminReadOnly = false;
  state.adminActiveCommand = "";
  state.adminAllCommandsActive = false;
  state.adminLogs = [];
  state.adminDraftUid = "";
  state.adminDraftNoticeText = "";
  state.adminDraftNoticeMinutes = MAX_NOTICE_MINUTES;
  state.adminDraftNoticePriority = "normal";
  state.adminDraftJson = "";
  state.adminDiffText = "";
  state.activeNotice = null;
  state.ticketAutoNotice = null;
  state.nenAbilities = [];
  state.lastAbilityFeedback = createSafeRecord();
  state.supportTickets = [];
  state.adminInboxTickets = [];
  state.accountSlots = createDefaultAccountSlots();
  lastRenderedHudSignature = "";
  lastRenderedNoticeSignature = "";
  lastRenderedReleaseNoteSignature = "";

  const errBox = document.getElementById("debug-error-box");
  const errList = document.getElementById("debug-error-list");
  if (errList) errList.innerHTML = "";
  if (errBox) errBox.hidden = true;

  renderUserSupportTickets();
  renderTopTicketHud();
  syncSlotDropdownUI();
  resetSheetFieldsToDefault();
  renderPlayerNoticeBanner();
  renderAdminCommandFunctionsBelow();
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
  let box = document.getElementById("debug-error-box");
  if (!box) {
    const statusBanner = document.getElementById("status-banner");
    const mainEl = document.querySelector("main.container");
    const parent = statusBanner && statusBanner.parentNode ? statusBanner.parentNode : mainEl;
    if (!parent) return;

    box = document.createElement("div");
    box.id = "debug-error-box";
    box.hidden = true;
    box.setAttribute("role", "alert");
    if (statusBanner && statusBanner.parentNode === parent) {
      parent.insertBefore(box, statusBanner.nextSibling);
    } else {
      parent.prepend(box);
    }
  }

  if (document.getElementById("debug-error-list")) return;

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
   Notificação ntfy.sh + Estados, Timers e Mensagens Automáticas de Chamados
   -------------------------------------------------------------------------- */
function normalizeTicketStatus(rawStatus) {
  const s = String(rawStatus || "").trim().toLowerCase();
  if (s === "waiting" || s === "espera" || s === "em espera") return "waiting";
  if (s === "running" || s === "execucao" || s === "execução" || s === "executando") return "running";
  if (s === "done" || s === "concluido" || s === "concluído") return "done";
  return "waiting";
}

function formatTicketStatusLabel(status) {
  const s = normalizeTicketStatus(status);
  if (s === "waiting") return "Em espera";
  if (s === "running") return "Executando o chamado";
  return "Concluído";
}

function getTicketStatusAutoMessage(status) {
  const s = normalizeTicketStatus(status);
  if (s === "waiting") return "Seu chamado está em espera.";
  if (s === "running") return "Seu chamado está em execução.";
  if (s === "done") return "Seu chamado foi concluído.";
  return "";
}

function formatDurationClock(ms) {
  const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return hours > 0 ? `${pad(hours)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

function computeTicketLiveDurationsMs(ticket, nowMs = Date.now()) {
  const status = normalizeTicketStatus(ticket?.status);
  const createdMs = Date.parse(ticket?.createdAt || "") || nowMs;
  const waitingSinceMs = Number(ticket?.waitingSince) || createdMs;
  const runningSinceMs = Number(ticket?.runningSince) || 0;
  const baseRunMs = Math.max(0, Number(ticket?.accumulatedRunMs) || 0);
  const completedAtMs = ticket?.completedAt ? (Date.parse(ticket.completedAt) || nowMs) : nowMs;

  if (status === "waiting") {
    return {
      status,
      waitMs: Math.max(0, nowMs - waitingSinceMs),
      runMs: baseRunMs
    };
  }

  if (status === "running") {
    const activeRunSegment = runningSinceMs > 0 ? Math.max(0, nowMs - runningSinceMs) : 0;
    return {
      status,
      waitMs: Math.max(0, (runningSinceMs || nowMs) - waitingSinceMs),
      runMs: baseRunMs + activeRunSegment
    };
  }

  const finalRunMs =
    runningSinceMs > 0 && completedAtMs > runningSinceMs
      ? baseRunMs + (completedAtMs - runningSinceMs)
      : baseRunMs;
  const finalWaitMs =
    runningSinceMs > 0
      ? Math.max(0, runningSinceMs - waitingSinceMs)
      : Math.max(0, completedAtMs - waitingSinceMs);

  return {
    status: "done",
    waitMs: finalWaitMs,
    runMs: finalRunMs
  };
}

function buildTransitionedTicketRecord(ticket, nextStatus, nowMs = Date.now()) {
  const prevStatus = normalizeTicketStatus(ticket?.status);
  const targetStatus = normalizeTicketStatus(nextStatus);
  const createdAt = ticket?.createdAt || new Date(nowMs).toISOString();
  const createdMs = Date.parse(createdAt) || nowMs;

  let waitingSince = Number(ticket?.waitingSince) || createdMs;
  let runningSince = Number(ticket?.runningSince) || 0;
  let accumulatedRunMs = Math.max(0, Number(ticket?.accumulatedRunMs) || 0);
  let completedAt = ticket?.completedAt || "";

  if (prevStatus === "running" && targetStatus !== "running") {
    if (runningSince > 0) {
      accumulatedRunMs += Math.max(0, nowMs - runningSince);
      runningSince = 0;
    }
  }

  if (targetStatus === "waiting") {
    if (!waitingSince) waitingSince = nowMs;
    completedAt = "";
  } else if (targetStatus === "running") {
    if (!runningSince) runningSince = nowMs;
    completedAt = "";
  } else if (targetStatus === "done") {
    completedAt = new Date(nowMs).toISOString();
  }

  return {
    id: ticket.id,
    subject: ticket.subject,
    message: ticket.message,
    mode: ticket.mode,
    uid: ticket.uid,
    ownerDocUid: ticket.ownerDocUid,
    status: targetStatus,
    createdAt,
    waitingSince,
    runningSince,
    accumulatedRunMs,
    completedAt
  };
}

function clearTicketAutoNotice() {
  state.ticketAutoNotice = null;
  if (state.ticketAutoNoticeTimer) {
    clearTimeout(state.ticketAutoNoticeTimer);
    state.ticketAutoNoticeTimer = null;
  }
  renderTopTicketHud();
}

function applyTicketStatusAutoMessage(ticketOrStatus) {
  const status = typeof ticketOrStatus === "string"
    ? normalizeTicketStatus(ticketOrStatus)
    : normalizeTicketStatus(ticketOrStatus?.status);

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
        renderTopTicketHud();
      }
    }, COMPLETED_NOTICE_DURATION_MS + 250);
  }

  renderTopTicketHud();
}

function applyNoticeBoxStyle(msgBox, status) {
  const isWaiting = status === "waiting";
  const isRunning = status === "running";
  msgBox.style.cssText = [
    "margin-top: 8px",
    "padding: 8px 11px",
    "border-radius: 8px",
    "font-weight: 700",
    isWaiting
      ? "background: rgba(120, 68, 16, 0.6); border: 1px solid rgba(251, 191, 36, 0.65); color: #fde68a;"
      : isRunning
        ? "background: rgba(14, 74, 110, 0.65); border: 1px solid rgba(56, 189, 248, 0.65); color: #e0f2fe;"
        : "background: rgba(20, 83, 65, 0.65); border: 1px solid rgba(52, 211, 153, 0.65); color: #d1fae5;"
  ].join(";");
}

function ensureTopTicketHudElement() {
  const dadosAgenteSec = document.getElementById("dados-agente");
  if (!dadosAgenteSec || !dadosAgenteSec.parentNode) return null;

  if (!document.getElementById("arkan-ticket-hud-styles")) {
    const styleEl = document.createElement("style");
    styleEl.id = "arkan-ticket-hud-styles";
    styleEl.textContent = `
      @keyframes arkanChamadoSlideIn {
        0% { opacity: 0; transform: translateY(-6px); }
        100% { opacity: 1; transform: translateY(0); }
      }
      @keyframes arkanChamadoGlow {
        0%, 100% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.22); }
        50% { box-shadow: 0 0 14px 2px rgba(56, 189, 248, 0.14); }
      }
      @keyframes arkanChamadoPulseDot {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.4; transform: scale(0.8); }
      }
      .arkan-chamado-hud-anim {
        animation: arkanChamadoGlow 2.6s ease-in-out infinite;
      }
      .arkan-chamado-slide-once {
        animation: arkanChamadoSlideIn 0.24s ease-out;
      }
      .arkan-chamado-dot {
        display: inline-block;
        width: 9px;
        height: 9px;
        border-radius: 50%;
        background: #38bdf8;
        margin-right: 7px;
        animation: arkanChamadoPulseDot 1.2s ease-in-out infinite;
      }
    `;
    document.head.appendChild(styleEl);
  }

  let box = document.getElementById("top-ticket-hud-box");
  if (!box) {
    box = document.createElement("div");
    box.id = "top-ticket-hud-box";
    box.className = "arkan-chamado-hud-anim";
    box.hidden = true;
    box.setAttribute("role", "status");
    box.setAttribute("aria-live", "polite");
    box.style.cssText = [
      "margin: 0 0 12px",
      "padding: 12px 14px",
      "border-radius: 10px",
      "border: 1px solid rgba(56, 189, 248, 0.55)",
      "background: linear-gradient(120deg, rgba(14, 27, 44, 0.97), rgba(24, 44, 68, 0.97))",
      "color: #f0f9ff",
      "font-size: 13px"
    ].join(";");

    const topRow = document.createElement("div");
    topRow.id = "top-ticket-hud-timer-row";
    topRow.hidden = true;
    topRow.style.cssText = "display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;";

    const titleWrap = document.createElement("div");
    const dot = document.createElement("span");
    dot.className = "arkan-chamado-dot";
    const strong = document.createElement("strong");
    strong.id = "top-ticket-hud-title";
    titleWrap.appendChild(dot);
    titleWrap.appendChild(strong);

    const clockWrap = document.createElement("div");
    clockWrap.id = "top-ticket-hud-clock";
    clockWrap.style.cssText = "font-family: monospace; font-size: 12.5px; color: #bae6fd;";

    topRow.appendChild(titleWrap);
    topRow.appendChild(clockWrap);

    const msgBox = document.createElement("div");
    msgBox.id = "top-ticket-hud-notice";
    msgBox.hidden = true;

    box.appendChild(topRow);
    box.appendChild(msgBox);
  }

  if (box.nextElementSibling !== dadosAgenteSec) {
    dadosAgenteSec.parentNode.insertBefore(box, dadosAgenteSec);
  }

  return box;
}

function renderTopTicketHud() {
  const box = ensureTopTicketHudElement();
  if (!box) return;

  const topRow = document.getElementById("top-ticket-hud-timer-row");
  const titleEl = document.getElementById("top-ticket-hud-title");
  const clockEl = document.getElementById("top-ticket-hud-clock");
  const msgBox = document.getElementById("top-ticket-hud-notice");
  if (!topRow || !titleEl || !clockEl || !msgBox) return;

  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);
  if (!hasSession) {
    box.hidden = true;
    lastRenderedHudSignature = "";
    lastRenderedNoticeSignature = "";
    return;
  }

  if (state.ticketAutoNotice && state.ticketAutoNotice.expiresAt && Date.now() >= state.ticketAutoNotice.expiresAt) {
    state.ticketAutoNotice = null;
  }

  const tickets = Array.isArray(state.supportTickets) ? state.supportTickets : [];
  const activeTicket = tickets.find((t) => normalizeTicketStatus(t?.status) !== "done") || null;
  const notice = state.ticketAutoNotice;

  if (!activeTicket && !notice) {
    box.hidden = true;
    topRow.hidden = true;
    msgBox.hidden = true;
    lastRenderedHudSignature = "";
    lastRenderedNoticeSignature = "";
    return;
  }

  const wasHidden = box.hidden;
  box.hidden = false;

  if (activeTicket) {
    const { waitMs, runMs, status } = computeTicketLiveDurationsMs(activeTicket, Date.now());
    const statusLabel = formatTicketStatusLabel(status);
    const titleText = `Chamado [${statusLabel}]: ${activeTicket.subject}`;
    const clockText = `⏳ Em espera: ${formatDurationClock(waitMs)} | ⚙️ Executando: ${formatDurationClock(runMs)}`;

    topRow.hidden = false;
    if (titleEl.textContent !== titleText) titleEl.textContent = titleText;
    if (clockEl.textContent !== clockText) clockEl.textContent = clockText;
  } else {
    topRow.hidden = true;
  }

  if (notice && notice.text) {
    const minsLeft = notice.status === "done" && notice.expiresAt
      ? Math.max(1, Math.ceil((notice.expiresAt - Date.now()) / 60000))
      : 0;
    const noticeText = notice.status === "done" && notice.expiresAt
      ? `${notice.text} (some em ~${minsLeft} min)`
      : notice.text;

    const noticeSignature = `${notice.status}|${notice.text}`;
    const statusChanged = noticeSignature !== lastRenderedNoticeSignature;

    msgBox.hidden = false;
    if (statusChanged) {
      applyNoticeBoxStyle(msgBox, notice.status);
      msgBox.classList.remove("arkan-chamado-slide-once");
      void msgBox.offsetWidth;
      msgBox.classList.add("arkan-chamado-slide-once");
      lastRenderedNoticeSignature = noticeSignature;
    }

    if (msgBox.textContent !== noticeText) {
      msgBox.textContent = noticeText;
    }
  } else {
    msgBox.hidden = true;
    msgBox.textContent = "";
    lastRenderedNoticeSignature = "";
  }

  const nextHudSignature = `${activeTicket ? activeTicket.id : "none"}|${notice ? notice.status : "none"}`;
  if (wasHidden && nextHudSignature !== lastRenderedHudSignature) {
    box.classList.remove("arkan-chamado-hud-anim");
    void box.offsetWidth;
    box.classList.add("arkan-chamado-hud-anim");
  }
  lastRenderedHudSignature = nextHudSignature;
}

function startTicketLiveClock() {
  if (state.ticketClockTimer) return;
  state.ticketClockTimer = setInterval(() => {
    if (document.visibilityState === "hidden") return;

    const hasActiveTicket = Array.isArray(state.supportTickets) &&
      state.supportTickets.some((t) => normalizeTicketStatus(t?.status) !== "done");
    if (hasActiveTicket || state.ticketAutoNotice) {
      renderTopTicketHud();
    }

    const supportModal = document.getElementById("suporte-modal");
    if (supportModal && !supportModal.hidden && Array.isArray(state.supportTickets) && state.supportTickets.length > 0) {
      renderUserSupportTickets();
    }

    const adminSupportSec = document.getElementById("admin-support-inbox-section");
    if (
      isCurrentUserAdmin() &&
      adminSupportSec &&
      !adminSupportSec.hidden &&
      Array.isArray(state.adminInboxTickets) &&
      state.adminInboxTickets.some((t) => normalizeTicketStatus(t?.status) !== "done")
    ) {
      renderAdminSupportInbox(state.adminInboxTickets);
    }
  }, 1000);
}

async function notifyTicketOpenedNtfy(ticket = {}) {
  const topic = encodeURIComponent(NTFY_CHAMADOS_TOPIC);
  const endpoint = `https://ntfy.sh/${topic}`;
  const author = sanitizeSingleLine(
    ticket.authorName || ticket.email || ticket.uid || state.user?.email || state.user?.uid || "Jogador",
    120
  );
  const subject = sanitizeSingleLine(ticket.subject || "Novo chamado de suporte", 120);
  const details = sanitizeText(ticket.message || ticket.description || "", 1500).trim();
  const bodyText = `Autor: ${author}\nAssunto: ${subject}${details ? `\nMensagem: ${details}` : ""}`;

  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Title": `Novo Chamado: ${subject}`.slice(0, 120),
        "Priority": "high",
        "Tags": "ticket,arkan"
      },
      body: bodyText
    });
    if (!res.ok) {
      recordTechnicalError("Notificação ntfy.sh", {
        code: `http-${res.status}`,
        message: `Resposta HTTP ${res.status} ao enviar notificação para ${NTFY_CHAMADOS_TOPIC}.`
      });
      return false;
    }
    return true;
  } catch (err) {
    recordTechnicalError("Notificação ntfy.sh", err, `Tópico: ${NTFY_CHAMADOS_TOPIC}`);
    return false;
  }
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
  renderTopTicketHud();
  const container = document.getElementById("suporte-meus-chamados");
  if (!container) return;

  container.innerHTML = "";
  const currentUid = state.user?.uid || "offline";
  const myTickets = (state.supportTickets || []).filter(
    (t) => !t.uid || t.uid === currentUid || t.mode === "offline"
  );

  if (!myTickets.length) {
    const p = document.createElement("p");
    p.className = "texto-nen";
    p.textContent = "Nenhum chamado aberto ainda.";
    container.appendChild(p);
    return;
  }

  const nowMs = Date.now();
  myTickets.forEach((t) => {
    const status = normalizeTicketStatus(t.status);
    const { waitMs, runMs } = computeTicketLiveDurationsMs(t, nowMs);

    const row = document.createElement("div");
    row.className = "guilda-loja-item";

    const info = document.createElement("div");
    const badge = document.createElement("span");
    const isDone = status === "done";
    badge.className = `chamado-status-badge ${isDone ? "chamado-status-done" : "chamado-status-open"}`;
    badge.textContent = formatTicketStatusLabel(status);

    const title = document.createElement("strong");
    title.textContent = t.subject || "Suporte";

    const br = document.createElement("br");
    const msg = document.createElement("span");
    msg.textContent = t.message || "";

    const br2 = document.createElement("br");
    const timerInfo = document.createElement("small");
    timerInfo.style.color = "#9ec5e8";
    timerInfo.textContent = `⏳ Espera: ${formatDurationClock(waitMs)} · ⚙️ Executando: ${formatDurationClock(runMs)}`;

    info.appendChild(badge);
    info.appendChild(title);
    info.appendChild(br);
    info.appendChild(msg);
    info.appendChild(br2);
    info.appendChild(timerInfo);
    row.appendChild(info);
    container.appendChild(row);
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
    `Guia/Sessão: ${state.sessionId}`,
    `Modo: ${modeLabel}`,
    `UID: ${uidLabel}`,
    `Agente: ${agentName} | Nen: ${nenLabel} | Seção: ${state.activeSectionId}`,
    `Mensagem: ${message || "(sem descrição preenchida)"}${lastErrors}`
  ].join("\n");
}

function persistSupportTicketsLocal() {
  try {
    sessionStorage.setItem(
      getSessionScopedKey(STORAGE_KEYS.SUPPORT_TICKETS),
      JSON.stringify(state.supportTickets.slice(0, 15))
    );
  } catch {
    // Ignora falha de storage
  }
}

function loadSupportTicketsLocal() {
  try {
    const raw = sessionStorage.getItem(getSessionScopedKey(STORAGE_KEYS.SUPPORT_TICKETS));
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      state.supportTickets = parsed.slice(0, 15).map((item, idx) => ({
        id: sanitizeSingleLine(String(item?.id || `sup-local-${idx}`), 64),
        subject: sanitizeSingleLine(String(item?.subject || "Geral"), 80) || "Geral",
        message: sanitizeText(String(item?.message || ""), 1500).trim(),
        mode: sanitizeSingleLine(String(item?.mode || "online"), 20),
        uid: sanitizeSingleLine(String(item?.uid || "offline"), 128),
        status: normalizeTicketStatus(item?.status),
        createdAt: sanitizeSingleLine(String(item?.createdAt || ""), 40),
        waitingSince: Number(item?.waitingSince) || 0,
        runningSince: Number(item?.runningSince) || 0,
        accumulatedRunMs: Math.max(0, Number(item?.accumulatedRunMs) || 0),
        completedAt: sanitizeSingleLine(String(item?.completedAt || ""), 40)
      }));
    }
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

  const genAtStart = state.sessionGen;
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
      status: "waiting",
      createdAt: isoNow,
      waitingSince: nowMs,
      runningSince: 0,
      accumulatedRunMs: 0,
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

    notifyTicketOpenedNtfy({
      ...ticket,
      authorName: sanitizeSingleLine(document.getElementById("nome")?.value || "", 60),
      email: state.user?.email || ""
    });

    if (state.user && !state.offlineMode && state.firebaseReady && state.db && state.firebaseModules) {
      try {
        await patchDocumentFieldsSafe(state.user.uid, (nextFields) => {
          nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(state.supportTickets.slice(0, 10));
        });

        if (genAtStart !== state.sessionGen) return;

        if (isCurrentUserAdmin()) {
          await refreshAdminSupportInbox();
        }
      } catch (err) {
        if (genAtStart !== state.sessionGen) return;
        const errMsg = recordTechnicalError("Suporte Firestore", err);
        setSupportStatus(`Salvo localmente, mas falhou na nuvem: ${errMsg}`, "warning");
        return;
      }
    }

    if (genAtStart !== state.sessionGen) return;

    const msgEl = document.getElementById("suporte-mensagem");
    if (msgEl) msgEl.value = "";
    setSupportStatus("Chamado aberto e notificação enviada! Acompanhe o timer no topo da ficha.", "success");
    setStatusBanner("Novo chamado aberto e notificação enviada ao canal.", "success");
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
  if (!state.user || !state.user.uid || state.offlineMode) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules) return;
  if (document.visibilityState === "hidden") return;

  const presenceStr = buildPresencePayload();
  if (!presenceStr) return;

  const genAtStart = state.sessionGen;
  const uidAtStart = state.user.uid;

  try {
    await patchDocumentFieldsSafe(uidAtStart, (nextFields) => {
      if (genAtStart !== state.sessionGen) return;
      nextFields[PRESENCE_FIELD_KEY] = presenceStr;
    });
  } catch {
    // Heartbeat silencioso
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

  const fragment = document.createDocumentFragment();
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
    fragment.appendChild(tr);
  });
  tbody.appendChild(fragment);
}

async function refreshAdminOnlineUsersTable() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) return;
  const genAtStart = state.sessionGen;
  const summaryEl = document.getElementById("admin-online-resumo");
  if (summaryEl) summaryEl.textContent = "Consultando usuários online...";

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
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
        const createdMs = Date.parse(createdAt) || Date.now();
        return {
          id: sanitizeSingleLine(String(item.id || `sup-${fallbackUid}-${idx}`), 64),
          subject: sanitizeSingleLine(String(item.subject || "Geral"), 80) || "Geral",
          message: sanitizeText(String(item.message || ""), 1500).trim(),
          uid: sanitizeTargetUid(String(item.uid || fallbackUid)) || fallbackUid || "N/A",
          ownerDocUid: sanitizeTargetUid(fallbackUid) || sanitizeTargetUid(String(item.uid || "")),
          mode: sanitizeSingleLine(String(item.mode || "online"), 20),
          status: normalizeTicketStatus(item.status),
          createdAt,
          waitingSince: Number(item.waitingSince) || createdMs,
          runningSince: Number(item.runningSince) || 0,
          accumulatedRunMs: Math.max(0, Number(item.accumulatedRunMs) || 0),
          completedAt: sanitizeSingleLine(String(item.completedAt || ""), 40)
        };
      })
      .filter((t) => Boolean(t.message));
  } catch {
    return [];
  }
}

async function handleAdminSetTicketStatus(ticket, nextStatus) {
  if (!isCurrentUserAdmin() || !ticket) return;
  const targetDocUid = sanitizeTargetUid(ticket.ownerDocUid || ticket.uid);
  const normalizedNext = normalizeTicketStatus(nextStatus);
  const nowMs = Date.now();
  const genAtStart = state.sessionGen;

  if (!targetDocUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Não foi possível localizar o documento deste chamado no Firestore.", "warning");
    return;
  }

  try {
    let transitionedItem = null;
    await patchDocumentFieldsSafe(targetDocUid, (nextFields) => {
      const currentList = parseSupportTicketsFromFields(nextFields, targetDocUid);
      const updatedList = currentList.map((item) => {
        const sameId = ticket.id && item.id === ticket.id;
        const sameFallback =
          !ticket.id &&
          item.createdAt === ticket.createdAt &&
          item.message === ticket.message;
        if (sameId || sameFallback) {
          transitionedItem = buildTransitionedTicketRecord(item, normalizedNext, nowMs);
          return transitionedItem;
        }
        return item;
      });

      if (updatedList.length > 0) {
        nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(updatedList.slice(0, 10));
      } else {
        delete nextFields[SUPPORT_FIELD_KEY];
      }
    });

    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

    if (targetDocUid === state.user?.uid && transitionedItem) {
      state.supportTickets = state.supportTickets.map((item) =>
        item.id === ticket.id ? transitionedItem : item
      );
      persistSupportTicketsLocal();
      applyTicketStatusAutoMessage(transitionedItem);
      renderUserSupportTickets();
    }

    appendAdminLog(
      `Chamado alterado para "${formatTicketStatusLabel(normalizedNext)}" (UID ${targetDocUid})`
    );
    setStatusBanner(
      `Chamado atualizado para "${formatTicketStatusLabel(normalizedNext)}".`,
      "success"
    );
    await refreshAdminSupportInbox();
  } catch (err) {
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Atualizar Status Chamado", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminDeleteSupportTicket(ticket) {
  if (!isCurrentUserAdmin() || !ticket) return;
  const targetDocUid = sanitizeTargetUid(ticket.ownerDocUid || ticket.uid);
  const genAtStart = state.sessionGen;

  if (!targetDocUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Não foi possível localizar o documento deste chamado no Firestore.", "warning");
    return;
  }

  try {
    await patchDocumentFieldsSafe(targetDocUid, (nextFields) => {
      const currentList = parseSupportTicketsFromFields(nextFields, targetDocUid);
      const filteredList = currentList.filter((item) => {
        if (ticket.id) return item.id !== ticket.id;
        return !(item.createdAt === ticket.createdAt && item.message === ticket.message);
      });

      if (filteredList.length > 0) {
        nextFields[SUPPORT_FIELD_KEY] = JSON.stringify(filteredList.slice(0, 10));
      } else {
        delete nextFields[SUPPORT_FIELD_KEY];
      }
    });

    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

    if (targetDocUid === state.user?.uid) {
      state.supportTickets = state.supportTickets.filter((item) => item.id !== ticket.id);
      persistSupportTicketsLocal();
      renderUserSupportTickets();
    }

    appendAdminLog(`Chamado de suporte excluído (UID ${targetDocUid})`);
    setStatusBanner("Chamado de suporte excluído com sucesso.", "success");
    await refreshAdminSupportInbox();
  } catch (err) {
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Excluir Chamado Suporte", err);
    setStatusBanner(msg, "error");
  }
}

function ensureAdminSupportInboxElement() {
  const section = document.getElementById("admin-support-inbox-section");
  if (!section) return;

  if (document.getElementById("admin-support-resumo") && document.getElementById("admin-support-lista")) {
    return;
  }

  section.innerHTML = "";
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
}

function renderAdminSupportInbox(tickets) {
  ensureAdminSupportInboxElement();
  const section = document.getElementById("admin-support-inbox-section");
  const summary = document.getElementById("admin-support-resumo");
  const listBox = document.getElementById("admin-support-lista");
  if (!section || !summary || !listBox) return;

  const show = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  section.hidden = !show;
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
  const openCount = tickets.filter((t) => normalizeTicketStatus(t.status) !== "done").length;
  const doneCount = tickets.length - openCount;
  summary.textContent = `${tickets.length} chamado(s) · ${openCount} ativo(s) · ${doneCount} concluído(s).`;

  const fragment = document.createDocumentFragment();
  tickets.forEach((t) => {
    const status = normalizeTicketStatus(t.status);
    const isDone = status === "done";
    const { waitMs, runMs } = computeTicketLiveDurationsMs(t, nowMs);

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
    statusBadge.textContent = formatTicketStatusLabel(status).toUpperCase();
    statusBadge.style.cssText = isDone
      ? "display: inline-block; margin-right: 6px; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; background: #143d32; color: #8ef5cf; border: 1px solid #2e8b70;"
      : status === "running"
        ? "display: inline-block; margin-right: 6px; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; background: #0c4a6e; color: #7dd3fc; border: 1px solid #38bdf8;"
        : "display: inline-block; margin-right: 6px; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; background: #3d2f12; color: #ffe082; border: 1px solid #b5892a;";

    const strongTitle = document.createElement("strong");
    strongTitle.textContent = `[${t.subject}] UID: ${t.uid}${dateLabel ? ` · ${dateLabel}` : ""}`;
    strongTitle.style.cssText = "color: #ffffff; font-size: 13px;";

    const br = document.createElement("br");
    const msgSpan = document.createElement("span");
    msgSpan.textContent = t.message;
    msgSpan.style.cssText = isDone
      ? "color: #9fb0be; text-decoration: line-through; word-break: break-word;"
      : "color: #d8e2eb; word-break: break-word;";

    const br2 = document.createElement("br");
    const timerSpan = document.createElement("small");
    timerSpan.style.cssText = "font-family: monospace; color: #9ec5e8;";
    timerSpan.textContent = `⏳ Espera: ${formatDurationClock(waitMs)} · ⚙️ Executando: ${formatDurationClock(runMs)}`;

    info.appendChild(statusBadge);
    info.appendChild(strongTitle);
    info.appendChild(br);
    info.appendChild(msgSpan);
    info.appendChild(br2);
    info.appendChild(timerSpan);

    const actions = document.createElement("div");
    actions.className = "auth-acoes";
    actions.style.cssText = "margin-top: 8px; display: flex; flex-wrap: wrap; gap: 6px;";

    const waitBtn = document.createElement("button");
    waitBtn.type = "button";
    waitBtn.className = "btn-arkan btn-mini";
    waitBtn.textContent = "Em espera";
    waitBtn.disabled = status === "waiting";
    waitBtn.style.cssText = "background: #7c4d0e; color: #fff3c4; border: 1px solid #d69e2e; font-weight: 700;";
    waitBtn.addEventListener("click", () => handleAdminSetTicketStatus(t, "waiting"));
    actions.appendChild(waitBtn);

    const runBtn = document.createElement("button");
    runBtn.type = "button";
    runBtn.className = "btn-arkan btn-mini";
    runBtn.textContent = "Executando o chamado";
    runBtn.disabled = status === "running";
    runBtn.style.cssText = "background: #0c4a6e; color: #e0f2fe; border: 1px solid #38bdf8; font-weight: 700;";
    runBtn.addEventListener("click", () => handleAdminSetTicketStatus(t, "running"));
    actions.appendChild(runBtn);

    const doneBtn = document.createElement("button");
    doneBtn.type = "button";
    doneBtn.className = "btn-arkan btn-mini";
    doneBtn.textContent = isDone ? "Reabrir" : "Concluído";
    doneBtn.style.cssText = isDone
      ? "background: #274c77; color: #ffffff; border: 1px solid #4c7fb8; font-weight: 700;"
      : "background: #1b6b52; color: #ffffff; border: 1px solid #35a884; font-weight: 700;";
    doneBtn.addEventListener("click", () =>
      handleAdminSetTicketStatus(t, isDone ? "waiting" : "done")
    );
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
    fragment.appendChild(row);
  });
  listBox.appendChild(fragment);
}

async function refreshAdminSupportInbox() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) return;
  const genAtStart = state.sessionGen;
  const summary = document.getElementById("admin-support-resumo");
  if (summary) summary.textContent = "Buscando chamados de suporte...";

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Buscar Chamados (Admin)", err);
    if (summary) {
      summary.textContent = msg;
    }
  }
}

function updateAdminOnlineSectionVisibility() {
  const section = document.getElementById("admin-online-section");
  ensureAdminSupportInboxElement();
  const supportSec = document.getElementById("admin-support-inbox-section");

  const show = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  if (section) {
    section.hidden = !show;
    section.style.display = show ? "" : "none";
  }
  if (supportSec) {
    supportSec.hidden = !show;
    supportSec.style.display = show ? "" : "none";
  }

  if (show) {
    refreshAdminOnlineUsersTable();
    refreshAdminSupportInbox();
  }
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
    // Ignora caso o storage esteja bloqueado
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
  let banner = document.getElementById("site-release-notes-banner");
  if (!banner) {
    const appFicha = document.getElementById("app-ficha");
    const mainEl = document.querySelector("main.container");
    const anchorParent = mainEl && mainEl.parentNode ? mainEl.parentNode : appFicha;
    if (!anchorParent) return null;

    banner = document.createElement("aside");
    banner.id = "site-release-notes-banner";
    banner.className = "site-release-notes-banner";
    banner.hidden = true;
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-label", "Nota de atualizações do site");

    if (mainEl && mainEl.parentNode === anchorParent) {
      anchorParent.insertBefore(banner, mainEl);
    } else {
      anchorParent.appendChild(banner);
    }
  }

  if (!document.getElementById("site-release-notes-lista")) {
    banner.innerHTML = "";

    const topRow = document.createElement("div");
    topRow.className = "site-release-notes-top";

    const titleEl = document.createElement("strong");
    titleEl.id = "site-release-notes-title";
    titleEl.className = "site-release-notes-titulo";

    const metaEl = document.createElement("span");
    metaEl.id = "site-release-notes-date";
    metaEl.className = "site-release-notes-meta";

    topRow.appendChild(titleEl);
    topRow.appendChild(metaEl);

    const ul = document.createElement("ul");
    ul.id = "site-release-notes-lista";
    ul.className = "site-release-notes-lista";

    const actionsRow = document.createElement("div");
    actionsRow.className = "site-release-notes-acoes";

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "btn-arkan btn-azul btn-mini";
    dismissBtn.textContent = "Dispensar aviso";
    dismissBtn.addEventListener("click", dismissCurrentReleaseNote);

    actionsRow.appendChild(dismissBtn);

    banner.appendChild(topRow);
    banner.appendChild(ul);
    banner.appendChild(actionsRow);
  }

  return banner;
}

function renderSiteReleaseNotesBanner() {
  const banner = ensureSiteReleaseNotesBannerElement();
  if (!banner) return;

  const titleEl = document.getElementById("site-release-notes-title");
  const dateEl = document.getElementById("site-release-notes-date");
  const listEl = document.getElementById("site-release-notes-lista");
  if (!listEl) return;

  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);
  if (!hasSession || isCurrentReleaseNoteDismissed()) {
    banner.hidden = true;
    lastRenderedReleaseNoteSignature = "";
    return;
  }

  const items = Array.isArray(SITE_RELEASE_NOTE.items) ? SITE_RELEASE_NOTE.items : [];
  const signature = `${SITE_RELEASE_NOTE.version}|${SITE_RELEASE_NOTE.title || ""}|${SITE_RELEASE_NOTE.subtitle || ""}|${items.join("||")}`;

  if (signature !== lastRenderedReleaseNoteSignature) {
    if (titleEl) renderSafeText(titleEl, SITE_RELEASE_NOTE.title || "Novidades da Atualização", 120);
    if (dateEl) renderSafeText(dateEl, SITE_RELEASE_NOTE.subtitle || "", 80);

    listEl.innerHTML = "";
    const fragment = document.createDocumentFragment();
    items.forEach((txt) => {
      const li = document.createElement("li");
      renderSafeText(li, txt, 240);
      fragment.appendChild(li);
    });
    listEl.appendChild(fragment);
    lastRenderedReleaseNoteSignature = signature;
  }

  banner.hidden = false;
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

  const fragment = document.createDocumentFragment();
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
    fragment.appendChild(card);
  });
  container.appendChild(fragment);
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

  const genAtStart = state.sessionGen;
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      if (genAtStart !== state.sessionGen) return;
      const parsed = JSON.parse(String(reader.result || ""));
      if (!parsed || typeof parsed !== "object" || !parsed.fields || typeof parsed.fields !== "object") {
        setStatusBanner("Arquivo JSON inválido: estrutura de ficha não reconhecida.", "error");
        return;
      }

      const safeFields = createSafeRecord();
      Object.keys(parsed.fields).slice(0, 1500).forEach((k) => {
        if (!Object.prototype.hasOwnProperty.call(parsed.fields, k)) return;
        if (
          !isValidFieldKey(k) ||
          k === ADMIN_NOTICE_FIELD_KEY ||
          k === MULTI_SLOTS_FIELD_KEY ||
          k === PRESENCE_FIELD_KEY ||
          k === SUPPORT_FIELD_KEY
        ) {
          return;
        }
        const v = parsed.fields[k];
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
  const fragment = document.createDocumentFragment();
  GUILD_SHOP_CATALOG.forEach((item) => {
    const row = document.createElement("div");
    row.className = "guilda-loja-item";

    const info = document.createElement("div");
    const nameEl = document.createElement("strong");
    nameEl.textContent = item.name;
    const midText = document.createTextNode(` · Cat. ${item.category} · Espaço ${item.space} · `);
    const priceEl = document.createElement("strong");
    priceEl.textContent = `${item.price} moedas`;
    const br = document.createElement("br");
    const descEl = document.createElement("small");
    descEl.textContent = item.desc;

    info.appendChild(nameEl);
    info.appendChild(midText);
    info.appendChild(priceEl);
    info.appendChild(br);
    info.appendChild(descEl);

    const buyBtn = document.createElement("button");
    buyBtn.type = "button";
    buyBtn.className = "btn-arkan btn-azul btn-mini";
    buyBtn.textContent = `Comprar (${item.price})`;
    buyBtn.addEventListener("click", () => handleBuyGuildShopItem(item));

    row.appendChild(info);
    row.appendChild(buyBtn);
    fragment.appendChild(row);
  });
  listEl.appendChild(fragment);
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
  if (!cleanUid || !state.user || state.offlineMode || !state.firebaseReady || !state.db || !state.firebaseModules) {
    stopNoticeRealtimeListener();
    return;
  }

  if (state.listenedNoticeUid === cleanUid && typeof state.noticeUnsubscribe === "function") {
    return;
  }

  stopNoticeRealtimeListener();

  const { doc, onSnapshot } = state.firebaseModules.firestoreMod;
  if (typeof onSnapshot !== "function") return;

  const genAtStart = state.sessionGen;
  const docRef = doc(state.db, FIRESTORE_COLLECTION, cleanUid);
  state.listenedNoticeUid = cleanUid;

  state.noticeUnsubscribe = onSnapshot(
    docRef,
    (snap) => {
      if (genAtStart !== state.sessionGen || !state.user || state.offlineMode) return;
      const fields = snap.exists() ? snap.data()?.fields : null;

      const nextNotice = parseActiveNoticeFromFields(fields);
      const changed = !isSameNoticeState(state.activeNotice, nextNotice);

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

      if (cleanUid === state.user.uid) {
        const syncedTickets = parseSupportTicketsFromFields(fields, cleanUid);
        const prevById = new Map((state.supportTickets || []).map((item) => [item.id, item]));
        syncedTickets.forEach((nextT) => {
          const prevT = prevById.get(nextT.id);
          if (prevT && normalizeTicketStatus(prevT.status) !== normalizeTicketStatus(nextT.status)) {
            applyTicketStatusAutoMessage(nextT);
          }
        });
        state.supportTickets = syncedTickets;
        persistSupportTicketsLocal();
        renderUserSupportTickets();
      }
    },
    (err) => {
      if (genAtStart !== state.sessionGen) return;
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
  ensurePlayerNoticeBannerElement();
  const banner = document.getElementById("player-admin-notice-banner");
  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);

  if (!hasSession || state.offlineMode || !state.activeNotice || Date.now() >= (state.activeNotice.expiresAt || 0)) {
    if (banner) banner.hidden = true;
    return;
  }

  const isUrgent = state.activeNotice.priority === "urgent";
  banner.style.border = isUrgent
    ? "1px solid rgba(255, 99, 99, 0.85)"
    : "1px solid rgba(255, 217, 102, 0.55)";
  banner.style.background = isUrgent
    ? "rgba(62, 22, 28, 0.96)"
    : "rgba(34, 42, 54, 0.96)";

  const expDate = new Date(state.activeNotice.expiresAt);
  const expFormatted = expDate.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit"
  });

  banner.innerHTML = "";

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
  banner.appendChild(header);
  banner.appendChild(body);
  banner.hidden = false;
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
    const key = getSessionScopedKey(STORAGE_KEYS.ADMIN_TARGET_UID);
    if (uid) {
      sessionStorage.setItem(key, uid);
    } else {
      sessionStorage.removeItem(key);
    }
  } catch {
    // Ignora falha
  }
}

function loadAdminTargetUidFromStorage() {
  try {
    const raw = sessionStorage.getItem(getSessionScopedKey(STORAGE_KEYS.ADMIN_TARGET_UID)) || "";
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
    sessionStorage.setItem(getSessionScopedKey(STORAGE_KEYS.ADMIN_RECENT_UIDS), JSON.stringify(next));
  } catch {
    // Ignora falha
  }
  if (state.adminActiveCommand === "/uid" || state.adminActiveCommand === "/minha") {
    renderAdminCommandFunctionsBelow();
  }
}

function loadRecentAdminUidsFromStorage() {
  try {
    const raw = sessionStorage.getItem(getSessionScopedKey(STORAGE_KEYS.ADMIN_RECENT_UIDS));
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
  const bar = document.getElementById("admin-uid-bar");
  if (!bar) return;
  if (document.getElementById("admin-prompt-form")) return;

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
    Object.keys(parsed.fields).slice(0, 1500).forEach((k) => {
      if (!Object.prototype.hasOwnProperty.call(parsed.fields, k)) return;
      if (!isValidFieldKey(k)) return;
      const v = parsed.fields[k];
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

  state.adminDraftUid = uid;
  state.adminTargetUid = uid;
  saveAdminTargetUidToStorage(uid);
  recordRecentAdminUid(uid);
  state.lastSavedSnapshot = "";
  updateAdminBarUI();
  startNoticeRealtimeListener(uid);
  appendAdminLog(`Ficha carregada do UID ${uid}`);
  setStatusBanner(`Carregando ficha do UID ${uid}...`, "info");
  await loadFromFirestore(uid, uid !== state.user.uid);
  renderAdminCommandFunctionsBelow();
}

async function handleAdminReturnToOwnSheet(event) {
  if (event && event.isTrusted === false) return;
  if (!state.user || !state.user.uid) return;

  state.adminTargetUid = "";
  state.adminDraftUid = "";
  saveAdminTargetUidToStorage("");
  state.lastSavedSnapshot = "";
  updateAdminBarUI();
  startNoticeRealtimeListener(state.user.uid);
  appendAdminLog("Retornou para a própria ficha do Admin");
  setStatusBanner("Voltando para a sua própria ficha...", "info");
  await loadFromFirestore(state.user.uid, false);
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

  const genAtStart = state.sessionGen;
  state.adminDraftUid = targetUid;
  state.adminTargetUid = targetUid;
  saveAdminTargetUidToStorage(targetUid);
  recordRecentAdminUid(targetUid);
  updateAdminBarUI();
  startNoticeRealtimeListener(targetUid);

  try {
    const nextFields = await writeNoticeToSingleUid(targetUid, encodedPayload);
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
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

  const genAtStart = state.sessionGen;
  const { collection, getDocs } = state.firebaseModules.firestoreMod;

  try {
    const uidSet = new Set();
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Enviar Recado Global", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminClearNoticeFromAll() {
  if (!isCurrentUserAdmin() || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Apenas o admin conectado ao Firebase pode remover recados de todos.", "error");
    return;
  }

  const genAtStart = state.sessionGen;
  const { collection, getDocs } = state.firebaseModules.firestoreMod;

  try {
    const uidSet = new Set();
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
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

  const genAtStart = state.sessionGen;
  try {
    await patchDocumentFieldsSafe(targetUid, null, [ADMIN_NOTICE_FIELD_KEY]);
    if (genAtStart !== state.sessionGen || !isCurrentUserAdmin()) return;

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
    if (genAtStart !== state.sessionGen) return;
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
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

  const inputId = Object.prototype.hasOwnProperty.call(ATTR_LABEL_TO_INPUT_ID, normalized)
    ? ATTR_LABEL_TO_INPUT_ID[normalized]
    : "";
  if (!inputId) return 0;

  const attrEl = document.getElementById(inputId);
  if (!attrEl) return 0;

  const val = Number(String(attrEl.value ?? "0").replace(",", "."));
  return Number.isFinite(val) ? Math.trunc(val) : 0;
}

function getSkillGradeBonus(selectEl) {
  if (!selectEl) return 0;
  const raw = sanitizeSingleLine(
    selectEl.value || (selectEl.options && selectEl.options[selectEl.selectedIndex]?.textContent) || "",
    24
  )
    .normalize("NFD")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

  return Object.prototype.hasOwnProperty.call(SKILL_GRADE_BONUS, raw)
    ? SKILL_GRADE_BONUS[raw]
    : 0;
}

function recalculateSkillsTable() {
  recalculateAutoStatusValues();
  const isOverloaded = evaluateOverloadState();

  const table = document.getElementById("tabela-pericias");
  if (!table) return;

  const rows = table.querySelectorAll("tbody tr");
  rows.forEach((row) => {
    const nameCell = row.querySelector(".pericia-nome");
    const attrCell = row.querySelector(".attr-tag");
    const gradeSelect = row.querySelector("select");
    const numberInputs = Array.from(row.querySelectorAll('input[type="number"]'));
    if (!numberInputs.length) return;

    const totalInput = row.querySelector("input.total-cell") || numberInputs[numberInputs.length - 1];
    const bonusInputs = numberInputs.filter((inp) => inp !== totalInput);

    let extrasSum = getSkillGradeBonus(gradeSelect);
    for (let i = 0; i < bonusInputs.length; i += 1) {
      const n = Number(String(bonusInputs[i].value ?? "0").replace(",", "."));
      if (Number.isFinite(n)) {
        extrasSum += Math.trunc(n);
      }
    }

    const hasCargoPenaltyTag = Boolean(nameCell && (nameCell.textContent || "").includes("*"));
    const overloadPenalty = isOverloaded && hasCargoPenaltyTag ? OVERLOAD_SKILL_PENALTY : 0;

    const attrBonus = getSkillAttributeBonus(attrCell ? attrCell.textContent : "");
    const total = attrBonus + extrasSum + overloadPenalty;

    if (totalInput) {
      totalInput.value = String(total);
    }
  });
}

/* --------------------------------------------------------------------------
   Cores Dinâmicas por Categoria Principal de Afinidade de Nen (Fluido)
   -------------------------------------------------------------------------- */
function normalizeNenCategoryKey(value) {
  if (typeof value !== "string") return "";
  const normalized = value
    .normalize("NFD")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/[\u0300-\u036f]/g, "")
    .trim()
    .toLowerCase();

  return Object.prototype.hasOwnProperty.call(NEN_CATEGORIES_MAP, normalized)
    ? NEN_CATEGORIES_MAP[normalized]
    : "";
}

function highlightNenCategoryRow(categoryKey) {
  const nenSection = document.querySelector(".coluna-nen");
  if (!nenSection) return;

  const rows = nenSection.querySelectorAll(".tabela-nen tbody tr");
  rows.forEach((row) => {
    const firstCellText = row.cells && row.cells[0] ? row.cells[0].textContent || "" : "";
    const rowKey = normalizeNenCategoryKey(firstCellText);
    const isMatch = Boolean(categoryKey) && rowKey === categoryKey;
    row.classList.toggle("nen-linha-ativa", isMatch);
  });
}

function applyNenCategoryTheme(rawValue) {
  const key = normalizeNenCategoryKey(rawValue);
  state.nenCategory = key;

  if (state.themeRafId !== null) {
    window.cancelAnimationFrame(state.themeRafId);
    state.themeRafId = null;
  }

  state.themeRafId = window.requestAnimationFrame(() => {
    state.themeRafId = null;
    if (key) {
      document.documentElement.setAttribute("data-nen-categoria", key);
    } else {
      document.documentElement.removeAttribute("data-nen-categoria");
    }

    highlightNenCategoryRow(key);
    updateNenHexagonDiagram(key);
  });
}

function syncNenCategoryFromSelect() {
  const selectEl = document.getElementById("categoria-principal-nen");
  if (!selectEl) {
    applyNenCategoryTheme("");
    return;
  }
  const selectedText =
    selectEl.options && selectEl.selectedIndex >= 0
      ? selectEl.options[selectEl.selectedIndex].textContent || ""
      : "";
  applyNenCategoryTheme(selectEl.value || selectedText);
}

function setStatusBanner(message, type = "info") {
  const banner = document.getElementById("status-banner");
  if (!banner) return;
  const cleanMessage = sanitizeSingleLine(message, 420);
  const allowedTypes = ["info", "success", "warning", "error"];
  banner.textContent = cleanMessage;
  banner.dataset.statusType = allowedTypes.includes(type) ? type : "info";
  banner.hidden = !cleanMessage;
}

function setEntradaStatus(message) {
  const statusEl = document.getElementById("entrada-status");
  if (!statusEl) return;
  const clean = sanitizeSingleLine(message, 360);
  statusEl.textContent = clean;
  statusEl.hidden = !clean;
}

function hasCookieConsent() {
  if (state.cookieConsentAccepted) return true;
  try {
    const accepted = sessionStorage.getItem(STORAGE_KEYS.COOKIE_CONSENT) === "accepted";
    if (accepted) state.cookieConsentAccepted = true;
    return accepted;
  } catch {
    return false;
  }
}

function setLgpdBannerVisibility(shouldHide) {
  const banner = document.getElementById("lgpd-banner");
  if (!banner) return;
  banner.hidden = Boolean(shouldHide);
  if (shouldHide) {
    banner.style.setProperty("display", "none", "important");
  } else {
    banner.style.removeProperty("display");
  }
}

function aceitarLgpdBanner() {
  state.cookieConsentAccepted = true;
  try {
    sessionStorage.setItem(STORAGE_KEYS.COOKIE_CONSENT, "accepted");
  } catch {
    // Mantém o aceite em memória
  }
  setLgpdBannerVisibility(true);
  if (!state.offlineMode && state.user?.uid) {
    saveLocalData(collectSheetData());
  }
}

window.__aceitarLgpdArkan = aceitarLgpdBanner;

/* --------------------------------------------------------------------------
   Atualização da Seção Ativa no Topo e Alternância de Abas
   -------------------------------------------------------------------------- */
function setActiveSectionIndicator(sectionId) {
  const match = TRACKED_SECTIONS.find((item) => item.id === sectionId) || TRACKED_SECTIONS[0];
  state.activeSectionId = match.id;

  const indicatorEl = document.getElementById("secao-atual-topo");
  if (indicatorEl) {
    indicatorEl.textContent = match.label;
  }

  const allTabSections = document.querySelectorAll(".secao-aba");
  allTabSections.forEach((sec) => {
    sec.hidden = sec.id !== match.id;
  });

  const navLinks = document.querySelectorAll(".abas .aba-btn[data-secao-alvo]");
  navLinks.forEach((link) => {
    const isCurrent = link.dataset.secaoAlvo === match.id;
    link.classList.toggle("aba-btn-ativa", isCurrent);
    link.setAttribute("aria-pressed", isCurrent ? "true" : "false");
    if (isCurrent) {
      link.setAttribute("aria-current", "true");
    } else {
      link.removeAttribute("aria-current");
    }
  });

  renderTopTicketHud();
}

function resolveCurrentSectionByViewport() {
  const visibleSections = TRACKED_SECTIONS.filter((item) => {
    const el = document.getElementById(item.id);
    return el && !el.hidden;
  });
  if (visibleSections.length === 1) {
    return visibleSections[0].id;
  }

  const topoEl = document.querySelector(".topo");
  const topOffset = topoEl ? topoEl.getBoundingClientRect().height : 90;
  const viewportBottom = window.innerHeight;
  const anchorLine = topOffset + Math.min(140, (viewportBottom - topOffset) * 0.25);

  let bestId = (visibleSections[0] || TRACKED_SECTIONS[0]).id;
  let bestScore = -1;

  for (let i = 0; i < visibleSections.length; i += 1) {
    const secInfo = visibleSections[i];
    const secEl = document.getElementById(secInfo.id);
    if (!secEl) continue;

    const rect = secEl.getBoundingClientRect();
    const visibleTop = Math.max(rect.top, topOffset);
    const visibleBottom = Math.min(rect.bottom, viewportBottom);
    const visibleHeight = Math.max(0, visibleBottom - visibleTop);

    const crossesAnchor = rect.top <= anchorLine && rect.bottom > topOffset + 12;
    const score = visibleHeight + (crossesAnchor ? viewportBottom : 0);

    if (score > bestScore) {
      bestScore = score;
      bestId = secInfo.id;
    }
  }

  return bestId;
}

function syncActiveSectionOnScroll() {
  const appFicha = document.getElementById("app-ficha");
  if (!appFicha || appFicha.hidden) return;

  const currentId = resolveCurrentSectionByViewport();
  if (currentId && currentId !== state.activeSectionId) {
    setActiveSectionIndicator(currentId);
  }
}

function scheduleScrollSectionSync() {
  if (state.scrollRafId !== null) return;
  state.scrollRafId = window.requestAnimationFrame(() => {
    state.scrollRafId = null;
    syncActiveSectionOnScroll();
  });
}

/* --------------------------------------------------------------------------
   Controle do Ecrã de Entrada (Login Firebase vs. Offline/Local Temporário)
   -------------------------------------------------------------------------- */
function updateScreenAccess() {
  const entradaScreen = document.getElementById("entrada-screen");
  const appFicha = document.getElementById("app-ficha");
  const hasSession = Boolean(state.user) || Boolean(state.offlineMode);

  if (entradaScreen) {
    entradaScreen.hidden = hasSession;
  }
  if (appFicha) {
    appFicha.hidden = !hasSession;
  }

  renderSiteReleaseNotesBanner();
  updateAdminBarUI();
  renderPlayerNoticeBanner();
  renderUserSupportTickets();
  renderTopTicketHud();

  if (hasSession) {
    setActiveSectionIndicator(state.activeSectionId || "dados-agente");
    syncNenCategoryFromSelect();
    recalculateSkillsTable();
    window.requestAnimationFrame(() => {
      syncActiveSectionOnScroll();
    });
  }
}

function enterOfflineTemporaryMode() {
  state.user = null;
  state.activeSectionId = "dados-agente";
  resetIsolatedSessionState({ keepOffline: true, rotateSessionId: true });
  clearAuthSensitiveInputs();
  setEntradaStatus("");
  updateAuthUI();
  updateScreenAccess();
  setStatusBanner(
    "Sessão offline/local isolada ativa: os dados ficam restritos a esta guia e não persistem ao recarregar.",
    "warning"
  );
  window.scrollTo({ top: 0, behavior: "smooth" });
}

/* --------------------------------------------------------------------------
   Coleta, Limpeza e Aplicação Segura de Dados na Ficha
   -------------------------------------------------------------------------- */
function buildFieldKey(ctrl, index) {
  if (ctrl.id && /^[a-zA-Z0-9_-]{1,64}$/.test(ctrl.id) && !isForbiddenKey(ctrl.id)) {
    return `id:${ctrl.id}`;
  }
  return `idx:${index}`;
}

function computeFieldsSnapshot(fieldsObj) {
  if (!fieldsObj || typeof fieldsObj !== "object") return "";
  const sortedKeys = Object.keys(fieldsObj).sort();
  const ordered = createSafeRecord();
  for (let i = 0; i < sortedKeys.length; i += 1) {
    const k = sortedKeys[i];
    if (!isValidFieldKey(k)) continue;
    ordered[k] = fieldsObj[k];
  }
  return JSON.stringify(ordered);
}

function collectSheetData() {
  const fields = readRawFormControlsMap();

  if (state.user && !state.offlineMode) {
    const activeId = state.accountSlots.activeSlotId || "slot-1";
    const slotFields = createSafeRecord();
    Object.entries(fields).forEach(([k, v]) => {
      if (
        k !== ADMIN_NOTICE_FIELD_KEY &&
        k !== MULTI_SLOTS_FIELD_KEY &&
        k !== PRESENCE_FIELD_KEY &&
        k !== SUPPORT_FIELD_KEY
      ) {
        slotFields[k] = v;
      }
    });

    const existingName = state.accountSlots.slots[activeId]?.name || "Agente Principal";
    const agentName = sanitizeSingleLine(slotFields["id:nome"] || "", 45) || existingName;

    const nextSlots = createSafeRecord();
    Object.entries(state.accountSlots.slots || {}).forEach(([k, v]) => {
      nextSlots[k] = v;
    });
    nextSlots[activeId] = {
      name: agentName,
      fields: slotFields
    };
    state.accountSlots.slots = nextSlots;
    syncSlotDropdownUI();

    const serializedRegistry = JSON.stringify({
      activeSlotId: activeId,
      slots: nextSlots
    });
    if (serializedRegistry.length <= 280000) {
      fields[MULTI_SLOTS_FIELD_KEY] = serializedRegistry;
    }

    const presenceStr = buildPresencePayload();
    if (presenceStr) {
      fields[PRESENCE_FIELD_KEY] = presenceStr;
    }

    if (Array.isArray(state.supportTickets) && state.supportTickets.length > 0) {
      const serializedSupport = JSON.stringify(state.supportTickets.slice(0, 10));
      if (serializedSupport.length <= 25000) {
        fields[SUPPORT_FIELD_KEY] = serializedSupport;
      }
    }
  }

  if (state.activeNotice && Date.now() < (state.activeNotice.expiresAt || 0)) {
    const remainingMinutes = Math.max(
      1,
      Math.min(MAX_NOTICE_MINUTES, Math.ceil((state.activeNotice.expiresAt - Date.now()) / 60000))
    );
    const reEncoded = buildEncodedNoticePayload(
      state.activeNotice.msg,
      remainingMinutes,
      state.activeNotice.priority
    );
    if (reEncoded) {
      fields[ADMIN_NOTICE_FIELD_KEY] = reEncoded;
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
    const entries = Object.entries(raw.fields).slice(0, 1500);
    for (let i = 0; i < entries.length; i += 1) {
      const [key, val] = entries[i];
      if (!isValidFieldKey(key)) continue;

      if (key === MULTI_SLOTS_FIELD_KEY && typeof val === "string") {
        if (val.length <= 280000) {
          cleanFields[key] = val;
        }
        continue;
      }

      if (key === PRESENCE_FIELD_KEY && typeof val === "string") {
        if (val.length <= 1000) {
          cleanFields[key] = val;
        }
        continue;
      }

      if (key === SUPPORT_FIELD_KEY && typeof val === "string") {
        if (val.length <= 25000) {
          cleanFields[key] = val;
        }
        continue;
      }

      if (key === ADMIN_NOTICE_FIELD_KEY && typeof val === "string") {
        const parsedNotice = parseActiveNoticeFromFields({ [ADMIN_NOTICE_FIELD_KEY]: val });
        if (parsedNotice) {
          cleanFields[key] = JSON.stringify({
            msg: parsedNotice.msg,
            minutes: parsedNotice.minutes,
            hours: Number((parsedNotice.minutes / 60).toFixed(2)),
            priority: parsedNotice.priority,
            sentAt: Date.now(),
            expiresAt: parsedNotice.expiresAt
          });
        }
        continue;
      }

      if (typeof val === "boolean") {
        cleanFields[key] = val;
      } else if (typeof val === "number" && Number.isFinite(val)) {
        cleanFields[key] = String(Math.trunc(val)).slice(0, 24);
      } else if (typeof val === "string") {
        cleanFields[key] =
          key === "id:habilidades-nen-json"
            ? sanitizeText(val, 30000)
            : key.startsWith("id:anotacoes") ||
              key.startsWith("id:hist-") ||
              key.startsWith("id:proficiencias")
              ? sanitizeText(val, 10000)
              : sanitizeSingleLine(val, 400);
      }
    }
  }

  return {
    fields: cleanFields,
    atualizadoEm: new Date().toISOString()
  };
}

function hydrateAccountSlotsFromFields(fieldsObj) {
  const defaultSlotFields = createSafeRecord();
  Object.entries(fieldsObj || {}).forEach(([k, v]) => {
    if (
      isValidFieldKey(k) &&
      k !== ADMIN_NOTICE_FIELD_KEY &&
      k !== MULTI_SLOTS_FIELD_KEY &&
      k !== PRESENCE_FIELD_KEY &&
      k !== SUPPORT_FIELD_KEY
    ) {
      defaultSlotFields[k] = v;
    }
  });
  const defaultName = sanitizeSingleLine(defaultSlotFields["id:nome"] || "", 45) || "Agente Principal";

  if (!fieldsObj || !Object.prototype.hasOwnProperty.call(fieldsObj, MULTI_SLOTS_FIELD_KEY)) {
    state.accountSlots = {
      activeSlotId: "slot-1",
      slots: {
        "slot-1": { name: defaultName, fields: defaultSlotFields }
      }
    };
    syncSlotDropdownUI();
    return null;
  }

  try {
    const parsed = JSON.parse(String(fieldsObj[MULTI_SLOTS_FIELD_KEY] || ""));
    if (!parsed || typeof parsed !== "object" || !parsed.slots || typeof parsed.slots !== "object") {
      throw new Error("Invalid slots");
    }

    const safeSlots = createSafeRecord();
    Object.entries(parsed.slots).slice(0, MAX_ACCOUNT_SLOTS).forEach(([slotId, slotVal], idx) => {
      if (isForbiddenKey(slotId) || !/^[a-zA-Z0-9_-]{1,40}$/.test(slotId)) return;
      if (!slotVal || typeof slotVal !== "object" || !slotVal.fields || typeof slotVal.fields !== "object") return;

      const cleanSlotFields = createSafeRecord();
      Object.entries(slotVal.fields).slice(0, 1500).forEach(([fk, fv]) => {
        if (
          !isValidFieldKey(fk) ||
          fk === ADMIN_NOTICE_FIELD_KEY ||
          fk === MULTI_SLOTS_FIELD_KEY ||
          fk === PRESENCE_FIELD_KEY ||
          fk === SUPPORT_FIELD_KEY
        ) {
          return;
        }
        if (typeof fv === "boolean") cleanSlotFields[fk] = fv;
        else if (typeof fv === "string" || typeof fv === "number") cleanSlotFields[fk] = String(fv).slice(0, 30000);
      });

      const slotName =
        sanitizeSingleLine(String(slotVal.name || cleanSlotFields["id:nome"] || `Agente ${idx + 1}`), 45) ||
        `Agente ${idx + 1}`;
      safeSlots[slotId] = { name: slotName, fields: cleanSlotFields };
    });

    const slotKeys = Object.keys(safeSlots);
    if (!slotKeys.length) {
      throw new Error("Empty slots");
    }

    const activeId = slotKeys.includes(parsed.activeSlotId) ? parsed.activeSlotId : slotKeys[0];
    state.accountSlots = {
      activeSlotId: activeId,
      slots: safeSlots
    };
    syncSlotDropdownUI();
    return safeSlots[activeId].fields;
  } catch {
    state.accountSlots = {
      activeSlotId: "slot-1",
      slots: {
        "slot-1": { name: defaultName, fields: defaultSlotFields }
      }
    };
    syncSlotDropdownUI();
    return null;
  }
}

function applySheetData(data, skipSlotHydration = false) {
  if (!data || typeof data !== "object" || !data.fields || typeof data.fields !== "object") {
    state.activeNotice = null;
    state.nenAbilities = [];
    state.lastAbilityFeedback = createSafeRecord();
    syncAbilitiesToHiddenInput();
    renderNenAbilitiesList();
    renderUserSupportTickets();
    scheduleNoticeExpiryCheck();
    renderPlayerNoticeBanner();
    recalculateSkillsTable();
    syncNenCategoryFromSelect();
    syncAdminQuickInputsFromSheet();
    captureBaselineFields(collectSheetData().fields);
    renderAdminCommandFunctionsBelow();
    return;
  }

  let effectiveFields = data.fields;
  if (!skipSlotHydration && state.user && !state.offlineMode) {
    const activeSlotFields = hydrateAccountSlotsFromFields(data.fields);
    if (activeSlotFields) {
      effectiveFields = activeSlotFields;
    }
  }

  const parsedTickets = parseSupportTicketsFromFields(data.fields, state.user?.uid || "");
  if (parsedTickets.length) {
    const mergedMap = new Map();
    [...parsedTickets, ...state.supportTickets].forEach((t) => {
      if (t && t.id && !mergedMap.has(t.id)) {
        mergedMap.set(t.id, t);
      }
    });
    state.supportTickets = Array.from(mergedMap.values()).slice(0, 15);
    persistSupportTicketsLocal();
  }
  renderUserSupportTickets();

  state.activeNotice = parseActiveNoticeFromFields(data.fields);
  scheduleNoticeExpiryCheck();
  renderPlayerNoticeBanner();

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
    if (!isValidFieldKey(key) || !Object.prototype.hasOwnProperty.call(effectiveFields, key)) return;

    const savedVal = effectiveFields[key];
    if (ctrl.type === "checkbox") {
      ctrl.checked = Boolean(savedVal);
    } else if (ctrl.tagName === "SELECT") {
      const normalizedStr = normalizeControlValue(ctrl, savedVal);
      const hasOption = Array.from(ctrl.options).some((opt) => opt.value === normalizedStr);
      if (hasOption) {
        ctrl.value = normalizedStr;
      } else if (typeof savedVal === "string") {
        const lowerVal = savedVal.trim().toLowerCase();
        const matchByText = Array.from(ctrl.options).find(
          (opt) => (opt.textContent || "").trim().toLowerCase() === lowerVal
        );
        if (matchByText) {
          ctrl.value = matchByText.value;
        }
      }
    } else {
      ctrl.value = normalizeControlValue(ctrl, savedVal);
    }
  });

  parseAbilitiesFromHiddenInput();
  renderNenAbilitiesList();
  recalculateSkillsTable();
  syncNenCategoryFromSelect();
  syncAdminQuickInputsFromSheet();
  captureBaselineFields(collectSheetData().fields);
  renderAdminCommandFunctionsBelow();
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
    } else if (ctrl.dataset && Object.prototype.hasOwnProperty.call(ctrl.dataset, "defaultValue")) {
      ctrl.value = ctrl.dataset.defaultValue;
    } else {
      ctrl.value = "";
    }
  });

  state.nenAbilities = [];
  state.lastAbilityFeedback = createSafeRecord();
  syncAbilitiesToHiddenInput();
  renderNenAbilitiesList();
  recalculateSkillsTable();
  syncNenCategoryFromSelect();
  syncAdminQuickInputsFromSheet();
  captureBaselineFields(collectSheetData().fields);
  renderAdminCommandFunctionsBelow();
}

function captureInitialControlDefaults() {
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (ctrl.type !== "checkbox" && ctrl.tagName !== "SELECT") {
      ctrl.dataset.defaultValue = ctrl.value;
    }
  });
}

/* --------------------------------------------------------------------------
   Persistência Local (Sessão Isolada por Guia)
   -------------------------------------------------------------------------- */
function saveLocalData(data) {
  if (state.offlineMode) return;
  if (!state.user || !state.user.uid) return;
  if (!hasCookieConsent()) return;

  try {
    const scopedKey = getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET);
    sessionStorage.setItem(scopedKey, JSON.stringify(data));
  } catch {
    // Falha de armazenamento local não impede o fluxo
  }
}

function loadLocalData() {
  if (state.offlineMode) return null;
  if (!state.user || !state.user.uid) return null;

  try {
    const scopedKey = getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET);
    const raw = sessionStorage.getItem(scopedKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || !parsed.fields || typeof parsed.fields !== "object") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function clearLocalData() {
  try {
    sessionStorage.removeItem(getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET));
  } catch {
    // Ignora falha ao limpar storage
  }
}

function clearAllBrowserStorageForAccountDeletion() {
  clearIsolatedSessionStorage(state.sessionId);
  try {
    sessionStorage.removeItem(STORAGE_KEYS.COOKIE_CONSENT);
  } catch {
    // Ignora
  }
}

/* --------------------------------------------------------------------------
   Firebase Auth & Firestore
   -------------------------------------------------------------------------- */
async function initFirebase() {
  if (window.location.protocol === "file:") {
    setEntradaStatus(
      "Aviso: este arquivo foi aberto via file://. Para login na nuvem, use um servidor local (ex.: http://localhost) ou o modo Offline/Local."
    );
    return;
  }

  try {
    const [appMod, authMod, firestoreMod] = await Promise.all([
      import(`https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-app.js`),
      import(`https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-auth.js`),
      import(`https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-firestore.js`)
    ]);

    const app = appMod.getApps().length ? appMod.getApp() : appMod.initializeApp(FIREBASE_CONFIG);
    const auth = authMod.getAuth(app);
    const db = firestoreMod.getFirestore(app);

    try {
      const persistence = authMod.browserLocalPersistence || authMod.browserSessionPersistence;
      if (authMod.setPersistence && persistence) {
        await authMod.setPersistence(auth, persistence);
      }
    } catch {
      // Fallback caso o ambiente não suporte persistência local
    }

    state.auth = auth;
    state.db = db;
    state.firebaseModules = { authMod, firestoreMod };
    state.firebaseReady = true;

    authMod.onAuthStateChanged(auth, async (user) => {
      if (state.isDeleting) return;

      const prevUid = state.user ? state.user.uid : "";
      const nextUid = user ? user.uid : "";
      const isSameSessionUser = Boolean(user && prevUid && prevUid === nextUid && !state.offlineMode);

      if (!isSameSessionUser && (prevUid !== nextUid || state.offlineMode)) {
        resetIsolatedSessionState({ keepOffline: false, rotateSessionId: Boolean(prevUid && nextUid && prevUid !== nextUid) });
      }

      state.user = user || null;
      if (state.user) {
        state.offlineMode = false;
        if (!isSameSessionUser) {
          state.activeSectionId = "dados-agente";
        }
        clearAuthSensitiveInputs();
        setEntradaStatus("");
        updateAuthUI();
        updateScreenAccess();
        startPresenceHeartbeat();

        const isAdmin = isCurrentUserAdmin();
        const savedTarget = isAdmin ? loadAdminTargetUidFromStorage() : "";
        state.adminRecentUids = isAdmin ? loadRecentAdminUidsFromStorage() : [];
        state.adminTargetUid = savedTarget;
        state.adminDraftUid = savedTarget;
        updateAdminBarUI();

        const effectiveUid = isAdmin && savedTarget ? savedTarget : state.user.uid;
        startNoticeRealtimeListener(effectiveUid);

        if (!isSameSessionUser) {
          const localData = !isAdmin || !savedTarget ? loadLocalData() : null;
          if (localData) {
            applySheetData(localData);
          }

          await loadFromFirestore(effectiveUid, Boolean(isAdmin && savedTarget && savedTarget !== state.user.uid));
        }
      } else {
        stopPresenceHeartbeat();
        stopNoticeRealtimeListener();
        state.adminTargetUid = "";
        state.adminDraftUid = "";
        state.adminRecentUids = [];
        state.adminReadOnly = false;
        state.adminActiveCommand = "";
        state.adminAllCommandsActive = false;
        state.activeNotice = null;
        renderPlayerNoticeBanner();
        updateAuthUI();
        updateScreenAccess();
      }
    });
  } catch (err) {
    const msg = recordTechnicalError("Inicializar Firebase", err);
    setEntradaStatus(msg);
    setStatusBanner(msg, "error");
  }
}

function mapFirebaseAuthError(err) {
  const code = err && typeof err.code === "string" ? err.code : "";
  switch (code) {
    case "auth/invalid-email":
      return "E-mail inválido. Verifique o endereço digitado.";
    case "auth/user-not-found":
    case "auth/wrong-password":
    case "auth/invalid-credential":
      return "E-mail ou senha incorretos.";
    case "auth/email-already-in-use":
      return "Este e-mail já está cadastrado. Clique em Entrar.";
    case "auth/weak-password":
      return "A senha deve ter pelo menos 6 caracteres.";
    case "auth/network-request-failed":
      return "Falha de rede ao conectar ao Firebase. Verifique sua internet.";
    case "auth/too-many-requests":
      return "Muitas tentativas seguidas. Aguarde alguns instantes e tente novamente.";
    case "auth/requires-recent-login":
      return "Por segurança, faça login novamente antes de excluir a conta.";
    default:
      return "Não foi possível concluir a autenticação no Firebase.";
  }
}

function updateAuthUI() {
  const loggedInBox = document.getElementById("auth-logged-in");
  const offlineBox = document.getElementById("offline-session-box");
  const userEmailEl = document.getElementById("auth-user-email");
  const submitBtn = document.getElementById("auth-submit-btn");
  const toggleModeBtn = document.getElementById("auth-toggle-mode");
  const passwordInput = document.getElementById("auth-password");
  const deleteConfirmBox = document.getElementById("auth-delete-confirm-box");
  const clearConfirmBox = document.getElementById("sheet-clear-confirm-box");

  if (state.user) {
    if (loggedInBox) loggedInBox.hidden = false;
    if (offlineBox) offlineBox.hidden = true;
    renderSafeText(userEmailEl, state.user.email || state.user.uid, 120);
    if (deleteConfirmBox) deleteConfirmBox.hidden = true;
    if (clearConfirmBox) clearConfirmBox.hidden = true;
    setLgpdBannerVisibility(hasCookieConsent());
  } else if (state.offlineMode) {
    if (loggedInBox) loggedInBox.hidden = true;
    if (offlineBox) offlineBox.hidden = false;
    if (deleteConfirmBox) deleteConfirmBox.hidden = true;
    if (clearConfirmBox) clearConfirmBox.hidden = true;
    setLgpdBannerVisibility(true);
  } else {
    if (loggedInBox) loggedInBox.hidden = true;
    if (offlineBox) offlineBox.hidden = true;
    if (deleteConfirmBox) deleteConfirmBox.hidden = true;
    if (clearConfirmBox) clearConfirmBox.hidden = true;
    setLgpdBannerVisibility(true);
  }

  if (submitBtn && toggleModeBtn) {
    if (state.authMode === "register") {
      submitBtn.textContent = "Cadastrar";
      toggleModeBtn.textContent = "Já tenho conta (Entrar)";
      if (passwordInput) passwordInput.setAttribute("autocomplete", "new-password");
    } else {
      submitBtn.textContent = "Entrar";
      toggleModeBtn.textContent = "Criar nova conta";
      if (passwordInput) passwordInput.setAttribute("autocomplete", "current-password");
    }
  }

  updateAdminBarUI();
}

function updatePasswordVisibilityUI() {
  const passwordInput = document.getElementById("auth-password");
  const toggleBtn = document.getElementById("auth-toggle-password");
  if (!passwordInput || !toggleBtn) return;

  passwordInput.type = state.showPassword ? "text" : "password";
  toggleBtn.textContent = state.showPassword ? "Ocultar" : "Mostrar";
  toggleBtn.setAttribute("aria-pressed", state.showPassword ? "true" : "false");
  toggleBtn.setAttribute(
    "aria-label",
    state.showPassword ? "Ocultar senha enquanto digita" : "Mostrar senha enquanto digita"
  );
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  if (event && event.isTrusted === false) return;

  if (!state.firebaseReady || !state.auth || !state.firebaseModules) {
    const msg = recordTechnicalError(
      "Autenticação Firebase",
      { code: "firebase-not-ready", message: "Firebase não inicializado neste contexto (verifique protocolo http/https)." }
    );
    setEntradaStatus(msg);
    return;
  }

  const emailEl = document.getElementById("auth-email");
  const passwordEl = document.getElementById("auth-password");
  const email = sanitizeSingleLine(emailEl ? emailEl.value : "", 160);
  const password = passwordEl ? String(passwordEl.value) : "";

  if (!email || !email.includes("@")) {
    setEntradaStatus("Digite um e-mail válido para continuar.");
    return;
  }
  if (password.length < 6) {
    setEntradaStatus("Digite uma senha com pelo menos 6 caracteres.");
    return;
  }

  const { signInWithEmailAndPassword, createUserWithEmailAndPassword } = state.firebaseModules.authMod;

  try {
    setEntradaStatus(
      state.authMode === "register" ? "Criando sua conta na nuvem..." : "Entrando na sua conta..."
    );

    if (state.authMode === "register") {
      await createUserWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Conta criada e conectada ao Firebase com sucesso!", "success");
    } else {
      await signInWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Login realizado com sucesso!", "success");
    }
  } catch (err) {
    const msg = recordTechnicalError(
      state.authMode === "register" ? "Cadastro Firebase" : "Login Firebase",
      err
    );
    setEntradaStatus(msg);
  }
}

async function handleLogout(event) {
  if (event && event.isTrusted === false) return;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  if (state.user && state.firebaseReady && state.auth && state.firebaseModules) {
    try {
      await state.firebaseModules.authMod.signOut(state.auth);
    } catch (err) {
      const msg = recordTechnicalError("Logout Firebase", err);
      setStatusBanner(msg, "error");
      return;
    }
  }

  state.user = null;
  state.activeSectionId = "dados-agente";
  resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
  clearAuthSensitiveInputs();
  setEntradaStatus("");
  updateAuthUI();
  updateScreenAccess();
  setStatusBanner("Sessão encerrada com isolamento completo.", "info");
}

function handleReturnToEntryScreen(event) {
  if (event && event.isTrusted === false) return;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  const doReturn = async () => {
    if (state.user && state.firebaseReady && state.auth && state.firebaseModules) {
      try {
        await state.firebaseModules.authMod.signOut(state.auth);
      } catch {
        // Continua para ecrã de entrada
      }
    }
    state.user = null;
    state.activeSectionId = "dados-agente";
    resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
    clearAuthSensitiveInputs();
    setEntradaStatus("");
    updateAuthUI();
    updateScreenAccess();
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  doReturn();
}

function handleGoToCloudLoginFromOffline(event) {
  if (event && event.isTrusted === false) return;
  state.user = null;
  state.activeSectionId = "dados-agente";
  resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
  clearAuthSensitiveInputs();
  setEntradaStatus("");
  updateAuthUI();
  updateScreenAccess();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setClearSheetConfirmVisible(visible) {
  const box = document.getElementById("sheet-clear-confirm-box");
  if (!box) return;
  box.hidden = !visible;
}

async function handleClearSheetData(event) {
  if (event && event.isTrusted === false) return;
  if (state.isSaving || state.isDeleting) return;

  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Desative 'Somente leitura' antes de excluir a ficha.", "warning");
    return;
  }

  if (state.offlineMode || !state.user) {
    if (state.saveTimer) {
      clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }
    state.accountSlots = createDefaultAccountSlots();
    syncSlotDropdownUI();
    resetSheetFieldsToDefault();
    state.lastSavedSnapshot = "";
    setStatusBanner("Dados da ficha apagados nesta sessão offline/local.", "success");
    return;
  }

  const targetUid = getActiveTargetUid();
  if (!targetUid || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Conecte-se ao Firebase para apagar a ficha na nuvem.", "error");
    return;
  }

  const genAtStart = state.sessionGen;
  state.isSaving = true;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  try {
    setStatusBanner("Apagando dados da ficha...", "info");

    const preservedNotice =
      state.activeNotice && Date.now() < (state.activeNotice.expiresAt || 0)
        ? buildEncodedNoticePayload(
            state.activeNotice.msg,
            Math.max(1, Math.min(MAX_NOTICE_MINUTES, Math.ceil((state.activeNotice.expiresAt - Date.now()) / 60000))),
            state.activeNotice.priority
          )
        : "";

    const activeSlotId = state.accountSlots.activeSlotId || "slot-1";
    const slotName = state.accountSlots.slots[activeSlotId]?.name || "Agente Principal";
    state.accountSlots.slots[activeSlotId] = { name: slotName, fields: createSafeRecord() };
    syncSlotDropdownUI();

    const emptyPayload = {
      fields: createSafeRecord(),
      atualizadoEm: new Date().toISOString()
    };

    const nextRegistryStr = JSON.stringify({
      activeSlotId: state.accountSlots.activeSlotId,
      slots: state.accountSlots.slots
    });
    if (nextRegistryStr.length <= 280000) {
      emptyPayload.fields[MULTI_SLOTS_FIELD_KEY] = nextRegistryStr;
    }

    const presenceStr = buildPresencePayload();
    if (presenceStr) {
      emptyPayload.fields[PRESENCE_FIELD_KEY] = presenceStr;
    }

    if (preservedNotice) {
      emptyPayload.fields[ADMIN_NOTICE_FIELD_KEY] = preservedNotice;
    }

    await enqueueFirestoreWrite(targetUid, async () => {
      const { doc, setDoc } = state.firebaseModules.firestoreMod;
      const docRef = doc(state.db, FIRESTORE_COLLECTION, targetUid);
      await setDoc(docRef, emptyPayload);
    });

    if (genAtStart !== state.sessionGen) return;

    state.lastCloudWriteAt = Date.now();
    clearLocalData();
    resetSheetFieldsToDefault();
    state.lastSavedSnapshot = computeFieldsSnapshot(emptyPayload.fields);
    setClearSheetConfirmVisible(false);
    if (isCurrentUserAdmin()) {
      appendAdminLog(`Ficha apagada no UID ${targetUid}`);
    }
    setStatusBanner("Ficha apagada com sucesso na tela, no navegador e na nuvem.", "success");
  } catch (err) {
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Excluir Ficha", err, `UID: ${targetUid}`);
    setStatusBanner(msg, "error");
  } finally {
    if (genAtStart === state.sessionGen) {
      state.isSaving = false;
    }
  }
}

function setDeleteConfirmVisible(visible) {
  const box = document.getElementById("auth-delete-confirm-box");
  if (!box) return;
  box.hidden = !visible;
}

async function handleDeleteAccount(event) {
  if (event && event.isTrusted === false) return;
  if (!state.user || !state.firebaseReady || !state.auth || !state.db || !state.firebaseModules) {
    setStatusBanner("Você precisa estar conectado para excluir a conta.", "error");
    return;
  }
  if (state.isDeleting) return;

  const genAtStart = state.sessionGen;
  state.isDeleting = true;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  const currentUser = state.user;
  const uid = currentUser.uid;
  const { doc, deleteDoc } = state.firebaseModules.firestoreMod;
  const { deleteUser } = state.firebaseModules.authMod;

  try {
    setStatusBanner("Excluindo ficha e conta permanentemente...", "warning");

    try {
      await enqueueFirestoreWrite(uid, async () => {
        await deleteDoc(doc(state.db, FIRESTORE_COLLECTION, uid));
      });
    } catch {
      // Prossegue com exclusão da conta mesmo se o documento já não existir
    }

    await deleteUser(currentUser);

    state.user = null;
    state.activeSectionId = "dados-agente";
    resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
    clearAllBrowserStorageForAccountDeletion();
    clearAuthSensitiveInputs();
    setDeleteConfirmVisible(false);
    setEntradaStatus("Conta e ficha excluídas permanentemente.");
    updateAuthUI();
    updateScreenAccess();
    setStatusBanner("Conta e dados excluídos com sucesso.", "success");
  } catch (err) {
    if (genAtStart === state.sessionGen) {
      const msg = recordTechnicalError("Excluir Conta Firebase", err, `UID: ${uid}`);
      setStatusBanner(msg, "error");
    }
  } finally {
    state.isDeleting = false;
  }
}

async function loadFromFirestore(targetUid, isInspectingOther = false) {
  const cleanUid = sanitizeTargetUid(targetUid);
  if (!cleanUid || !state.firebaseReady || !state.db || !state.firebaseModules) return;

  const genAtStart = state.sessionGen;
  try {
    const { doc, getDoc } = state.firebaseModules.firestoreMod;
    const docRef = doc(state.db, FIRESTORE_COLLECTION, cleanUid);
    const snap = await getDoc(docRef);

    if (genAtStart !== state.sessionGen || !state.user || state.offlineMode) return;

    if (snap.exists()) {
      const remoteData = snap.data();
      applySheetData(remoteData);
      state.lastSavedSnapshot = computeFieldsSnapshot(remoteData?.fields || createSafeRecord());
      if (!isInspectingOther) {
        saveLocalData(remoteData);
      }
      setStatusBanner(
        isInspectingOther
          ? `Ficha carregada do UID ${cleanUid}.`
          : "Ficha sincronizada com a nuvem.",
        "success"
      );
    } else {
      resetSheetFieldsToDefault();
      state.activeNotice = null;
      renderPlayerNoticeBanner();
      state.lastSavedSnapshot = computeFieldsSnapshot(collectSheetData().fields);
      setStatusBanner(
        isInspectingOther
          ? `Nenhuma ficha encontrada ainda para o UID ${cleanUid}.`
          : "Nenhuma ficha salva na nuvem ainda. Preencha e salve sua ficha.",
        "info"
      );
    }
  } catch (err) {
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Carregar Ficha (Firestore)", err, `UID: ${cleanUid}`);
    setStatusBanner(msg, "error");
  }
}

async function saveToFirestore(manual = false) {
  if (!state.user || state.offlineMode || !state.firebaseReady || !state.db || !state.firebaseModules) {
    return;
  }

  const targetUid = getActiveTargetUid();
  if (!targetUid) return;

  if (isInspectionReadOnlyActive()) {
    if (manual) {
      setStatusBanner("Modo somente leitura ativo: desative para salvar alterações.", "warning");
    }
    return;
  }

  if (state.isSaving || state.isDeleting) return;

  const payload = buildSanitizedCloudPayload();
  const nextSnapshot = computeFieldsSnapshot(payload.fields);

  if (!manual && nextSnapshot === state.lastSavedSnapshot) {
    return;
  }

  const now = Date.now();
  if (!manual && now - state.lastCloudWriteAt < MIN_CLOUD_SAVE_INTERVAL_MS) {
    scheduleAutoSave();
    return;
  }

  const genAtStart = state.sessionGen;
  const uidAtStart = state.user.uid;
  state.isSaving = true;

  try {
    await enqueueFirestoreWrite(targetUid, async () => {
      const { doc, setDoc } = state.firebaseModules.firestoreMod;
      const docRef = doc(state.db, FIRESTORE_COLLECTION, targetUid);
      await setDoc(docRef, payload);
    });

    if (genAtStart !== state.sessionGen || !state.user || state.user.uid !== uidAtStart) return;

    state.lastCloudWriteAt = Date.now();
    state.lastSavedSnapshot = nextSnapshot;
    captureBaselineFields(payload.fields);
    if (targetUid === state.user.uid) {
      saveLocalData(payload);
    }
    if (manual) {
      if (isCurrentUserAdmin()) {
        appendAdminLog(`Ficha salva na nuvem para UID ${targetUid}`);
      }
      setStatusBanner(
        targetUid !== state.user.uid
          ? `Ficha do UID ${targetUid} salva na nuvem!`
          : "Ficha salva na nuvem com sucesso!",
        "success"
      );
    }
  } catch (err) {
    if (genAtStart !== state.sessionGen) return;
    const msg = recordTechnicalError("Salvar Ficha (Firestore)", err, `UID: ${targetUid}`);
    setStatusBanner(msg, "error");
  } finally {
    if (genAtStart === state.sessionGen) {
      state.isSaving = false;
    }
  }
}

async function persistSheet(manual = false) {
  if (state.offlineMode || !state.user) {
    if (manual) {
      setStatusBanner(
        "Modo offline/local: alterações ficam apenas nesta sessão e não persistem ao recarregar.",
        "warning"
      );
    }
    return;
  }

  const data = collectSheetData();
  saveLocalData(data);
  await saveToFirestore(manual);
}

function scheduleAutoSave() {
  if (state.offlineMode || !state.user || state.isDeleting) return;
  if (isInspectionReadOnlyActive()) return;

  const data = collectSheetData();
  saveLocalData(data);

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
  }
  state.saveTimer = setTimeout(() => {
    saveToFirestore(false);
  }, 900);
}

/* --------------------------------------------------------------------------
   Eventos da Interface
   -------------------------------------------------------------------------- */
function bindEvents() {
  const navLinks = document.querySelectorAll(".abas .aba-btn[data-secao-alvo]");
  navLinks.forEach((link) => {
    link.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      const targetId = link.dataset.secaoAlvo;
      if (!targetId) return;

      const targetSection = document.getElementById(targetId);
      setActiveSectionIndicator(targetId);

      if (state.user && !state.offlineMode) {
        sendPresenceHeartbeat();
      }

      if (targetSection) {
        const topoEl = document.querySelector(".topo");
        const headerOffset = topoEl ? topoEl.getBoundingClientRect().height + 12 : 96;
        const elementTop = targetSection.getBoundingClientRect().top + window.scrollY;
        const top = Math.max(0, elementTop - headerOffset);
        window.scrollTo({ top, behavior: "smooth" });
      }
    });
  });

  window.addEventListener("scroll", scheduleScrollSectionSync, { passive: true });
  window.addEventListener("resize", scheduleScrollSectionSync, { passive: true });

  const authForm = document.getElementById("auth-form");
  if (authForm) {
    authForm.addEventListener("submit", handleAuthSubmit);
  }

  const toggleModeBtn = document.getElementById("auth-toggle-mode");
  if (toggleModeBtn) {
    toggleModeBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      state.authMode = state.authMode === "login" ? "register" : "login";
      setEntradaStatus("");
      updateAuthUI();
    });
  }

  const togglePasswordBtn = document.getElementById("auth-toggle-password");
  if (togglePasswordBtn) {
    togglePasswordBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      state.showPassword = !state.showPassword;
      updatePasswordVisibilityUI();
    });
  }

  const offlineBtn = document.getElementById("btn-entrar-offline");
  if (offlineBtn) {
    offlineBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      enterOfflineTemporaryMode();
    });
  }

  const goCloudBtn = document.getElementById("btn-ir-login-nuvem");
  if (goCloudBtn) {
    goCloudBtn.addEventListener("click", handleGoToCloudLoginFromOffline);
  }

  const returnEntryBtn = document.getElementById("btn-voltar-entrada");
  if (returnEntryBtn) {
    returnEntryBtn.addEventListener("click", handleReturnToEntryScreen);
  }

  const logoutBtn = document.getElementById("auth-logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", handleLogout);
  }

  const saveBtn = document.getElementById("btn-salvar-nuvem");
  if (saveBtn) {
    saveBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      persistSheet(true);
    });
  }

  const clearSheetBtn = document.getElementById("btn-excluir-ficha");
  if (clearSheetBtn) {
    clearSheetBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      if (isInspectionReadOnlyActive()) {
        setStatusBanner("Desative 'Somente leitura' antes de excluir a ficha.", "warning");
        return;
      }
      if (state.offlineMode || !state.user) {
        handleClearSheetData(event);
        return;
      }
      setClearSheetConfirmVisible(true);
    });
  }

  const cancelClearSheetBtn = document.getElementById("btn-cancelar-excluir-ficha");
  if (cancelClearSheetBtn) {
    cancelClearSheetBtn.addEventListener("click", () => setClearSheetConfirmVisible(false));
  }

  const confirmClearSheetBtn = document.getElementById("btn-confirmar-excluir-ficha");
  if (confirmClearSheetBtn) {
    confirmClearSheetBtn.addEventListener("click", handleClearSheetData);
  }

  const deleteAccountBtn = document.getElementById("auth-delete-btn");
  if (deleteAccountBtn) {
    deleteAccountBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      setDeleteConfirmVisible(true);
    });
  }

  const cancelDeleteBtn = document.getElementById("auth-cancel-delete-btn");
  if (cancelDeleteBtn) {
    cancelDeleteBtn.addEventListener("click", () => setDeleteConfirmVisible(false));
  }

  const confirmDeleteBtn = document.getElementById("auth-confirm-delete-btn");
  if (confirmDeleteBtn) {
    confirmDeleteBtn.addEventListener("click", handleDeleteAccount);
  }

  const lgpdAcceptBtn = document.getElementById("lgpd-aceitar");
  if (lgpdAcceptBtn) {
    lgpdAcceptBtn.addEventListener("click", aceitarLgpdBanner);
  }

  const slotSelect = document.getElementById("ficha-slot-select");
  if (slotSelect) {
    slotSelect.addEventListener("change", (event) => {
      if (event && event.isTrusted === false) return;
      handleSwitchAccountSlot(slotSelect.value);
    });
  }

  const newSlotBtn = document.getElementById("btn-nova-ficha-slot");
  if (newSlotBtn) {
    newSlotBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      handleCreateNewAccountSlot();
    });
  }

  const delSlotBtn = document.getElementById("btn-remover-ficha-slot");
  if (delSlotBtn) {
    delSlotBtn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      handleDeleteCurrentAccountSlot();
    });
  }

  const autoCalcCheck = document.getElementById("auto-calc-status");
  if (autoCalcCheck) {
    autoCalcCheck.addEventListener("change", () => {
      recalculateSkillsTable();
      scheduleAutoSave();
    });
  }

  const sumIntCheck = document.getElementById("somar-intelecto");
  if (sumIntCheck) {
    sumIntCheck.addEventListener("change", () => {
      recalculateSkillsTable();
      scheduleAutoSave();
    });
  }

  const exportJsonBtn = document.getElementById("btn-exportar-json");
  if (exportJsonBtn) {
    exportJsonBtn.addEventListener("click", handleUserExportJson);
  }

  const importJsonBtn = document.getElementById("btn-importar-json");
  const importJsonInput = document.getElementById("input-importar-json");
  if (importJsonBtn && importJsonInput) {
    importJsonBtn.addEventListener("click", () => {
      if (isInspectionReadOnlyActive()) {
        setStatusBanner("Desative 'Somente leitura' antes de importar uma ficha.", "warning");
        return;
      }
      importJsonInput.click();
    });
    importJsonInput.addEventListener("change", handleUserImportJsonFile);
  }

  const printPdfBtn = document.getElementById("btn-imprimir-pdf");
  if (printPdfBtn) {
    printPdfBtn.addEventListener("click", () => {
      window.print();
    });
  }

  const addAbilityBtn = document.getElementById("btn-adicionar-habilidade");
  if (addAbilityBtn) {
    addAbilityBtn.addEventListener("click", handleAddNenAbility);
  }

  const nenNodes = document.querySelectorAll(".nen-node[data-nen-node]");
  nenNodes.forEach((nodeEl) => {
    nodeEl.addEventListener("click", () => {
      if (isInspectionReadOnlyActive()) return;
      const clickedCat = nodeEl.dataset.nenNode || "";
      const selectEl = document.getElementById("categoria-principal-nen");
      if (selectEl && NEN_LABELS[clickedCat]) {
        selectEl.value = NEN_LABELS[clickedCat];
        syncNenCategoryFromSelect();
        scheduleAutoSave();
      } else {
        updateNenHexagonDiagram(clickedCat);
      }
    });
  });

  const guildSpendBtn = document.getElementById("btn-guilda-gastar");
  if (guildSpendBtn) {
    guildSpendBtn.addEventListener("click", () => {
      const valInput = document.getElementById("guilda-gasto-valor");
      const reasonInput = document.getElementById("guilda-gasto-motivo");
      const amount = Number(valInput?.value || 0);
      const reason = sanitizeSingleLine(reasonInput?.value || "Gasto na Guilda", 80) || "Gasto na Guilda";
      if (spendGuildCoins(amount, reason)) {
        if (valInput) valInput.value = "";
        if (reasonInput) reasonInput.value = "";
      }
    });
  }

  const refreshOnlineBtn = document.getElementById("btn-atualizar-online");
  if (refreshOnlineBtn) {
    refreshOnlineBtn.addEventListener("click", () => {
      refreshAdminOnlineUsersTable();
    });
  }

  const openSupportBtns = document.querySelectorAll('[data-open-support="true"]');
  openSupportBtns.forEach((btn) => {
    btn.addEventListener("click", (event) => {
      if (event && event.isTrusted === false) return;
      openSupportModal();
    });
  });

  const closeSupportBtn = document.getElementById("suporte-fechar-btn");
  if (closeSupportBtn) {
    closeSupportBtn.addEventListener("click", closeSupportModal);
  }

  const supportModal = document.getElementById("suporte-modal");
  if (supportModal) {
    supportModal.addEventListener("click", (event) => {
      if (event.target === supportModal) {
        closeSupportModal();
      }
    });
  }

  const supportForm = document.getElementById("suporte-form");
  if (supportForm) {
    supportForm.addEventListener("submit", handleSupportFormSubmit);
  }

  const copySupportDiagBtn = document.getElementById("suporte-copiar-diag-btn");
  if (copySupportDiagBtn) {
    copySupportDiagBtn.addEventListener("click", handleCopySupportDiagnostic);
  }

  const mainEl = document.querySelector("main.container");
  if (mainEl) {
    const onSheetMutate = (event) => {
      if (event && event.isTrusted === false) return;
      const target = event.target;
      if (!target || target.closest("#login-firebase")) return;
      if (
        target.id === "hab-nome-input" ||
        target.id === "hab-tipo-input" ||
        target.id === "hab-custo-input" ||
        target.id === "hab-desc-input" ||
        target.id === "guilda-gasto-valor" ||
        target.id === "guilda-gasto-motivo" ||
        target.id === "suporte-mensagem"
      ) {
        return;
      }

      if (isInspectionReadOnlyActive()) {
        setStatusBanner("Ficha em modo somente leitura pelo administrador.", "warning");
        return;
      }

      if (target.id === "categoria-principal-nen") {
        syncNenCategoryFromSelect();
      }

      recalculateSkillsTable();
      syncAdminQuickInputsFromSheet();
      scheduleAutoSave();
    };

    mainEl.addEventListener("input", onSheetMutate);
    mainEl.addEventListener("change", onSheetMutate);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      if (state.user && !state.offlineMode) {
        const data = collectSheetData();
        saveLocalData(data);
        if (!isInspectionReadOnlyActive() && !state.isDeleting && !state.isSaving) {
          saveToFirestore(false);
        }
      }
    } else if (document.visibilityState === "visible") {
      if (pruneExpiredNoticeInMemory()) {
        renderPlayerNoticeBanner();
        renderAdminCommandFunctionsBelow();
      }
      renderSiteReleaseNotesBanner();
      renderTopTicketHud();
      if (state.user && !state.offlineMode) {
        sendPresenceHeartbeat();
        const isAdmin = isCurrentUserAdmin();
        const effectiveUid = isAdmin && state.adminTargetUid ? state.adminTargetUid : state.user.uid;
        startNoticeRealtimeListener(effectiveUid);
        if (isAdmin) {
          refreshAdminOnlineUsersTable();
          refreshAdminSupportInbox();
        }
      }
    }
  });

  window.addEventListener("beforeunload", () => {
    if (state.saveTimer) {
      clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }
    stopPresenceHeartbeat();
    stopNoticeRealtimeListener();
    if (state.ticketClockTimer) {
      clearInterval(state.ticketClockTimer);
      state.ticketClockTimer = null;
    }
    if (state.noticeExpiryTimer) {
      clearTimeout(state.noticeExpiryTimer);
      state.noticeExpiryTimer = null;
    }
    if (state.ticketAutoNoticeTimer) {
      clearTimeout(state.ticketAutoNoticeTimer);
      state.ticketAutoNoticeTimer = null;
    }
    if (state.user && !state.offlineMode && !isInspectionReadOnlyActive() && !state.isDeleting) {
      const data = collectSheetData();
      saveLocalData(data);
    }
  });
}

/* --------------------------------------------------------------------------
   Inicialização
   -------------------------------------------------------------------------- */
document.addEventListener("DOMContentLoaded", () => {
  initConsoleSecurityGuard();
  initGlobalErrorHandlers();
  hardenExternalLinks();
  ensureErrorDiagnosticBox();
  ensureSiteReleaseNotesBannerElement();
  ensurePlayerNoticeBannerElement();
  ensureAdminBarElement();
  ensureAdminSupportInboxElement();
  ensureTopTicketHudElement();
  captureInitialControlDefaults();
  loadSupportTicketsLocal();
  renderGuildShopCatalog();
  syncSlotDropdownUI();
  parseAbilitiesFromHiddenInput();
  renderNenAbilitiesList();
  renderUserSupportTickets();
  renderTopTicketHud();
  recalculateSkillsTable();
  syncNenCategoryFromSelect();
  setActiveSectionIndicator("dados-agente");
  bindEvents();
  startTicketLiveClock();
  updatePasswordVisibilityUI();
  updateAuthUI();
  updateScreenAccess();
  initFirebase();
});
