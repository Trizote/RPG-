/* ==========================================================================
   Ordem de Arkan - Ficha de Agente (script.js)
   Segurança front-end (XSS, Prototype Pollution, validação de faixa/tipo,
   anti-spam de escrita, higiene de sessão, isTrusted guard e console guard)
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
const FIREBASE_INIT_TIMEOUT_MS = 12000;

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

function firstEl(...ids) {
  for (let i = 0; i < ids.length; i += 1) {
    const id = ids[i];
    if (!id) continue;
    const el = document.getElementById(id);
    if (el) return el;
  }
  return null;
}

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
        // Se for formato antigo em string, rotaciona para isolar a guia atual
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
  state.lastSavedSnapshot = "";
  state.baselineFields = createSafeRecord();
  state.lastCloudWriteAt = 0;
  state.lastErrorLog = [];
  state.adminTargetUid = "";
  state.adminRecentUids = [];
  state.adminReadOnly = false;
  state.adminActiveCommand = "";
  state.adminAllCommandsActive = false;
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

  const clearConfirmBox = firstEl("sheet-clear-confirm-box", "sheet-clear-confirm");
  if (clearConfirmBox) clearConfirmBox.hidden = true;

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
  } else if (code === "init-timeout") {
    friendlyHint = "Tempo esgotado ao carregar o SDK do Firebase (verifique rede ou bloqueadores).";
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
  if (!document.body) return null;

  let box = document.getElementById("debug-error-box");
  if (!box) {
    const statusBanner = document.getElementById("status-banner");
    const mainEl = document.querySelector("main.container");
    const parent = statusBanner && statusBanner.parentNode
      ? statusBanner.parentNode
      : (mainEl && mainEl.parentNode ? mainEl.parentNode : document.body);

    box = document.createElement("div");
    box.id = "debug-error-box";
    box.hidden = true;
    box.setAttribute("role", "alert");
    if (statusBanner && statusBanner.parentNode === parent) {
      parent.insertBefore(box, statusBanner.nextSibling);
    } else if (mainEl && mainEl.parentNode === parent) {
      parent.insertBefore(box, mainEl);
    } else {
      parent.appendChild(box);
    }
  }

  if (document.getElementById("debug-error-list")) return box;

  box.style.cssText = [
    "margin: 10px auto 14px",
    "padding: 12px 14px",
    "max-width: 1120px",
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
  return box;
}

function flushErrorLogToDom() {
  if (!state.lastErrorLog.length) return;
  const box = ensureErrorDiagnosticBox();
  const list = document.getElementById("debug-error-list");
  if (!box || !list) return;

  list.innerHTML = "";
  state.lastErrorLog.forEach((line) => {
    const li = document.createElement("li");
    li.textContent = line;
    li.style.marginBottom = "4px";
    list.appendChild(li);
  });
  box.hidden = false;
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
  flushErrorLogToDom();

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
    setEntradaStatus(msg);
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
    renderTopTicketHud();
    if (Array.isArray(state.supportTickets) && state.supportTickets.length > 0) {
      renderUserSupportTickets();
    }
    if (isCurrentUserAdmin() && Array.isArray(state.adminInboxTickets) && state.adminInboxTickets.length > 0) {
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

  try {
    await patchDocumentFieldsSafe(state.user.uid, (nextFields) => {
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
  const section = document.getElementById("admin-online-section");
  if (section && isCurrentUserAdmin() && state.user && !state.offlineMode) {
    section.hidden = false;
    section.style.display = "";
  }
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
    const msg = recordTechnicalError("Atualizar Status Chamado", err);
    setStatusBanner(msg, "error");
  }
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

    if (targetDocUid === state.user?.uid) {
      state.supportTickets = state.supportTickets.filter((item) => item.id !== ticket.id);
      persistSupportTicketsLocal();
      renderUserSupportTickets();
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

  const isAdminSession = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  if (isAdminSession) {
    section.hidden = false;
    section.style.display = "";
  } else if (state.offlineMode) {
    section.hidden = true;
    section.style.display = "none";
    return;
  } else {
    return;
  }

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

function updateAdminOnlineSectionVisibility(forceRefresh = false) {
  const section = document.getElementById("admin-online-section");
  ensureAdminSupportInboxElement();
  const supportSec = document.getElementById("admin-support-inbox-section");

  const isAdminSession = Boolean(isCurrentUserAdmin() && state.user && !state.offlineMode);
  if (isAdminSession) {
    if (section) {
      section.hidden = false;
      section.style.display = "";
    }
    if (supportSec) {
      supportSec.hidden = false;
      supportSec.style.display = "";
    }
    if (forceRefresh) {
      refreshAdminOnlineUsersTable();
      refreshAdminSupportInbox();
    }
    return;
  }

  if (state.offlineMode) {
    if (section) {
      section.hidden = true;
      section.style.display = "none";
    }
    if (supportSec) {
      supportSec.hidden = true;
      supportSec.style.display = "none";
    }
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

  const docRef = doc(state.db, FIRESTORE_COLLECTION, cleanUid);
  state.listenedNoticeUid = cleanUid;

  state.noticeUnsubscribe = onSnapshot(
    docRef,
    (snap) => {
      if (!state.user || state.offlineMode) return;
      const fields = snap.exists() ? snap.data()?.fields : null;

      const nextNotice = parseActiveNoticeFromFields(fields);
      const changed = !isSameNoticeState(state.activeNotice, nextNotice);

      if (changed) {
        const hadNoNoticeBefore = !state.activeNotice;
        state.activeNotice = nextNotice;
        scheduleNoticeExpiryCheck();
        renderPlayerNoticeBanner();
        renderAdminCommandFunctionsBelow();

        if (!nextNotice && !hadNoNoticeBefore) {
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
  const cleanMsg = String(state.activeNotice.msg || "").trim();
  const isShortMsg = cleanMsg.length > 0 && cleanMsg.length <= 36;

  banner.classList.add("arkan-notice-banner");
  banner.classList.toggle("is-urgent", isUrgent);
  banner.classList.toggle("is-normal", !isUrgent);
  banner.classList.toggle("is-short-msg", isShortMsg);
  banner.style.border = "";
  banner.style.background = "";
  banner.style.boxShadow = "";

  const expDate = new Date(state.activeNotice.expiresAt);
  const expFormatted = expDate.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit"
  });

  banner.innerHTML = "";

  const header = document.createElement("div");
  header.className = "arkan-notice-header";

  const title = document.createElement("strong");
  title.className = "arkan-notice-title";
  title.textContent = isUrgent
    ? "AVISO URGENTE DO ADMINISTRADOR"
    : "Recado do Administrador";

  const meta = document.createElement("span");
  meta.className = "arkan-notice-meta";
  meta.textContent = `Duração: ${formatDurationLabel(state.activeNotice.minutes)} (${formatRemainingTimeLabel(state.activeNotice.expiresAt)} · expira em ${expFormatted})`;

  const body = document.createElement("p");
  body.className = "arkan-notice-body";
  body.textContent = state.activeNotice.msg;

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
  box.className = "arkan-notice-banner is-normal";
  box.hidden = true;
  box.setAttribute("role", "status");
  box.setAttribute("aria-live", "polite");
  box.style.cssText = [
    "margin: 26px auto 16px",
    "padding: 15px 18px",
    "max-width: 1120px",
    "border-radius: 12px",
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

function updateAdminBarUI(forceRefresh = false) {
  const bar = document.getElementById("admin-uid-bar");

  if (!isCurrentUserAdmin()) {
    if (!state.user) {
      if (bar) {
        bar.hidden = true;
        bar.style.display = "none";
      }
      return;
    }
    state.adminReadOnly = false;
    state.adminActiveCommand = "";
    state.adminAllCommandsActive = false;
    applySheetReadOnlyState();
    updateAdminOnlineSectionVisibility(false);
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

  updateAdminOnlineSectionVisibility(forceRefresh);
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
  const payload = buildSanitizedCloudPayload();
  const exportObj = {
    sistema: "Ordem de Arkan",
    alvoUid: getActiveTargetUid(),
    exportadoEm: new Date().toISOString(),
    fields: payload.fields
  };
  state.adminDraftJson = JSON.stringify(exportObj, null, 2);
  appendAdminLog(`Exportou JSON da ficha (${getActiveTargetUid()})`);
  setStatusBanner("JSON da ficha gerado abaixo.", "success");
}

async function handleAdminImportJson(rawJsonText) {
  if (!isCurrentUserAdmin()) return;
  try {
    const parsed = JSON.parse(String(rawJsonText || ""));
    if (!parsed || typeof parsed !== "object" || !parsed.fields || typeof parsed.fields !== "object") {
      setStatusBanner("JSON inválido: informe um objeto contendo 'fields'.", "error");
      return;
    }

    const safeFields = createSafeRecord();
    Object.entries(parsed.fields).slice(0, 1500).forEach(([k, v]) => {
      if (!isValidFieldKey(k) || k === ADMIN_NOTICE_FIELD_KEY) return;
      if (typeof v === "boolean") safeFields[k] = v;
      else if (typeof v === "string" || typeof v === "number") safeFields[k] = String(v).slice(0, 10000);
    });

    state.adminReadOnly = false;
    resetSheetFieldsToDefault();
    applySheetData({ fields: safeFields }, true);
    updateAdminBarUI();
    appendAdminLog(`Importou JSON na ficha (${getActiveTargetUid()})`);
    await persistSheet(true);
  } catch (err) {
    const msg = recordTechnicalError("Importar JSON (Admin)", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminApplyTemplate(templateKey) {
  if (!isCurrentUserAdmin()) return;
  const tpl = Object.prototype.hasOwnProperty.call(SHEET_TEMPLATES, templateKey)
    ? SHEET_TEMPLATES[templateKey]
    : SHEET_TEMPLATES.iniciante;

  state.adminReadOnly = false;
  Object.entries(tpl.fields).forEach(([k, v]) => {
    if (k.startsWith("id:")) {
      const el = document.getElementById(k.slice(3));
      if (el) el.value = String(v);
    }
  });
  recalculateSkillsTable();
  updateAdminBarUI();
  appendAdminLog(`Aplicou modelo "${tpl.label}" em ${getActiveTargetUid()}`);
  await persistSheet(true);
}

function handleAdminToggleReadOnly() {
  if (!isCurrentUserAdmin()) return;
  state.adminReadOnly = !state.adminReadOnly;
  updateAdminBarUI();
  appendAdminLog(`Modo somente leitura: ${state.adminReadOnly ? "ATIVADO" : "DESATIVADO"}`);
  setStatusBanner(
    state.adminReadOnly
      ? "Modo somente leitura ativado (nenhuma edição será salva)."
      : "Modo somente leitura desativado (edições liberadas).",
    "info"
  );
}

async function handleAdminApplyQuickStats(overrideValues = null) {
  if (!isCurrentUserAdmin()) return;
  const nvInput = document.getElementById("admin-fn-nv");
  const rankSelect = document.getElementById("admin-fn-rank");
  const slotsInput = document.getElementById("admin-fn-slots");

  const rawNv = overrideValues && overrideValues.nv !== undefined ? overrideValues.nv : nvInput?.value;
  const rawRank = overrideValues && overrideValues.rank !== undefined ? overrideValues.rank : rankSelect?.value;
  const rawSlots = overrideValues && overrideValues.slots !== undefined ? overrideValues.slots : slotsInput?.value;

  const cleanNv = normalizeNumericValue("nv-val", rawNv ?? state.adminDraftNv ?? "1") || "1";
  const cleanRank = normalizeRankValue(rawRank ?? state.adminDraftRank ?? "E") || "E";
  const cleanSlots = normalizeNumericValue("espacos-max", rawSlots ?? state.adminDraftSlots ?? "5") || "5";

  state.adminDraftNv = cleanNv;
  state.adminDraftRank = ALLOWED_RANKS.includes(cleanRank) ? cleanRank : "E";
  state.adminDraftSlots = cleanSlots;
  state.adminReadOnly = false;

  const sheetNv = document.getElementById("nv-val");
  const sheetRank = document.getElementById("rank-val");
  const sheetSlots = document.getElementById("espacos-max");

  if (sheetNv) sheetNv.value = cleanNv;
  if (sheetRank) sheetRank.value = cleanRank;
  if (sheetSlots) sheetSlots.value = cleanSlots;

  recalculateSkillsTable();
  updateAdminBarUI();
  appendAdminLog(`Ajustou Nv=${cleanNv}, Rank=${cleanRank}, Espaços=${cleanSlots} em ${getActiveTargetUid()}`);
  await persistSheet(true);
}

async function handleAdminSendNotice(overridePayload = null) {
  if (!isCurrentUserAdmin()) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !state.user) {
    setStatusBanner("Conecte-se ao Firebase para enviar recados.", "warning");
    return;
  }

  const rawText = overridePayload && overridePayload.text !== undefined
    ? overridePayload.text
    : state.adminDraftNoticeText;
  const cleanText = sanitizeText(String(rawText ?? ""), 600).trim();

  if (!cleanText) {
    setStatusBanner("Digite a mensagem do recado antes de enviar.", "warning");
    return;
  }

  const rawMinutes = overridePayload && overridePayload.minutes !== undefined
    ? overridePayload.minutes
    : state.adminDraftNoticeMinutes;
  const minutes = normalizeNoticeMinutes(rawMinutes);

  const priority = normalizeNoticePriority(
    overridePayload && overridePayload.priority !== undefined
      ? overridePayload.priority
      : state.adminDraftNoticePriority
  );

  const explicitUid = overridePayload && overridePayload.targetUid !== undefined
    ? sanitizeTargetUid(overridePayload.targetUid)
    : sanitizeTargetUid(state.adminDraftUid);
  const targetUid = explicitUid || getActiveTargetUid() || state.user.uid;
  const encodedNotice = buildEncodedNoticePayload(cleanText, minutes, priority);

  state.adminDraftNoticeText = cleanText;
  state.adminDraftNoticeMinutes = minutes;
  state.adminDraftNoticePriority = priority;
  state.adminDraftUid = targetUid;

  try {
    await patchDocumentFieldsSafe(targetUid, (nextFields) => {
      nextFields[ADMIN_NOTICE_FIELD_KEY] = encodedNotice;
    });

    if (getActiveTargetUid() === targetUid) {
      state.activeNotice = parseActiveNoticeFromFields({ [ADMIN_NOTICE_FIELD_KEY]: encodedNotice });
      scheduleNoticeExpiryCheck();
      renderPlayerNoticeBanner();
      renderAdminCommandFunctionsBelow();
    }

    appendAdminLog(`Enviou recado (${formatDurationLabel(minutes)}, ${priority}) para ${targetUid}`);
    setStatusBanner(
      `Recado (${formatDurationLabel(minutes)}) enviado para ${targetUid}.`,
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Enviar Recado por UID", err, `Destino: ${targetUid}`);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminSendNoticeToAll(overridePayload = null) {
  if (!isCurrentUserAdmin()) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !state.user) {
    setStatusBanner("Conecte-se ao Firebase para enviar recado a todos.", "warning");
    return;
  }

  const rawText = overridePayload && overridePayload.text !== undefined
    ? overridePayload.text
    : state.adminDraftNoticeText;
  const cleanText = sanitizeText(String(rawText ?? ""), 600).trim();

  if (!cleanText) {
    setStatusBanner("Digite a mensagem antes de enviar para todos os usuários.", "warning");
    return;
  }

  const minutes = normalizeNoticeMinutes(
    overridePayload && overridePayload.minutes !== undefined
      ? overridePayload.minutes
      : state.adminDraftNoticeMinutes
  );
  const priority = normalizeNoticePriority(
    overridePayload && overridePayload.priority !== undefined
      ? overridePayload.priority
      : state.adminDraftNoticePriority
  );
  const encodedNotice = buildEncodedNoticePayload(cleanText, minutes, priority);

  state.adminDraftNoticeText = cleanText;
  state.adminDraftNoticeMinutes = minutes;
  state.adminDraftNoticePriority = priority;

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    const targetUids = new Set([state.user.uid]);

    snapAll.forEach((docSnap) => {
      const uid = sanitizeTargetUid(docSnap.id);
      if (uid && !uid.startsWith("__")) {
        targetUids.add(uid);
      }
    });

    let updatedCount = 0;
    for (const uid of targetUids) {
      await patchDocumentFieldsSafe(uid, (nextFields) => {
        nextFields[ADMIN_NOTICE_FIELD_KEY] = encodedNotice;
      });
      updatedCount += 1;
    }

    state.activeNotice = parseActiveNoticeFromFields({ [ADMIN_NOTICE_FIELD_KEY]: encodedNotice });
    scheduleNoticeExpiryCheck();
    renderPlayerNoticeBanner();
    renderAdminCommandFunctionsBelow();

    appendAdminLog(`Enviou recado para TODOS (${updatedCount} conta(s), ${formatDurationLabel(minutes)})`);
    setStatusBanner(
      `Recado (${formatDurationLabel(minutes)}) enviado para todos (${updatedCount} conta(s)).`,
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Enviar Recado para Todos", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminClearNotice(overrideTargetUid = undefined, explicitUidArg = undefined) {
  if (!isCurrentUserAdmin()) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !state.user) {
    setStatusBanner("Conecte-se ao Firebase para remover recados.", "warning");
    return;
  }

  const explicitUid = sanitizeTargetUid(explicitUidArg ?? state.adminDraftUid);
  const targetUid = sanitizeTargetUid(overrideTargetUid) || explicitUid || getActiveTargetUid() || state.user.uid;

  try {
    await patchDocumentFieldsSafe(targetUid, null, [ADMIN_NOTICE_FIELD_KEY]);

    if (getActiveTargetUid() === targetUid) {
      state.activeNotice = null;
      if (state.noticeExpiryTimer) {
        clearTimeout(state.noticeExpiryTimer);
        state.noticeExpiryTimer = null;
      }
      renderPlayerNoticeBanner();
      renderAdminCommandFunctionsBelow();
    }

    appendAdminLog(`Removeu recado de ${targetUid}`);
    setStatusBanner(`Recado removido de ${targetUid}.`, "success");
  } catch (err) {
    const msg = recordTechnicalError("Remover Recado", err, `Alvo: ${targetUid}`);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminClearNoticeFromAll() {
  if (!isCurrentUserAdmin()) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !state.user) {
    setStatusBanner("Conecte-se ao Firebase para remover recados de todos.", "warning");
    return;
  }

  try {
    const { collection, getDocs } = state.firebaseModules.firestoreMod;
    const snapAll = await getDocs(collection(state.db, FIRESTORE_COLLECTION));
    const targetUids = new Set([state.user.uid]);

    snapAll.forEach((docSnap) => {
      const uid = sanitizeTargetUid(docSnap.id);
      if (uid && !uid.startsWith("__")) {
        targetUids.add(uid);
      }
    });

    let clearedCount = 0;
    for (const uid of targetUids) {
      await patchDocumentFieldsSafe(uid, null, [ADMIN_NOTICE_FIELD_KEY]);
      clearedCount += 1;
    }

    state.activeNotice = null;
    if (state.noticeExpiryTimer) {
      clearTimeout(state.noticeExpiryTimer);
      state.noticeExpiryTimer = null;
    }
    renderPlayerNoticeBanner();
    renderAdminCommandFunctionsBelow();

    appendAdminLog(`Removeu recados de TODOS os usuários (${clearedCount} conta(s))`);
    setStatusBanner(
      `Avisos removidos de todos os usuários (${clearedCount} conta(s)).`,
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Remover Recado de Todos", err);
    setStatusBanner(msg, "error");
  }
}

async function handleAdminLoadTargetUid(rawUid) {
  if (!isCurrentUserAdmin()) return;
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !state.user) {
    setStatusBanner("Aguarde a conexão com o Firebase para carregar outro UID.", "warning");
    return;
  }

  const cleanUid = sanitizeTargetUid(rawUid);
  if (!cleanUid) {
    setStatusBanner("UID inválido. Informe um identificador de usuário válido.", "error");
    return;
  }

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  state.adminTargetUid = cleanUid;
  state.adminDraftUid = cleanUid;
  state.adminReadOnly = true;
  saveAdminTargetUidToStorage(cleanUid);
  recordRecentAdminUid(cleanUid);
  updateAdminBarUI();
  startNoticeRealtimeListener(cleanUid);
  appendAdminLog(`Abriu ficha do UID ${cleanUid} em modo somente leitura`);

  setStatusBanner(`Carregando ficha do UID ${cleanUid} (somente leitura)...`, "info");
  await loadSheetFromCloud(cleanUid);
  updateAdminBarUI();
}

async function handleAdminReturnToOwnSheet() {
  if (!isCurrentUserAdmin() || !state.user) return;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  state.adminTargetUid = "";
  state.adminDraftUid = state.user.uid;
  state.adminReadOnly = false;
  saveAdminTargetUidToStorage("");
  updateAdminBarUI();
  startNoticeRealtimeListener(state.user.uid);
  appendAdminLog("Voltou para a própria ficha de administrador");

  setStatusBanner("Voltando para a sua própria ficha...", "info");
  await loadSheetFromCloud(state.user.uid);
  updateAdminBarUI();
}

/* --------------------------------------------------------------------------
   Navegação Isolada por Seção + Sincronização com o Tema de Nen
   -------------------------------------------------------------------------- */
function getSectionTitleById(sectionId) {
  const found = TRACKED_SECTIONS.find((sec) => sec.id === sectionId);
  return found ? found.label : "Dados do Agente";
}

function updateActiveSectionIndicator(sectionId) {
  const cleanId = TRACKED_SECTIONS.some((sec) => sec.id === sectionId)
    ? sectionId
    : "dados-agente";
  state.activeSectionId = cleanId;

  const indicatorEl =
    document.getElementById("secao-atual-topo") ||
    document.getElementById("secao-ativa-nome");
  if (indicatorEl) {
    indicatorEl.textContent = getSectionTitleById(cleanId);
  }

  const navLinks = document.querySelectorAll(".topo .abas a.aba-btn[href^='#']");
  navLinks.forEach((link) => {
    const hrefId = (link.getAttribute("href") || "").replace(/^#/, "");
    link.classList.toggle("aba-btn-ativa", hrefId === cleanId);
  });

  const navButtons = document.querySelectorAll(".topo .abas .aba-btn[data-secao-alvo]");
  navButtons.forEach((btn) => {
    const target = btn.dataset.secaoAlvo || "";
    const isCurrent = target === cleanId;
    btn.classList.toggle("aba-btn-ativa", isCurrent);
    btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
  });
}

function showOnlySection(sectionId) {
  const targetId = TRACKED_SECTIONS.some((sec) => sec.id === sectionId)
    ? sectionId
    : "dados-agente";

  const sections = document.querySelectorAll("main.container > section.secao");
  sections.forEach((sec) => {
    sec.classList.add("secao-interna-isolada");
    sec.hidden = sec.id !== targetId;
  });

  updateActiveSectionIndicator(targetId);
  sendPresenceHeartbeat();
}

function navigateToSection(sectionId, updateHash = true) {
  const targetId = TRACKED_SECTIONS.some((sec) => sec.id === sectionId)
    ? sectionId
    : "dados-agente";

  showOnlySection(targetId);

  if (updateHash) {
    try {
      history.replaceState(null, "", `#${targetId}`);
    } catch {
      window.location.hash = targetId;
    }
  }

  window.scrollTo({ top: 0, behavior: "smooth" });
}

function syncActiveSectionFromScroll() {
  showOnlySection(state.activeSectionId || "dados-agente");
}

function scheduleScrollSectionSync() {
  if (state.scrollRafId !== null) return;
  state.scrollRafId = window.requestAnimationFrame(() => {
    state.scrollRafId = null;
    syncActiveSectionFromScroll();
  });
}

/* --------------------------------------------------------------------------
   Tema Dinâmico por Afinidade de Nen
   -------------------------------------------------------------------------- */
function normalizeNenCategory(rawValue) {
  if (typeof rawValue !== "string") return "";
  const key = rawValue
    .trim()
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");
  return Object.prototype.hasOwnProperty.call(NEN_CATEGORIES_MAP, key)
    ? NEN_CATEGORIES_MAP[key]
    : "";
}

function detectNenCategoryFromDom() {
  const candidates = Array.from(document.querySelectorAll("select, input")).filter((el) => {
    if (!el || el.closest("#login-firebase")) return false;
    const textBlob = `${el.id || ""} ${el.name || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
    return textBlob.includes("nen") || textBlob.includes("afinidade") || textBlob.includes("categoria");
  });

  for (let i = 0; i < candidates.length; i += 1) {
    const normalized = normalizeNenCategory(candidates[i].value || "");
    if (normalized) return normalized;
  }

  const allSelects = Array.from(document.querySelectorAll("select")).filter(
    (sel) => !sel.closest("#login-firebase")
  );
  for (let i = 0; i < allSelects.length; i += 1) {
    const sel = allSelects[i];
    const normalized = normalizeNenCategory(sel.value || "");
    if (normalized) return normalized;

    const optionTexts = Array.from(sel.options || []).map((opt) =>
      normalizeNenCategory(opt.value || opt.textContent || "")
    );
    if (optionTexts.filter(Boolean).length >= 3) {
      return "";
    }
  }

  return "";
}

function highlightNenAffinityRow(categoryKey) {
  const rows = document.querySelectorAll(".tabela-nen tbody tr");
  rows.forEach((tr) => {
    const firstCellText = normalizeNenCategory(tr.cells?.[0]?.textContent || "");
    tr.classList.toggle("nen-linha-ativa", Boolean(categoryKey && firstCellText === categoryKey));
  });
}

function applyNenCategoryTheme(categoryKey) {
  const cleanCategory = normalizeNenCategory(categoryKey);
  state.nenCategory = cleanCategory;

  const htmlEl = document.documentElement;
  if (cleanCategory) {
    htmlEl.setAttribute("data-nen-categoria", cleanCategory);
  } else {
    htmlEl.removeAttribute("data-nen-categoria");
  }

  highlightNenAffinityRow(cleanCategory);
  updateNenHexagonDiagram(cleanCategory);
}

function syncNenThemeFromSheet(immediate = false) {
  const runSync = () => {
    state.themeRafId = null;
    const detected = detectNenCategoryFromDom();
    applyNenCategoryTheme(detected);
  };

  if (immediate) {
    if (state.themeRafId !== null) {
      window.cancelAnimationFrame(state.themeRafId);
      state.themeRafId = null;
    }
    runSync();
    return;
  }

  if (state.themeRafId !== null) return;
  state.themeRafId = window.requestAnimationFrame(runSync);
}

/* --------------------------------------------------------------------------
   Cálculo Automático da Tabela de Perícias
   -------------------------------------------------------------------------- */
function parseAttrBonusFromTag(attrText) {
  const cleanKey = sanitizeSingleLine(String(attrText ?? ""), 30)
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  const inputId = Object.prototype.hasOwnProperty.call(ATTR_LABEL_TO_INPUT_ID, cleanKey)
    ? ATTR_LABEL_TO_INPUT_ID[cleanKey]
    : "";

  if (!inputId) return 0;
  const attrInput = document.getElementById(inputId);
  if (!attrInput) return 0;

  const parsed = Number(String(attrInput.value ?? "0").replace(",", "."));
  return Number.isFinite(parsed) ? Math.trunc(parsed) : 0;
}

function parseGradeBonus(selectEl) {
  if (!selectEl) return 0;
  const raw = String(selectEl.value ?? "")
    .trim()
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  if (Object.prototype.hasOwnProperty.call(SKILL_GRADE_BONUS, raw)) {
    return SKILL_GRADE_BONUS[raw];
  }

  const selectedText = String(selectEl.options?.[selectEl.selectedIndex]?.textContent ?? "")
    .trim()
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  for (const [gradeKey, bonus] of Object.entries(SKILL_GRADE_BONUS)) {
    if (selectedText.startsWith(gradeKey)) {
      return bonus;
    }
  }
  return 0;
}

function recalculateSkillsTable() {
  recalculateAutoStatusValues();
  const isOverloaded = evaluateOverloadState();

  const rows = document.querySelectorAll("#tabela-pericias tbody tr");
  rows.forEach((row) => {
    const cells = row.cells;
    if (!cells || cells.length < 2) return;

    const hasThreeOrMoreCols = cells.length >= 3;
    const skillNameText = hasThreeOrMoreCols
      ? String(cells[1]?.textContent || cells[0]?.textContent || "")
      : String(cells[0]?.textContent || "");
    const attrSourceText = hasThreeOrMoreCols
      ? String(cells[2]?.textContent || cells[1]?.textContent || "")
      : String(cells[1]?.textContent || "");

    const hasOverloadAsterisk = skillNameText.includes("*");
    const overloadPenalty = isOverloaded && hasOverloadAsterisk ? OVERLOAD_SKILL_PENALTY : 0;

    const attrBonus = parseAttrBonusFromTag(attrSourceText);
    const selectEl = row.querySelector("select");
    const gradeBonus = parseGradeBonus(selectEl);

    const numberInputs = Array.from(row.querySelectorAll('input[type="number"]'));
    if (!numberInputs.length) return;

    const totalInput = numberInputs[numberInputs.length - 1];
    const extraInputs = numberInputs.slice(0, -1);

    let extrasSum = 0;
    extraInputs.forEach((inp) => {
      if (inp === totalInput) return;
      const val = Number(String(inp.value ?? "0").replace(",", "."));
      if (Number.isFinite(val)) {
        extrasSum += Math.trunc(val);
      }
    });

    const computedTotal = attrBonus + gradeBonus + extrasSum + overloadPenalty;
    totalInput.value = String(computedTotal);
  });
}

/* --------------------------------------------------------------------------
   Persistência Offline/Local Temporária + LGPD
   -------------------------------------------------------------------------- */
function loadCookieConsent() {
  try {
    state.cookieConsentAccepted = localStorage.getItem(STORAGE_KEYS.COOKIE_CONSENT) === "accepted";
  } catch {
    state.cookieConsentAccepted = false;
  }
  renderCookieBanner();
}

function acceptCookieConsent() {
  state.cookieConsentAccepted = true;
  try {
    localStorage.setItem(STORAGE_KEYS.COOKIE_CONSENT, "accepted");
  } catch {
    // Ignora falha de armazenamento
  }
  renderCookieBanner();
}

function toggleLgpdDetails() {
  const panel = firstEl("rodape-painel-lgpd", "lgpd-detalhes-painel");
  const btn = firstEl("btn-rodape-detalhes", "btn-lgpd-detalhes");
  if (!panel || !btn) return;
  const willOpen = panel.hidden;
  panel.hidden = !willOpen;
  btn.setAttribute("aria-expanded", willOpen ? "true" : "false");
  btn.textContent = willOpen ? "Ocultar detalhes" : "Detalhes LGPD";
}

function renderCookieBanner() {
  const banner = document.getElementById("lgpd-banner");
  if (!banner) return;
  banner.hidden = state.cookieConsentAccepted;
}

function saveLocalSheet(data) {
  if (!state.offlineMode) return;
  try {
    const serialized = JSON.stringify(data);
    if (serialized.length > 500000) return;
    sessionStorage.setItem(getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET), serialized);
  } catch {
    // Ignora falha de armazenamento
  }
}

function loadLocalSheet() {
  try {
    const raw = sessionStorage.getItem(getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET));
    if (!raw || raw.length > 500000) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function clearLocalSheet() {
  try {
    sessionStorage.removeItem(getSessionScopedKey(STORAGE_KEYS.LOCAL_SHEET));
  } catch {
    // Ignora falha de armazenamento
  }
}

/* --------------------------------------------------------------------------
   Controle de Tela de Entrada vs Ficha
   -------------------------------------------------------------------------- */
function setEntradaStatus(message) {
  const el = document.getElementById("entrada-status");
  if (!el) return;
  el.textContent = sanitizeSingleLine(message, 360);
}

function updateEntryScreenVisibility() {
  const entradaScreen = document.getElementById("entrada-screen");
  const appFicha = document.getElementById("app-ficha");
  const hasActiveSession = Boolean(state.user) || Boolean(state.offlineMode);

  if (entradaScreen) {
    entradaScreen.hidden = hasActiveSession;
  }
  if (appFicha) {
    appFicha.hidden = !hasActiveSession;
  }

  renderSiteReleaseNotesBanner();
  renderTopTicketHud();
}

async function enterOfflineMode() {
  if (state.user && state.auth && state.firebaseModules) {
    try {
      const { signOut } = state.firebaseModules.authMod;
      await signOut(state.auth);
    } catch {
      // Ignora erro ao sair antes de entrar offline
    }
  }

  resetIsolatedSessionState({ keepOffline: true, rotateSessionId: true });
  loadSupportTicketsLocal();
  updateEntryScreenVisibility();
  updateAuthUI();
  renderGuildShopCatalog();
  renderNenAbilitiesList();
  recalculateSkillsTable();
  syncNenThemeFromSheet(true);
  showOnlySection("dados-agente");
  setStatusBanner(
    "Modo Offline / Local ativo nesta guia: dados ficam apenas nesta sessão e somem ao recarregar/fechar a aba.",
    "info"
  );
}

async function returnToEntryScreen() {
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  if (state.user && state.auth && state.firebaseModules) {
    try {
      const { signOut } = state.firebaseModules.authMod;
      await signOut(state.auth);
    } catch {
      // Continua para limpar estado local da guia
    }
  }

  resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
  clearAuthSensitiveInputs();
  updateEntryScreenVisibility();
  updateAuthUI();
  setEntradaStatus("Sessão encerrada. Escolha como deseja entrar.");
}

/* --------------------------------------------------------------------------
   Firebase Initialization & Authentication
   -------------------------------------------------------------------------- */
async function loadFirebaseModulesWithTimeout(timeoutMs = FIREBASE_INIT_TIMEOUT_MS) {
  const baseUrl = `https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}`;
  const loadPromise = Promise.all([
    import(`${baseUrl}/firebase-app.js`),
    import(`${baseUrl}/firebase-auth.js`),
    import(`${baseUrl}/firebase-firestore.js`)
  ]);

  let timeoutId = null;
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(() => {
      reject(
        Object.assign(
          new Error(`Tempo limite (${Math.round(timeoutMs / 1000)}s) excedido ao carregar o SDK do Firebase.`),
          { code: "init-timeout" }
        )
      );
    }, timeoutMs);
  });

  try {
    return await Promise.race([loadPromise, timeoutPromise]);
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
  }
}

async function initFirebase() {
  setEntradaStatus("Conectando ao Firebase...");
  try {
    const [appMod, authMod, firestoreMod] = await loadFirebaseModulesWithTimeout();

    const app = appMod.initializeApp(FIREBASE_CONFIG);
    const auth = authMod.getAuth(app);
    const db = firestoreMod.getFirestore(app);

    try {
      if (typeof authMod.setPersistence === "function" && authMod.browserSessionPersistence) {
        await authMod.setPersistence(auth, authMod.browserSessionPersistence);
      }
    } catch {
      // Mantém persistência padrão caso o navegador restrinja
    }

    state.auth = auth;
    state.db = db;
    state.firebaseModules = { appMod, authMod, firestoreMod };
    state.firebaseReady = true;

    setEntradaStatus("Pronto! Faça login ou crie uma conta para acessar sua ficha na nuvem.");
    updateAuthUI();

    authMod.onAuthStateChanged(auth, async (user) => {
      if (user) {
        state.user = user;
        state.offlineMode = false;
        clearLocalSheet();
        clearAuthSensitiveInputs();
        loadSupportTicketsLocal();

        if (isCurrentUserAdmin()) {
          state.adminRecentUids = loadRecentAdminUidsFromStorage();
          const savedTarget = loadAdminTargetUidFromStorage();
          state.adminTargetUid = savedTarget && savedTarget !== user.uid ? savedTarget : "";
          state.adminDraftUid = state.adminTargetUid || user.uid;
          state.adminReadOnly = Boolean(state.adminTargetUid);
        } else {
          state.adminTargetUid = "";
          state.adminRecentUids = [];
          state.adminReadOnly = false;
          state.adminActiveCommand = "";
          state.adminAllCommandsActive = false;
          saveAdminTargetUidToStorage("");
        }

        updateEntryScreenVisibility();
        updateAuthUI();
        renderGuildShopCatalog();
        showOnlySection(state.activeSectionId || "dados-agente");
        startPresenceHeartbeat();

        const activeUid = getActiveTargetUid() || user.uid;
        startNoticeRealtimeListener(activeUid);
        await loadSheetFromCloud(activeUid);
        updateAdminBarUI(true);
      } else {
        const wasLoggedIn = Boolean(state.user);
        state.user = null;
        if (wasLoggedIn && !state.offlineMode) {
          resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
        } else {
          stopNoticeRealtimeListener();
          stopPresenceHeartbeat();
          updateAdminBarUI();
        }
        updateEntryScreenVisibility();
        updateAuthUI();
        if (!state.offlineMode) {
          setEntradaStatus("Faça login ou crie uma conta para acessar sua ficha.");
        }
      }
    });
  } catch (err) {
    state.firebaseReady = false;
    const msg = recordTechnicalError("Inicializar Firebase", err);
    setEntradaStatus(msg);
    setStatusBanner(msg, "error");
    updateAuthUI();
  }
}

function mapFirebaseAuthError(err) {
  const code = err && typeof err.code === "string" ? err.code : "";
  switch (code) {
    case "auth/invalid-email":
      return "E-mail inválido. Verifique o endereço digitado.";
    case "auth/missing-password":
    case "auth/invalid-credential":
    case "auth/user-not-found":
    case "auth/wrong-password":
      return "E-mail ou senha incorretos.";
    case "auth/email-already-in-use":
      return "Este e-mail já está cadastrado. Faça login ou use outro e-mail.";
    case "auth/weak-password":
      return "A senha deve ter pelo menos 6 caracteres.";
    case "auth/too-many-requests":
      return "Muitas tentativas seguidas. Aguarde alguns minutos e tente novamente.";
    case "auth/network-request-failed":
      return "Falha de rede ao conectar ao Firebase.";
    default:
      return "Não foi possível concluir a autenticação.";
  }
}

function setAuthMode(mode) {
  state.authMode = mode === "register" ? "register" : "login";
  updateAuthUI();
}

function togglePasswordVisibility() {
  state.showPassword = !state.showPassword;
  updatePasswordVisibilityUI();
}

function getPasswordToggleButton() {
  return (
    document.getElementById("auth-toggle-password") ||
    document.getElementById("btn-toggle-senha")
  );
}

function updatePasswordVisibilityUI() {
  const passwordInput = document.getElementById("auth-password");
  const toggleBtn = getPasswordToggleButton();
  if (passwordInput) {
    passwordInput.type = state.showPassword ? "text" : "password";
  }
  if (toggleBtn) {
    toggleBtn.setAttribute("aria-pressed", state.showPassword ? "true" : "false");
    toggleBtn.textContent = state.showPassword ? "Ocultar" : "Mostrar";
    toggleBtn.setAttribute(
      "aria-label",
      state.showPassword ? "Ocultar senha" : "Mostrar senha enquanto digita"
    );
  }
}

function updateAuthUI() {
  const formEl = document.getElementById("auth-form");
  const sessionEl = firstEl("auth-logged-in", "auth-session");
  const offlineBoxEl = document.getElementById("offline-session-box");
  const titleEl = document.getElementById("auth-titulo");
  const submitBtn = firstEl("auth-submit-btn", "btn-auth-submit");
  const switchBtn = firstEl("auth-toggle-mode", "btn-auth-switch");
  const userEmailEl = firstEl("auth-user-email", "auth-usuario-email");
  const deleteConfirmBox = firstEl("auth-delete-confirm-box", "auth-delete-confirm");
  const slotsBar = document.querySelector(".slots-ficha-barra") || document.getElementById("slots-ficha-barra");
  const backupBar = document.querySelector(".ferramentas-backup-barra") || document.getElementById("ferramentas-backup-barra");

  updatePasswordVisibilityUI();

  if (state.user) {
    if (formEl) formEl.hidden = true;
    if (sessionEl) sessionEl.hidden = false;
    if (offlineBoxEl) offlineBoxEl.hidden = true;
    if (slotsBar) slotsBar.hidden = false;
    if (backupBar) backupBar.hidden = false;
    if (userEmailEl) {
      const emailText = state.user.email || state.user.uid;
      renderSafeText(userEmailEl, emailText, 140);
    }
    syncSlotDropdownUI();
    updateAdminBarUI();
    renderUserSupportTickets();
    renderTopTicketHud();
    return;
  }

  if (deleteConfirmBox) deleteConfirmBox.hidden = true;
  state.adminTargetUid = "";
  state.adminRecentUids = [];
  state.adminReadOnly = false;
  state.adminActiveCommand = "";
  state.adminAllCommandsActive = false;
  state.activeNotice = null;
  renderPlayerNoticeBanner();
  updateAdminBarUI();

  if (state.offlineMode) {
    if (formEl) formEl.hidden = true;
    if (sessionEl) sessionEl.hidden = true;
    if (offlineBoxEl) offlineBoxEl.hidden = false;
    if (slotsBar) slotsBar.hidden = true;
    if (backupBar) backupBar.hidden = false;
    if (userEmailEl) {
      userEmailEl.textContent = "Modo Offline / Local";
    }
    renderUserSupportTickets();
    renderTopTicketHud();
    return;
  }

  if (formEl) formEl.hidden = !state.firebaseReady;
  if (sessionEl) sessionEl.hidden = true;
  if (offlineBoxEl) offlineBoxEl.hidden = true;
  if (slotsBar) slotsBar.hidden = true;
  if (backupBar) backupBar.hidden = true;

  if (titleEl) {
    titleEl.textContent =
      state.authMode === "register"
        ? "Criar conta na nuvem"
        : "Entrar na sua conta";
  }
  if (submitBtn) {
    submitBtn.textContent =
      state.authMode === "register" ? "Cadastrar e entrar" : "Entrar";
  }
  if (switchBtn) {
    switchBtn.textContent =
      state.authMode === "register"
        ? "Já tenho conta? Entrar"
        : "Criar nova conta";
  }
  renderUserSupportTickets();
  renderTopTicketHud();
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  if (event && event.isTrusted === false) return;

  if (!state.firebaseReady || !state.auth || !state.firebaseModules) {
    const msg = "Firebase ainda não está pronto. Aguarde ou verifique a conexão.";
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
    return;
  }

  const emailInput = document.getElementById("auth-email");
  const passwordInput = document.getElementById("auth-password");
  const email = sanitizeSingleLine(emailInput ? emailInput.value : "", 160);
  const password = passwordInput ? passwordInput.value : "";

  if (!email || !password) {
    const msg = "Preencha e-mail e senha.";
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
    return;
  }

  const submitBtn = firstEl("auth-submit-btn", "btn-auth-submit");
  if (submitBtn) submitBtn.disabled = true;

  try {
    const {
      signInWithEmailAndPassword,
      createUserWithEmailAndPassword
    } = state.firebaseModules.authMod;

    if (state.authMode === "register") {
      await createUserWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Conta criada e conectada com sucesso!", "success");
    } else {
      await signInWithEmailAndPassword(state.auth, email, password);
      clearAuthSensitiveInputs();
      setStatusBanner("Login realizado com sucesso!", "success");
    }
  } catch (err) {
    const msg = recordTechnicalError(
      state.authMode === "register" ? "Cadastro" : "Login",
      err
    );
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
}

async function handlePasswordReset(event) {
  if (event) {
    event.preventDefault();
    if (event.isTrusted === false) return;
  }

  if (!state.firebaseReady || !state.auth || !state.firebaseModules?.authMod?.sendPasswordResetEmail) {
    const msg = "Firebase ainda não está pronto. Aguarde ou verifique a conexão.";
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
    return;
  }

  const emailInput = document.getElementById("auth-email");
  const email = sanitizeSingleLine(emailInput ? emailInput.value : "", 160);
  if (!email) {
    const msg = "Digite o e-mail no campo de e-mail para enviar o link de redefinição.";
    setStatusBanner(msg, "warning");
    setEntradaStatus(msg);
    if (emailInput) emailInput.focus();
    return;
  }

  const resetBtn = document.getElementById("btn-redefinir-senha");
  if (resetBtn) resetBtn.disabled = true;

  try {
    await state.firebaseModules.authMod.sendPasswordResetEmail(state.auth, email);
    const msg = `Se houver uma conta associada a ${email}, um link de redefinição de senha foi enviado. Verifique caixa de entrada e spam.`;
    setStatusBanner(msg, "success");
    setEntradaStatus(msg);
  } catch (err) {
    const msg = recordTechnicalError("Redefinir Senha", err);
    setStatusBanner(msg, "error");
    setEntradaStatus(msg);
  } finally {
    if (resetBtn) resetBtn.disabled = false;
  }
}

async function handleLogout() {
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  if (state.offlineMode) {
    resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
    clearAuthSensitiveInputs();
    updateEntryScreenVisibility();
    updateAuthUI();
    setEntradaStatus("Sessão offline encerrada nesta guia.");
    return;
  }

  if (!state.firebaseReady || !state.auth || !state.firebaseModules) return;

  try {
    const { signOut } = state.firebaseModules.authMod;
    await signOut(state.auth);
    resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
    clearAuthSensitiveInputs();
    updateEntryScreenVisibility();
    updateAuthUI();
    setEntradaStatus("Você saiu da conta.");
  } catch (err) {
    const msg = recordTechnicalError("Sair da Conta", err);
    setStatusBanner(msg, "error");
  }
}

function openDeleteAccountConfirm() {
  if (!state.user || state.offlineMode) return;
  const box = firstEl("auth-delete-confirm-box", "auth-delete-confirm");
  const warningEl = document.getElementById("auth-delete-aviso");
  if (warningEl) {
    const accountLabel = state.user.email || state.user.uid;
    renderSafeText(
      warningEl,
      `Atenção: esta ação excluirá permanentemente a conta ${accountLabel} e a ficha salva na nuvem, sem possibilidade de recuperação.`,
      240
    );
  }
  if (box) box.hidden = false;
}

function cancelDeleteAccountConfirm() {
  const box = firstEl("auth-delete-confirm-box", "auth-delete-confirm");
  if (box) box.hidden = true;
}

async function handleConfirmDeleteAccount() {
  if (!state.user || state.offlineMode || state.isDeleting) return;
  if (!state.firebaseReady || !state.db || !state.auth || !state.firebaseModules) return;

  state.isDeleting = true;
  const confirmBtn = firstEl("auth-delete-confirm-btn", "btn-confirmar-excluir-conta");
  const cancelBtn = firstEl("auth-delete-cancel-btn", "btn-cancelar-excluir-conta");
  if (confirmBtn) confirmBtn.disabled = true;
  if (cancelBtn) cancelBtn.disabled = true;

  try {
    const uid = state.user.uid;
    const { doc, deleteDoc } = state.firebaseModules.firestoreMod;
    const { deleteUser } = state.firebaseModules.authMod;

    await deleteDoc(doc(state.db, FIRESTORE_COLLECTION, uid));
    await deleteUser(state.auth.currentUser);

    resetIsolatedSessionState({ keepOffline: false, rotateSessionId: true });
    clearAuthSensitiveInputs();
    updateEntryScreenVisibility();
    updateAuthUI();
    setEntradaStatus("Sua conta e sua ficha foram excluídas permanentemente.");
  } catch (err) {
    const code = err && typeof err.code === "string" ? err.code : "";
    const msg = code === "auth/requires-recent-login"
      ? `${recordTechnicalError("Excluir Conta", err)} | Dica: saia e entre novamente antes de excluir.`
      : recordTechnicalError("Excluir Conta", err);
    setStatusBanner(msg, "error");
  } finally {
    state.isDeleting = false;
    if (confirmBtn) confirmBtn.disabled = false;
    if (cancelBtn) cancelBtn.disabled = false;
  }
}

/* --------------------------------------------------------------------------
   Coleta, Higienização e Aplicação dos Dados da Ficha
   -------------------------------------------------------------------------- */
function buildFieldKey(ctrl, index) {
  if (ctrl.id && /^[a-zA-Z0-9_-]{1,64}$/.test(ctrl.id) && !isForbiddenKey(ctrl.id)) {
    return `id:${ctrl.id}`;
  }
  return `idx:${index}`;
}

function collectSheetData() {
  saveCurrentFormIntoActiveSlotMemory();

  const activeId = state.accountSlots.activeSlotId || "slot-1";
  const activeSlot = state.accountSlots.slots[activeId] || { fields: createSafeRecord() };
  const fields = createSafeRecord();

  Object.entries(activeSlot.fields || {}).forEach(([k, v]) => {
    if (isValidFieldKey(k)) {
      fields[k] = v;
    }
  });

  if (state.user && !state.offlineMode) {
    const slotsMeta = {
      activeSlotId: activeId,
      names: createSafeRecord()
    };
    Object.entries(state.accountSlots.slots || {}).forEach(([sId, sVal]) => {
      if (/^[a-zA-Z0-9_-]{1,40}$/.test(sId)) {
        slotsMeta.names[sId] = sanitizeSingleLine(sVal?.name || "Agente", 45);
      }
    });
    fields[MULTI_SLOTS_FIELD_KEY] = JSON.stringify(slotsMeta);

    const presenceStr = buildPresencePayload();
    if (presenceStr) {
      fields[PRESENCE_FIELD_KEY] = presenceStr;
    }

    if (Array.isArray(state.supportTickets) && state.supportTickets.length > 0) {
      fields[SUPPORT_FIELD_KEY] = JSON.stringify(state.supportTickets.slice(0, 10));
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
  let count = 0;

  for (const [key, val] of Object.entries(raw.fields)) {
    if (count >= 1500) break;
    if (!isValidFieldKey(key)) continue;

    if (typeof val === "boolean") {
      cleanFields[key] = val;
      count += 1;
    } else if (typeof val === "string" || typeof val === "number") {
      const limit = key === "id:habilidades-nen-json" ? 30000 : 10000;
      cleanFields[key] = String(val).slice(0, limit);
      count += 1;
    }
  }

  return {
    fields: cleanFields,
    atualizadoEm: new Date().toISOString()
  };
}

function applySheetData(data, isInitialLoad = false) {
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const rawFields = data && data.fields && typeof data.fields === "object" ? data.fields : null;
  if (!rawFields) {
    if (isInitialLoad) {
      captureBaselineFields(createSafeRecord());
    }
    state.activeNotice = null;
    renderPlayerNoticeBanner();
    parseAbilitiesFromHiddenInput();
    renderNenAbilitiesList();
    recalculateSkillsTable();
    syncNenThemeFromSheet(true);
    return;
  }

  const cleanFields = createSafeRecord();
  Object.entries(rawFields).forEach(([k, v]) => {
    if (isValidFieldKey(k)) {
      cleanFields[k] = v;
    }
  });

  state.activeNotice = parseActiveNoticeFromFields(cleanFields);
  scheduleNoticeExpiryCheck();
  renderPlayerNoticeBanner();

  const syncedTickets = parseSupportTicketsFromFields(cleanFields, getActiveTargetUid());
  if (syncedTickets.length > 0) {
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

  if (isInitialLoad) {
    captureBaselineFields(cleanFields);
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
    if (!isValidFieldKey(key) || !Object.prototype.hasOwnProperty.call(cleanFields, key)) {
      return;
    }

    const val = cleanFields[key];
    if (ctrl.type === "checkbox") {
      ctrl.checked = Boolean(val);
    } else if (typeof val === "string" || typeof val === "number") {
      ctrl.value = normalizeControlValue(ctrl, String(val));
    }
  });

  parseAbilitiesFromHiddenInput();
  renderNenAbilitiesList();
  recalculateSkillsTable();
  syncNenThemeFromSheet(true);
  applySheetReadOnlyState();
}

function resetSheetFieldsToDefault() {
  const mainEl = document.querySelector("main.container");
  if (!mainEl) return;

  const controls = mainEl.querySelectorAll("input, select, textarea");
  controls.forEach((ctrl) => {
    if (!ctrl || ctrl.closest("#login-firebase")) return;
    if (ctrl.id === "suporte-mensagem") return;
    if (ctrl.type === "checkbox") {
      ctrl.checked = ctrl.id === "auto-calc-status";
    } else if (ctrl.tagName === "SELECT") {
      ctrl.selectedIndex = 0;
    } else {
      ctrl.value = Object.prototype.hasOwnProperty.call(NUMERIC_BOUNDS, ctrl.id || "")
        ? NUMERIC_BOUNDS[ctrl.id].fallback
        : "";
    }
  });

  state.nenAbilities = [];
  state.lastAbilityFeedback = createSafeRecord();
  syncAbilitiesToHiddenInput();
  renderNenAbilitiesList();
  recalculateSkillsTable();
  syncNenThemeFromSheet(true);
}

/* --------------------------------------------------------------------------
   Firestore Load, Save & Delete (com Fila Serializada e Diagnóstico de Erro)
   -------------------------------------------------------------------------- */
async function loadSheetFromCloud(targetUid = "") {
  const uid = sanitizeTargetUid(targetUid) || (state.user ? state.user.uid : "");
  if (!state.firebaseReady || !state.db || !state.firebaseModules || !uid) return;

  try {
    const { doc, getDoc } = state.firebaseModules.firestoreMod;
    const docRef = doc(state.db, FIRESTORE_COLLECTION, uid);
    const snap = await getDoc(docRef);

    resetSheetFieldsToDefault();

    if (snap.exists()) {
      const data = snap.data() || {};
      const fields = data.fields && typeof data.fields === "object" ? data.fields : createSafeRecord();

      if (uid === state.user?.uid && typeof fields[MULTI_SLOTS_FIELD_KEY] === "string") {
        try {
          const meta = JSON.parse(fields[MULTI_SLOTS_FIELD_KEY]);
          if (meta && typeof meta === "object" && meta.names && typeof meta.names === "object") {
            const nextSlots = createSafeRecord();
            Object.entries(meta.names).forEach(([sId, sName]) => {
              if (/^[a-zA-Z0-9_-]{1,40}$/.test(sId)) {
                nextSlots[sId] = {
                  name: sanitizeSingleLine(String(sName || "Agente"), 45) || "Agente",
                  fields: createSafeRecord()
                };
              }
            });
            const activeSlotId =
              typeof meta.activeSlotId === "string" && Object.prototype.hasOwnProperty.call(nextSlots, meta.activeSlotId)
                ? meta.activeSlotId
                : Object.keys(nextSlots)[0] || "slot-1";

            if (!Object.prototype.hasOwnProperty.call(nextSlots, activeSlotId)) {
              nextSlots[activeSlotId] = { name: "Agente Principal", fields: createSafeRecord() };
            }

            nextSlots[activeSlotId].fields = fields;
            state.accountSlots = {
              activeSlotId,
              slots: nextSlots
            };
          }
        } catch {
          state.accountSlots = {
            activeSlotId: "slot-1",
            slots: { "slot-1": { name: "Agente Principal", fields } }
          };
        }
      } else {
        state.accountSlots = {
          activeSlotId: "slot-1",
          slots: { "slot-1": { name: "Agente Principal", fields } }
        };
      }

      syncSlotDropdownUI();
      applySheetData(data, true);
      state.lastSavedSnapshot = JSON.stringify(data.fields || {});
      setStatusBanner(
        isCurrentUserAdmin() && uid !== state.user?.uid
          ? `Ficha do UID ${uid} carregada em modo somente leitura.`
          : "Ficha carregada da nuvem.",
        "success"
      );
    } else {
      state.accountSlots = createDefaultAccountSlots();
      syncSlotDropdownUI();
      captureBaselineFields(createSafeRecord());
      state.lastSavedSnapshot = "";
      setStatusBanner(
        isCurrentUserAdmin() && uid !== state.user?.uid
          ? `Nenhuma ficha encontrada na nuvem para o UID ${uid}.`
          : "Nenhuma ficha salva ainda. Preencha os campos para salvar na nuvem.",
        "info"
      );
    }
  } catch (err) {
    const msg = recordTechnicalError("Carregar Ficha", err, `UID: ${uid}`);
    setStatusBanner(msg, "error");
  }
}

async function persistSheet(forceCloud = false) {
  if (isInspectionReadOnlyActive()) {
    return;
  }

  const payload = buildSanitizedCloudPayload();
  const snapshot = JSON.stringify(payload.fields);

  if (state.offlineMode) {
    saveLocalSheet(payload);
    state.lastSavedSnapshot = snapshot;
    if (forceCloud) {
      setStatusBanner("Ficha atualizada na memória desta sessão offline.", "success");
    }
    return;
  }

  if (!state.user || !state.firebaseReady || !state.db || !state.firebaseModules) {
    return;
  }

  if (navigator.onLine === false) {
    const msg = recordTechnicalError("Salvar na Nuvem", {
      code: "offline-browser",
      message: "Navegador sem conexão com a internet."
    });
    setStatusBanner(msg, "warning");
    return;
  }

  if (!forceCloud && snapshot === state.lastSavedSnapshot) {
    return;
  }

  const now = Date.now();
  const elapsed = now - state.lastCloudWriteAt;
  if (!forceCloud && elapsed < MIN_CLOUD_SAVE_INTERVAL_MS) {
    scheduleAutoSave(MIN_CLOUD_SAVE_INTERVAL_MS - elapsed + 100);
    return;
  }

  if (state.isSaving) {
    scheduleAutoSave(900);
    return;
  }

  const targetUid = getActiveTargetUid() || state.user.uid;
  state.isSaving = true;
  state.lastCloudWriteAt = now;

  try {
    await enqueueFirestoreWrite(targetUid, async () => {
      const { doc, setDoc } = state.firebaseModules.firestoreMod;
      const docRef = doc(state.db, FIRESTORE_COLLECTION, targetUid);
      await setDoc(docRef, payload);
    });

    state.lastSavedSnapshot = snapshot;
    captureBaselineFields(payload.fields);
    if (isCurrentUserAdmin()) {
      appendAdminLog(`Salvou ficha de ${targetUid} na nuvem`);
    }
    setStatusBanner(
      isCurrentUserAdmin() && targetUid !== state.user.uid
        ? `Alterações salvas na ficha do UID ${targetUid}.`
        : "Ficha salva na nuvem com sucesso.",
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Salvar Ficha na Nuvem", err, `Destino: ${targetUid}`);
    setStatusBanner(msg, "error");
  } finally {
    state.isSaving = false;
  }
}

async function handleDeleteSheet() {
  if (isInspectionReadOnlyActive()) {
    setStatusBanner("Modo somente leitura ativo: não é possível excluir.", "warning");
    return;
  }

  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
    state.saveTimer = null;
  }

  const clearConfirmBox = firstEl("sheet-clear-confirm-box", "sheet-clear-confirm");
  if (clearConfirmBox) clearConfirmBox.hidden = true;

  if (state.offlineMode) {
    clearLocalSheet();
    state.accountSlots = createDefaultAccountSlots();
    syncSlotDropdownUI();
    resetSheetFieldsToDefault();
    state.lastSavedSnapshot = "";
    setStatusBanner("Ficha local desta sessão limpa com sucesso.", "success");
    return;
  }

  if (!state.user || !state.firebaseReady || !state.db || !state.firebaseModules) {
    setStatusBanner("Entre na sua conta para excluir a ficha.", "error");
    return;
  }

  const targetUid = getActiveTargetUid() || state.user.uid;

  try {
    await enqueueFirestoreWrite(targetUid, async () => {
      const { doc, deleteDoc } = state.firebaseModules.firestoreMod;
      await deleteDoc(doc(state.db, FIRESTORE_COLLECTION, targetUid));
    });

    state.accountSlots = createDefaultAccountSlots();
    syncSlotDropdownUI();
    resetSheetFieldsToDefault();
    captureBaselineFields(createSafeRecord());
    state.lastSavedSnapshot = "";
    if (isCurrentUserAdmin()) {
      appendAdminLog(`Excluiu ficha de ${targetUid} da nuvem`);
    }
    setStatusBanner(
      isCurrentUserAdmin() && targetUid !== state.user.uid
        ? `Ficha do UID ${targetUid} excluída da nuvem.`
        : "Ficha excluída da nuvem com sucesso.",
      "success"
    );
  } catch (err) {
    const msg = recordTechnicalError("Excluir Ficha", err, `Destino: ${targetUid}`);
    setStatusBanner(msg, "error");
  }
}

function scheduleAutoSave(delayMs = 700) {
  if (isInspectionReadOnlyActive()) return;
  if (!state.user && !state.offlineMode) return;
  if (state.saveTimer) {
    clearTimeout(state.saveTimer);
  }
  state.saveTimer = setTimeout(() => {
    state.saveTimer = null;
    persistSheet(false);
  }, delayMs);
}

function setStatusBanner(message, type = "info") {
  const banner = document.getElementById("status-banner");
  if (!banner) return;
  const clean = sanitizeSingleLine(message, 420);
  banner.textContent = clean;
  banner.dataset.statusType = type;
  banner.hidden = !clean;
}

/* --------------------------------------------------------------------------
   Event Listeners & Initialization
   -------------------------------------------------------------------------- */
initGlobalErrorHandlers();

function bindEvents() {
  const btnEntrarOffline = document.getElementById("btn-entrar-offline");
  const btnVoltarEntrada = document.getElementById("btn-voltar-entrada");
  const btnIrLoginNuvem = document.getElementById("btn-ir-login-nuvem");
  const btnSaveSheet = document.getElementById("btn-save-sheet");
  const btnSyncCloud = document.getElementById("auth-sync-btn");

  const supportOpenButtons = [
    document.getElementById("btn-abrir-suporte-entrada"),
    document.getElementById("btn-abrir-suporte"),
    document.getElementById("btn-abrir-suporte-topo"),
    document.getElementById("btn-abrir-suporte-sessao"),
    document.getElementById("btn-abrir-suporte-offline"),
    document.getElementById("btn-abrir-suporte-rodape")
  ].filter(Boolean);

  const btnFecharSuporte = document.getElementById("btn-fechar-suporte");
  const suporteModal = document.getElementById("suporte-modal");
  const suporteForm = document.getElementById("suporte-form");
  const btnCopiarDiagSuporte = firstEl("btn-copiar-suporte", "btn-copiar-diag-suporte");
  const btnAtualizarOnline = document.getElementById("btn-atualizar-online");

  const authForm = document.getElementById("auth-form");
  const switchBtn = firstEl("auth-toggle-mode", "btn-auth-switch");
  const resetPasswordBtn = document.getElementById("btn-redefinir-senha");
  const togglePassBtn = getPasswordToggleButton();
  const logoutBtn = firstEl("auth-logout-btn", "btn-logout");

  const deleteSheetOpenBtn = firstEl("sheet-clear-open-btn", "btn-excluir-ficha");
  const deleteSheetOfflineBtn = document.getElementById("sheet-clear-offline-btn");
  const deleteSheetConfirmBox = firstEl("sheet-clear-confirm-box", "sheet-clear-confirm");
  const deleteSheetConfirmBtn = firstEl("sheet-clear-confirm-btn", "btn-confirmar-excluir-ficha");
  const deleteSheetCancelBtn = firstEl("sheet-clear-cancel-btn", "btn-cancelar-excluir-ficha");

  const deleteAccountBtn = firstEl("auth-delete-open-btn", "btn-excluir-conta");
  const confirmDeleteAccountBtn = firstEl("auth-delete-confirm-btn", "btn-confirmar-excluir-conta");
  const cancelDeleteAccountBtn = firstEl("auth-delete-cancel-btn", "btn-cancelar-excluir-conta");

  const acceptLgpdBtn = firstEl("lgpd-accept-btn", "btn-lgpd-aceitar");
  const lgpdDetailsBtn = firstEl("btn-rodape-detalhes", "btn-lgpd-detalhes");

  const slotSelect = document.getElementById("ficha-slot-select");
  const btnNovaFicha = firstEl("btn-novo-slot-ficha", "btn-nova-ficha");
  const btnRemoverSlot = firstEl("btn-excluir-slot-ficha", "btn-remover-slot");
  const btnExportJson = firstEl("btn-exportar-json-usuario", "btn-exportar-json");
  const btnImportJson = firstEl("btn-importar-json-usuario", "btn-importar-json");
  const inputImportJsonFile = firstEl("input-arquivo-json-usuario", "input-importar-json-file");
  const btnPrintSheet = firstEl("btn-imprimir-ficha-pdf", "btn-imprimir-ficha");

  const btnAddHab = firstEl("btn-adicionar-habilidade", "btn-adicionar-hab");
  const btnGuildaGastar = firstEl("btn-guilda-gastar-moedas", "btn-guilda-gastar");

  if (btnEntrarOffline) btnEntrarOffline.addEventListener("click", enterOfflineMode);
  if (btnVoltarEntrada) btnVoltarEntrada.addEventListener("click", returnToEntryScreen);
  if (btnIrLoginNuvem) btnIrLoginNuvem.addEventListener("click", returnToEntryScreen);
  if (btnSaveSheet) {
    btnSaveSheet.addEventListener("click", () => persistSheet(true));
  }
  if (btnSyncCloud) {
    btnSyncCloud.addEventListener("click", () => persistSheet(true));
  }

  supportOpenButtons.forEach((btn) => {
    btn.addEventListener("click", openSupportModal);
  });

  if (btnFecharSuporte) btnFecharSuporte.addEventListener("click", closeSupportModal);
  if (suporteModal) {
    suporteModal.addEventListener("click", (e) => {
      if (e.target === suporteModal) closeSupportModal();
    });
  }
  if (suporteForm) suporteForm.addEventListener("submit", handleSupportFormSubmit);
  if (btnCopiarDiagSuporte) btnCopiarDiagSuporte.addEventListener("click", handleCopySupportDiagnostic);
  if (btnAtualizarOnline) {
    btnAtualizarOnline.addEventListener("click", () => {
      refreshAdminOnlineUsersTable();
      refreshAdminSupportInbox();
    });
  }

  if (authForm) authForm.addEventListener("submit", handleAuthSubmit);
  if (switchBtn) {
    switchBtn.addEventListener("click", () => {
      setAuthMode(state.authMode === "login" ? "register" : "login");
    });
  }
  if (resetPasswordBtn) {
    resetPasswordBtn.addEventListener("click", handlePasswordReset);
  }
  if (togglePassBtn) togglePassBtn.addEventListener("click", togglePasswordVisibility);
  if (logoutBtn) logoutBtn.addEventListener("click", handleLogout);

  if (deleteSheetOpenBtn) {
    deleteSheetOpenBtn.addEventListener("click", () => {
      if (deleteSheetConfirmBox) {
        deleteSheetConfirmBox.hidden = !deleteSheetConfirmBox.hidden;
      } else {
        handleDeleteSheet();
      }
    });
  }
  if (deleteSheetOfflineBtn) {
    deleteSheetOfflineBtn.addEventListener("click", handleDeleteSheet);
  }
  if (deleteSheetConfirmBtn) {
    deleteSheetConfirmBtn.addEventListener("click", handleDeleteSheet);
  }
  if (deleteSheetCancelBtn) {
    deleteSheetCancelBtn.addEventListener("click", () => {
      if (deleteSheetConfirmBox) deleteSheetConfirmBox.hidden = true;
    });
  }

  if (deleteAccountBtn) deleteAccountBtn.addEventListener("click", openDeleteAccountConfirm);
  if (confirmDeleteAccountBtn) confirmDeleteAccountBtn.addEventListener("click", handleConfirmDeleteAccount);
  if (cancelDeleteAccountBtn) cancelDeleteAccountBtn.addEventListener("click", cancelDeleteAccountConfirm);
  if (acceptLgpdBtn) acceptLgpdBtn.addEventListener("click", acceptCookieConsent);
  if (lgpdDetailsBtn) lgpdDetailsBtn.addEventListener("click", toggleLgpdDetails);

  if (slotSelect) {
    slotSelect.addEventListener("change", () => handleSwitchAccountSlot(slotSelect.value));
  }
  if (btnNovaFicha) btnNovaFicha.addEventListener("click", handleCreateNewAccountSlot);
  if (btnRemoverSlot) btnRemoverSlot.addEventListener("click", handleDeleteCurrentAccountSlot);
  if (btnExportJson) btnExportJson.addEventListener("click", handleUserExportJson);
  if (btnImportJson && inputImportJsonFile) {
    btnImportJson.addEventListener("click", () => {
      if (isInspectionReadOnlyActive()) {
        setStatusBanner("Desative 'Somente leitura' antes de importar uma ficha.", "warning");
        return;
      }
      inputImportJsonFile.click();
    });
    inputImportJsonFile.addEventListener("change", handleUserImportJsonFile);
  }
  if (btnPrintSheet) {
    btnPrintSheet.addEventListener("click", () => window.print());
  }

  if (btnAddHab) btnAddHab.addEventListener("click", handleAddNenAbility);

  if (btnGuildaGastar) {
    btnGuildaGastar.addEventListener("click", () => {
      const valEl = document.getElementById("guilda-gasto-valor");
      const reasonEl = document.getElementById("guilda-gasto-motivo");
      const amount = Math.trunc(Number(valEl?.value) || 0);
      const reason = sanitizeSingleLine(reasonEl?.value || "Gasto avulso", 80) || "Gasto avulso";
      if (amount <= 0) {
        setStatusBanner("Informe um valor maior que 0 para gastar moedas.", "warning");
        return;
      }
      if (spendGuildCoins(amount, reason)) {
        if (valEl) valEl.value = "";
        if (reasonEl) reasonEl.value = "";
      }
    });
  }

  document.querySelectorAll(".nen-node[data-nen-node]").forEach((nodeEl) => {
    nodeEl.addEventListener("click", () => {
      const cat = nodeEl.getAttribute("data-nen-node") || "";
      if (!cat || !NEN_LABELS[cat]) return;
      const allSelects = Array.from(document.querySelectorAll("select")).filter(
        (sel) => !sel.closest("#login-firebase")
      );
      for (let i = 0; i < allSelects.length; i += 1) {
        const sel = allSelects[i];
        const matchingOption = Array.from(sel.options || []).find(
          (opt) => normalizeNenCategory(opt.value || opt.textContent || "") === cat
        );
        if (matchingOption && !isInspectionReadOnlyActive()) {
          sel.value = matchingOption.value;
          sel.dispatchEvent(new Event("change", { bubbles: true }));
          break;
        }
      }
      applyNenCategoryTheme(cat);
    });
  });

  const navLinks = document.querySelectorAll(".topo .abas a.aba-btn[href^='#']");
  navLinks.forEach((link) => {
    link.addEventListener("click", (event) => {
      const href = link.getAttribute("href") || "";
      const targetId = href.replace(/^#/, "");
      if (!TRACKED_SECTIONS.some((sec) => sec.id === targetId)) return;
      event.preventDefault();
      navigateToSection(targetId, true);
    });
  });

  const navButtons = document.querySelectorAll(".topo .abas .aba-btn[data-secao-alvo]");
  navButtons.forEach((btn) => {
    btn.addEventListener("click", (event) => {
      const targetId = btn.dataset.secaoAlvo || "";
      if (!TRACKED_SECTIONS.some((sec) => sec.id === targetId)) return;
      event.preventDefault();
      navigateToSection(targetId, true);
    });
  });

  window.addEventListener("hashchange", () => {
    const hashId = (window.location.hash || "").replace(/^#/, "");
    if (TRACKED_SECTIONS.some((sec) => sec.id === hashId)) {
      showOnlySection(hashId);
    }
  });

  window.addEventListener("scroll", scheduleScrollSectionSync, { passive: true });
  window.addEventListener("resize", scheduleScrollSectionSync, { passive: true });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      renderTopTicketHud();
      if (state.user && !state.offlineMode) {
        sendPresenceHeartbeat();
        if (isCurrentUserAdmin()) {
          refreshAdminOnlineUsersTable();
          refreshAdminSupportInbox();
        }
      }
    }
  });

  window.addEventListener("beforeunload", () => {
    if (isInspectionReadOnlyActive()) return;
    if (state.offlineMode) {
      saveLocalSheet(buildSanitizedCloudPayload());
    }
  });

  const mainEl = document.querySelector("main.container");
  if (mainEl) {
    const handleSheetMutation = (event) => {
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
        applySheetReadOnlyState();
        return;
      }

      if (target.id === "rank-val") {
        target.value = normalizeRankValue(target.value);
      } else if (target.type === "number") {
        const cleanNum = normalizeNumericValue(target.id || "", target.value);
        if (cleanNum !== "" && target.value !== cleanNum) {
          target.value = cleanNum;
        }
      }

      recalculateSkillsTable();
      syncNenThemeFromSheet(false);
      if (isCurrentUserAdmin()) {
        syncAdminQuickInputsFromSheet();
        if (state.adminActiveCommand === "/diff") {
          handleAdminShowDiff();
        }
      }
      scheduleAutoSave();
    };

    mainEl.addEventListener("input", handleSheetMutation);
    mainEl.addEventListener("change", handleSheetMutation);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initConsoleSecurityGuard();
  hardenExternalLinks();
  resetIsolatedSessionState({ keepOffline: false, rotateSessionId: false });
  loadSupportTicketsLocal();
  loadCookieConsent();
  bindEvents();
  ensureSiteReleaseNotesBannerElement();
  ensureAdminSupportInboxElement();
  ensureTopTicketHudElement();
  renderSiteReleaseNotesBanner();
  renderGuildShopCatalog();
  renderNenAbilitiesList();
  renderUserSupportTickets();
  renderTopTicketHud();
  startTicketLiveClock();

  const initialHashId = (window.location.hash || "").replace(/^#/, "");
  const initialSectionId = TRACKED_SECTIONS.some((sec) => sec.id === initialHashId)
    ? initialHashId
    : "dados-agente";
  showOnlySection(initialSectionId);

  recalculateSkillsTable();
  syncNenThemeFromSheet(true);
  updateEntryScreenVisibility();
  updateAuthUI();
  updateAdminBarUI();
  initFirebase();
});
