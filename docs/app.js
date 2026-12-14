/**
 * Antigravity Bridge client (GitHub Pages PWA).
 * Stores zero secrets in code. Session tokens live strictly in sessionStorage.
 * All DOM updates use textContent / createElement (zero dangerous HTML sinks).
 */

import { renderSafeMarkdown } from './markdown.js';

const STORAGE_BRIDGE_URL_KEY = 'ag_bridge_url';
const STORAGE_DEVICE_TOKEN_KEY = 'ag_bridge_device_token';
const STORAGE_MODEL_KEY = 'ag_bridge_model';
const SESSION_TOKEN_KEY = 'ag_bridge_session';
const SESSION_USER_KEY = 'ag_bridge_user';

const SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const SAFE_USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const POLL_RUNNING_MS = 2500;
const POLL_IDLE_MS = 12000;
const DEFAULT_MODEL = 'gemini-4-neon-high';

const MODEL_LABELS = Object.freeze({
  'gemini-4-neon-xhigh': 'Gemini 4 Neon · XHigh',
  'gemini-4-neon-high': 'Gemini 4 Neon · High',
  'gemini-4-neon-medium': 'Gemini 4 Neon · Medium',
  'gemini-4-neon-low': 'Gemini 4 Neon · Low',
  'claude-opus-5-5-medium': 'Claude Opus 5.5 · Medium',
  'gemini-4-hydrogen-tiered-high': 'Gemini 4 Hydrogen · High',
  'gemini-4-hydrogen-medium': 'Gemini 4 Hydrogen · Medium',
  pro: 'Auto · Pro',
  flash: 'Auto · Flash',
  flash_lite: 'Auto · Flash Lite',
});

function sanitizeToken(value) {
  if (typeof value !== 'string' || !SAFE_TOKEN_RE.test(value)) {
    throw new Error('Некорректный формат токена от сервера.');
  }
  return value.replaceAll(/[^A-Za-z0-9_-]/g, '');
}

function sanitizeUsername(value) {
  if (typeof value !== 'string' || !SAFE_USERNAME_RE.test(value)) {
    throw new Error('Некорректный формат имени пользователя от сервера.');
  }
  return value.replaceAll(/[^A-Za-z0-9._-]/g, '');
}

function resolveTrustedModel(value) {
  for (const key of Object.keys(MODEL_LABELS)) {
    if (key === value) {
      return key;
    }
  }
  return DEFAULT_MODEL;
}

function formatModelLabel(modelId) {
  if (!modelId) {
    return '';
  }
  if (Object.hasOwn(MODEL_LABELS, modelId)) {
    return MODEL_LABELS[modelId];
  }
  return String(modelId);
}

const state = {
  bridgeUrl: '',
  sessionToken: '',
  username: '',
  challengeToken: '',
  selectedModel: DEFAULT_MODEL,
  conversations: [],
  activeConversationId: null,
  activeRunState: 'RUN_STATE_IDLE',
  pollTimer: null,
  deferredInstallPrompt: null,
};

const el = {
  authScreen: document.getElementById('auth-screen'),
  appScreen: document.getElementById('app-screen'),
  authError: document.getElementById('auth-error'),
  authInfo: document.getElementById('auth-info'),
  appError: document.getElementById('app-error'),
  loginForm: document.getElementById('login-form'),
  totpForm: document.getElementById('totp-form'),
  bridgeUrlInput: document.getElementById('bridge-url'),
  usernameInput: document.getElementById('username'),
  passwordInput: document.getElementById('password'),
  totpCodeInput: document.getElementById('totp-code'),
  rememberDeviceInput: document.getElementById('remember-device'),
  loginSubmit: document.getElementById('login-submit'),
  totpSubmit: document.getElementById('totp-submit'),
  totpBack: document.getElementById('totp-back'),
  sidebar: document.getElementById('sidebar'),
  drawerBackdrop: document.getElementById('drawer-backdrop'),
  menuBtn: document.getElementById('menu-btn'),
  newChatBtn: document.getElementById('new-chat-btn'),
  refreshListBtn: document.getElementById('refresh-list-btn'),
  logoutBtn: document.getElementById('logout-btn'),
  logoutAllBtn: document.getElementById('logout-all-btn'),
  userBadge: document.getElementById('user-badge'),
  conversationList: document.getElementById('conversation-list'),
  chatTitle: document.getElementById('chat-title'),
  runStateDot: document.getElementById('run-state-dot'),
  runStateBadge: document.getElementById('run-state-badge'),
  modelSelect: document.getElementById('model-select'),
  archiveChatBtn: document.getElementById('archive-chat-btn'),
  messagesContainer: document.getElementById('messages-container'),
  composerForm: document.getElementById('composer-form'),
  promptInput: document.getElementById('prompt-input'),
  sendBtn: document.getElementById('send-btn'),
  pwaInstallBox: document.getElementById('pwa-install-box'),
  pwaInstallBtn: document.getElementById('pwa-install-btn'),
  pwaIosHint: document.getElementById('pwa-ios-hint'),
};

function normalizeBridgeUrl(raw) {
  let trimmed = String(raw ?? '').trim();
  while (trimmed.endsWith('/')) {
    trimmed = trimmed.slice(0, -1);
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Введите корректный HTTPS-адрес моста.');
  }

  const isLocal =
    parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
    throw new Error('Разрешён только защищённый HTTPS.');
  }
  return parsed.origin;
}

function showAlert(node, message) {
  if (!message) {
    node.textContent = '';
    node.classList.add('hidden');
    return;
  }
  node.textContent = message;
  node.classList.remove('hidden');
}

function setDrawerOpen(open) {
  el.sidebar.classList.toggle('open', open);
  el.drawerBackdrop.classList.toggle('hidden', !open);
}

function autoResizeComposer() {
  el.promptInput.style.height = 'auto';
  const nextHeight = Math.min(el.promptInput.scrollHeight, 140);
  el.promptInput.style.height = `${Math.max(24, nextHeight)}px`;
}

function isRunningStandalone() {
  return (
    globalThis.matchMedia?.('(display-mode: standalone)').matches === true ||
    globalThis.navigator?.standalone === true
  );
}

function setupPwaInstallUi() {
  if (isRunningStandalone()) {
    el.pwaInstallBox.classList.add('hidden');
    return;
  }

  const ua = globalThis.navigator?.userAgent || '';
  const isIos = /iPhone|iPad|iPod/i.test(ua);
  if (isIos) {
    el.pwaInstallBox.classList.remove('hidden');
    el.pwaIosHint.classList.remove('hidden');
  }

  globalThis.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    state.deferredInstallPrompt = event;
    el.pwaInstallBox.classList.remove('hidden');
    el.pwaInstallBtn.classList.remove('hidden');
    el.pwaIosHint.classList.add('hidden');
  });

  el.pwaInstallBtn.addEventListener('click', async () => {
    if (!state.deferredInstallPrompt) {
      return;
    }
    state.deferredInstallPrompt.prompt();
    try {
      await state.deferredInstallPrompt.userChoice;
    } catch {
      // Ignore dismissed install prompt
    }
    state.deferredInstallPrompt = null;
    el.pwaInstallBox.classList.add('hidden');
  });
}

function registerServiceWorker() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
  }
}

async function apiRequest(path, { method = 'GET', body = null, auth = true } = {}) {
  const headers = {};
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth && state.sessionToken) {
    headers.Authorization = `Bearer ${state.sessionToken}`;
  }

  let response;
  try {
    response = await fetch(`${state.bridgeUrl}${path}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      credentials: 'omit',
      mode: 'cors',
      cache: 'no-store',
    });
  } catch {
    throw new Error('Не удалось подключиться к ПК. Проверьте, что ПК включён и запущен Antigravity 2.');
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }

  if (response.status === 401 && auth) {
    clearSession('Сессия истекла. Войдите снова.');
    throw new Error('Сессия истекла');
  }

  if (!response.ok) {
    throw new Error(payload.error || `Ошибка сервера (${response.status})`);
  }

  return payload;
}

function stopPolling() {
  if (state.pollTimer !== null) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

function scheduleNextPoll() {
  stopPolling();
  if (!state.sessionToken || !state.activeConversationId) {
    return;
  }
  const delay =
    state.activeRunState === 'RUN_STATE_RUNNING' ? POLL_RUNNING_MS : POLL_IDLE_MS;
  state.pollTimer = setTimeout(() => {
    refreshActiveConversation({ silent: true }).catch(() => {});
  }, delay);
}

function clearSession(notice = '') {
  stopPolling();
  state.sessionToken = '';
  state.username = '';
  state.challengeToken = '';
  state.activeConversationId = null;
  state.conversations = [];
  sessionStorage.removeItem(SESSION_TOKEN_KEY);
  sessionStorage.removeItem(SESSION_USER_KEY);

  el.passwordInput.value = '';
  el.totpCodeInput.value = '';
  el.loginForm.classList.remove('hidden');
  el.totpForm.classList.add('hidden');
  el.appScreen.classList.add('hidden');
  el.authScreen.classList.remove('hidden');
  showAlert(el.authError, '');
  showAlert(el.authInfo, notice);
}

function enterApp() {
  el.authScreen.classList.add('hidden');
  el.appScreen.classList.remove('hidden');
  el.userBadge.textContent = `@${state.username}`;
  showAlert(el.appError, '');
  setNewConversationMode();
  loadConversations().catch((err) => showAlert(el.appError, err.message));
}

function formatConversationTitle(conv) {
  return (
    conv?.annotations?.title ||
    conv?.state?.summary ||
    conv?.id?.slice(0, 8) ||
    'Без названия'
  );
}

function formatShortTime(iso) {
  if (!iso) {
    return '';
  }
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) {
    return '';
  }
  return dt.toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function renderConversationList() {
  el.conversationList.replaceChildren();

  if (state.conversations.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'subtitle';
    empty.textContent = 'Переписок пока нет';
    el.conversationList.appendChild(empty);
    return;
  }

  for (const conv of state.conversations) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'conv-item';
    if (conv.id === state.activeConversationId) {
      btn.classList.add('active');
    }

    const titleSpan = document.createElement('span');
    titleSpan.className = 'conv-item-title';
    titleSpan.textContent = formatConversationTitle(conv);

    const metaDiv = document.createElement('div');
    metaDiv.className = 'conv-item-meta';

    const statusSpan = document.createElement('span');
    statusSpan.textContent =
      conv?.state?.runState === 'RUN_STATE_RUNNING' ? '● Работает' : '';

    const timeSpan = document.createElement('span');
    timeSpan.textContent = formatShortTime(conv?.state?.updateTime);

    metaDiv.append(statusSpan, timeSpan);
    btn.append(titleSpan, metaDiv);
    btn.addEventListener('click', () => {
      openConversation(conv.id).catch((err) => showAlert(el.appError, err.message));
    });

    li.appendChild(btn);
    el.conversationList.appendChild(li);
  }
}

function updateRunBadge(runState) {
  state.activeRunState = runState || 'RUN_STATE_IDLE';
  const running = state.activeRunState === 'RUN_STATE_RUNNING';
  el.runStateBadge.textContent = running ? 'Работает…' : 'Готов';
  el.runStateDot.className = `status-dot ${running ? 'dot-running' : 'dot-idle'}`;
}

function createEmptyStateNode() {
  const empty = document.createElement('div');
  empty.className = 'empty-state';

  const img = document.createElement('img');
  img.src = './icon.svg';
  img.alt = '';
  img.width = 44;
  img.height = 44;
  img.className = 'empty-icon';

  const title = document.createElement('p');
  title.className = 'empty-title';
  title.textContent = state.activeConversationId ? 'Запуск агента…' : 'Чем займёмся?';

  const sub = document.createElement('p');
  sub.className = 'empty-sub';
  sub.textContent = state.activeConversationId
    ? 'Ответ скоро появится здесь.'
    : 'Задача сразу появится в Antigravity 2 на вашем ПК.';

  empty.append(img, title, sub);
  return empty;
}

function renderMessages(messages, { forceScroll = false } = {}) {
  const container = el.messagesContainer;
  const distanceFromBottom =
    container.scrollHeight - container.scrollTop - container.clientHeight;
  const shouldAutoScroll = forceScroll || distanceFromBottom < 80;

  container.replaceChildren();

  if (!messages || messages.length === 0) {
    container.appendChild(createEmptyStateNode());
    return;
  }

  for (const msg of messages) {
    const article = document.createElement('article');
    article.className = `msg ${msg.role === 'user' ? 'msg-user' : 'msg-assistant'}`;

    if (msg.content) {
      if (msg.role === 'user') {
        const p = document.createElement('p');
        p.textContent = msg.content;
        article.appendChild(p);
      } else {
        article.appendChild(renderSafeMarkdown(msg.content));
      }
    }

    const hasTools = Array.isArray(msg.tools) && msg.tools.length > 0;
    const hasModel = msg.role === 'assistant' && Boolean(msg.model);
    if (hasTools || hasModel) {
      const metaRow = document.createElement('div');
      metaRow.className = 'msg-meta-row';

      if (hasModel) {
        const modelTag = document.createElement('span');
        modelTag.className = 'model-tag';
        modelTag.textContent = formatModelLabel(msg.model);
        metaRow.appendChild(modelTag);
      }

      if (hasTools) {
        for (const toolName of msg.tools) {
          const chip = document.createElement('span');
          chip.className = 'tool-chip';
          chip.textContent = toolName;
          metaRow.appendChild(chip);
        }
      }

      article.appendChild(metaRow);
    }

    container.appendChild(article);
  }

  if (shouldAutoScroll) {
    container.scrollTop = container.scrollHeight;
  }
}

function setNewConversationMode() {
  stopPolling();
  state.activeConversationId = null;
  el.chatTitle.textContent = 'Новая переписка';
  el.archiveChatBtn.classList.add('hidden');
  updateRunBadge('RUN_STATE_IDLE');
  renderConversationList();
  renderMessages([], { forceScroll: true });
  setDrawerOpen(false);
}

async function loadConversations() {
  const data = await apiRequest('/api/conversations?pageSize=40');
  state.conversations = Array.isArray(data.conversations) ? data.conversations : [];
  renderConversationList();
}

async function openConversation(conversationId) {
  state.activeConversationId = conversationId;
  el.archiveChatBtn.classList.remove('hidden');
  setDrawerOpen(false);
  renderConversationList();
  await refreshActiveConversation({ silent: false, forceScroll: true });
}

async function refreshActiveConversation({ silent = false, forceScroll = false } = {}) {
  if (!state.activeConversationId) {
    return;
  }
  try {
    const data = await apiRequest(`/api/conversations/${state.activeConversationId}`);
    el.chatTitle.textContent = formatConversationTitle(data.conversation);
    updateRunBadge(data.conversation?.state?.runState);
    renderMessages(data.messages, { forceScroll });
    if (!silent) {
      showAlert(el.appError, '');
    }
  } catch (err) {
    if (!silent) {
      showAlert(el.appError, err.message);
    }
  } finally {
    scheduleNextPoll();
  }
}

async function handleLoginSubmit(event) {
  event.preventDefault();
  showAlert(el.authError, '');
  showAlert(el.authInfo, '');

  try {
    state.bridgeUrl = normalizeBridgeUrl(el.bridgeUrlInput.value);
    localStorage.setItem(STORAGE_BRIDGE_URL_KEY, state.bridgeUrl);
  } catch (err) {
    showAlert(el.authError, err.message);
    return;
  }

  el.loginSubmit.disabled = true;
  try {
    const result = await apiRequest('/api/auth/login', {
      method: 'POST',
      auth: false,
      body: {
        username: el.usernameInput.value.trim(),
        password: el.passwordInput.value,
      },
    });
    state.challengeToken = result.challengeToken;
    el.passwordInput.value = '';
    el.loginForm.classList.add('hidden');
    el.totpForm.classList.remove('hidden');
    el.totpCodeInput.value = '';
    el.totpCodeInput.focus();
  } catch (err) {
    showAlert(el.authError, err.message);
  } finally {
    el.loginSubmit.disabled = false;
  }
}

async function handleTotpSubmit(event) {
  event.preventDefault();
  showAlert(el.authError, '');

  el.totpSubmit.disabled = true;
  try {
    const result = await apiRequest('/api/auth/verify-2fa', {
      method: 'POST',
      auth: false,
      body: {
        challengeToken: state.challengeToken,
        code: el.totpCodeInput.value.trim(),
        rememberDevice: Boolean(el.rememberDeviceInput?.checked),
      },
    });
    state.challengeToken = '';
    const cleanSessionToken = sanitizeToken(result.sessionToken);
    const cleanUsername = sanitizeUsername(result.username);
    state.sessionToken = cleanSessionToken;
    state.username = cleanUsername;
    sessionStorage.setItem(SESSION_TOKEN_KEY, cleanSessionToken);
    sessionStorage.setItem(SESSION_USER_KEY, cleanUsername);
    if (result.deviceToken) {
      localStorage.setItem(STORAGE_DEVICE_TOKEN_KEY, sanitizeToken(result.deviceToken));
    } else {
      localStorage.removeItem(STORAGE_DEVICE_TOKEN_KEY);
    }
    el.totpCodeInput.value = '';
    enterApp();
  } catch (err) {
    showAlert(el.authError, err.message);
  } finally {
    el.totpSubmit.disabled = false;
  }
}

async function handleComposerSubmit(event) {
  event.preventDefault();
  showAlert(el.appError, '');
  const text = el.promptInput.value.trim();
  if (!text) {
    return;
  }

  el.sendBtn.disabled = true;
  try {
    const model = resolveTrustedModel(el.modelSelect.value);
    if (!state.activeConversationId) {
      const created = await apiRequest('/api/conversations', {
        method: 'POST',
        body: { model, prompt: text },
      });
      el.promptInput.value = '';
      autoResizeComposer();
      const newId = created?.conversation?.id;
      await loadConversations();
      if (newId) {
        await openConversation(newId);
      }
    } else {
      await apiRequest(`/api/conversations/${state.activeConversationId}/messages`, {
        method: 'POST',
        body: { content: text, model },
      });
      el.promptInput.value = '';
      autoResizeComposer();
      updateRunBadge('RUN_STATE_RUNNING');
      await refreshActiveConversation({ silent: false, forceScroll: true });
    }
  } catch (err) {
    showAlert(el.appError, err.message);
  } finally {
    el.sendBtn.disabled = false;
  }
}

async function handleArchiveCurrent() {
  if (!state.activeConversationId) {
    return;
  }
  try {
    await apiRequest(`/api/conversations/${state.activeConversationId}`, {
      method: 'DELETE',
    });
    setNewConversationMode();
    await loadConversations();
  } catch (err) {
    showAlert(el.appError, err.message);
  }
}

async function handleLogout(allDevices) {
  const endpoint = allDevices ? '/api/auth/logout-all' : '/api/auth/logout';
  const deviceToken = localStorage.getItem(STORAGE_DEVICE_TOKEN_KEY) || undefined;
  try {
    await apiRequest(endpoint, { method: 'POST', body: { deviceToken } });
  } catch {
    // Clear local session regardless of network errors
  }
  localStorage.removeItem(STORAGE_DEVICE_TOKEN_KEY);
  clearSession(
    allDevices ? 'Все сессии и доверенные устройства сброшены.' : 'Вы вышли из системы.',
  );
}

function wireEvents() {
  el.loginForm.addEventListener('submit', handleLoginSubmit);
  el.totpForm.addEventListener('submit', handleTotpSubmit);
  el.totpBack.addEventListener('click', () => {
    state.challengeToken = '';
    el.totpForm.classList.add('hidden');
    el.loginForm.classList.remove('hidden');
    showAlert(el.authError, '');
  });

  el.menuBtn.addEventListener('click', () => setDrawerOpen(true));
  el.drawerBackdrop.addEventListener('click', () => setDrawerOpen(false));
  el.newChatBtn.addEventListener('click', setNewConversationMode);
  el.refreshListBtn.addEventListener('click', () => {
    loadConversations().catch((err) => showAlert(el.appError, err.message));
  });
  el.archiveChatBtn.addEventListener('click', handleArchiveCurrent);
  el.logoutBtn.addEventListener('click', () => handleLogout(false));
  el.logoutAllBtn.addEventListener('click', () => handleLogout(true));
  el.composerForm.addEventListener('submit', handleComposerSubmit);

  el.modelSelect.addEventListener('change', () => {
    const trustedModel = resolveTrustedModel(el.modelSelect.value);
    state.selectedModel = trustedModel;
    el.modelSelect.value = trustedModel;
    localStorage.setItem(STORAGE_MODEL_KEY, trustedModel);
  });

  el.promptInput.addEventListener('input', autoResizeComposer);
  el.promptInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      el.composerForm.requestSubmit();
    }
  });
}

async function tryRestoreSession(savedUrl) {
  try {
    state.bridgeUrl = normalizeBridgeUrl(savedUrl);
  } catch {
    localStorage.removeItem(STORAGE_BRIDGE_URL_KEY);
    localStorage.removeItem(STORAGE_DEVICE_TOKEN_KEY);
    clearSession();
    return;
  }

  const existingToken = sessionStorage.getItem(SESSION_TOKEN_KEY);
  const existingUser = sessionStorage.getItem(SESSION_USER_KEY);
  if (existingToken) {
    state.sessionToken = existingToken;
    state.username = existingUser || '';
    try {
      const me = await apiRequest('/api/auth/me');
      state.username = sanitizeUsername(me.username);
      enterApp();
      return;
    } catch {
      sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  }

  const savedDeviceToken = localStorage.getItem(STORAGE_DEVICE_TOKEN_KEY);
  if (!savedDeviceToken) {
    return;
  }

  try {
    const auto = await apiRequest('/api/auth/device-login', {
      method: 'POST',
      auth: false,
      body: { deviceToken: savedDeviceToken },
    });
    const cleanSessionToken = sanitizeToken(auto.sessionToken);
    const cleanUsername = sanitizeUsername(auto.username);
    state.sessionToken = cleanSessionToken;
    state.username = cleanUsername;
    sessionStorage.setItem(SESSION_TOKEN_KEY, cleanSessionToken);
    sessionStorage.setItem(SESSION_USER_KEY, cleanUsername);
    if (auto.deviceToken) {
      localStorage.setItem(STORAGE_DEVICE_TOKEN_KEY, sanitizeToken(auto.deviceToken));
    }
    enterApp();
  } catch {
    localStorage.removeItem(STORAGE_DEVICE_TOKEN_KEY);
    clearSession();
  }
}

async function boot() {
  registerServiceWorker();
  setupPwaInstallUi();
  wireEvents();

  const savedModel = resolveTrustedModel(localStorage.getItem(STORAGE_MODEL_KEY));
  state.selectedModel = savedModel;
  el.modelSelect.value = savedModel;

  const savedUrl = localStorage.getItem(STORAGE_BRIDGE_URL_KEY) || '';
  el.bridgeUrlInput.value = savedUrl;

  if (savedUrl) {
    await tryRestoreSession(savedUrl);
  }
}

boot().catch(() => clearSession());
