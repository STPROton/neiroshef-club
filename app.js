/* ==========================================================================
   НейроШеф · Закрытый кабинет покупателя v2.0 · Web Crypto AES-256-GCM
   Zero External CDNs · Zero Unencrypted Content in Source
   ========================================================================== */

(() => {
  "use strict";

  const STORAGE_KEY = "ns_club_key_v1";
  const STORAGE_THEME = "ns_club_theme_v1";
  const STORAGE_DEVICE = "ns_club_device_v1";
  const STORAGE_DONE = "ns_club_done_v1";
  const STORAGE_MODE = "ns_club_readmode_v1";
  const STORAGE_EMAIL = "ns_club_saved_email_v1";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const state = {
    activeKey: null,
    masterCryptoKey: null,
    core: null,
    mediaUrls: new Map(),
    mediaLoading: false,
    mediaLoaded: false,
    tab: "start",
    bonusSub: "flow", // flow | vpn | pdf
    device: detectDefaultDevice(),
    readMode: loadReadMode(), // "list" | "wizard"
    stageStepIdx: { "stage-1": 0, "stage-2": 0, "stage-3": 0 },
    flippedImgs: new Set(), // img block keys manually flipped between mobile/pc
    savedEmail: loadString(STORAGE_EMAIL, ""),
    simStep: 0, // 0=open model, 1=pick image tab, 2=pick model, 3=send, 4=done
    simModel: "",
    doneStages: new Set(loadJson(STORAGE_DONE, [])),
    promptsIframeLoaded: false,
  };

  function detectDefaultDevice() {
    const saved = localStorage.getItem(STORAGE_DEVICE);
    if (saved && ["iphone", "android", "pc"].includes(saved)) return saved;
    const ua = navigator.userAgent || "";
    if (/iPhone|iPad|iPod/i.test(ua)) return "iphone";
    if (/Android/i.test(ua)) return "android";
    return "pc";
  }

  function loadReadMode() {
    const saved = localStorage.getItem(STORAGE_MODE);
    if (saved === "list" || saved === "wizard") return saved;
    return "list";
  }

  function loadString(key, fallback = "") {
    try {
      return localStorage.getItem(key) || fallback;
    } catch {
      return fallback;
    }
  }

  function loadJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  function saveJson(key, val) {
    try {
      localStorage.setItem(key, JSON.stringify(val));
    } catch {}
  }

  function isMobileDevice() {
    return state.device === "iphone" || state.device === "android";
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2400);
  }

  async function copyText(txt, okMsg = "Скопировано!") {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(txt);
      } else {
        const ta = document.createElement("textarea");
        ta.value = txt;
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      showToast(okMsg);
    } catch {
      showToast("Выделите и скопируйте текст вручную");
    }
  }

  // ==================== THEME ====================
  function initTheme() {
    const urlTheme = new URLSearchParams(window.location.search).get("theme");
    const saved = localStorage.getItem(STORAGE_THEME);
    const theme = urlTheme === "dark" || urlTheme === "light" ? urlTheme : saved || "dark";
    document.documentElement.setAttribute("data-theme", theme);

    const toggle = () => {
      const cur = document.documentElement.getAttribute("data-theme");
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        localStorage.setItem(STORAGE_THEME, next);
      } catch {}
    };
    $("#gateThemeToggle").addEventListener("click", toggle);
    $("#portalThemeToggle").addEventListener("click", toggle);
  }

  // ==================== KEY NORMALIZATION ====================
  function normalizeKeyInput(raw) {
    const clean = String(raw || "")
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "");
    let body = clean;
    if (body.startsWith("NS")) body = body.slice(2);
    body = body.slice(0, 8);
    if (!body) return clean.startsWith("N") ? clean.slice(0, 2) : "";
    if (body.length <= 4) return `NS-${body}`;
    return `NS-${body.slice(0, 4)}-${body.slice(4, 8)}`;
  }

  function isValidKeyFormat(code) {
    return /^NS-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code);
  }

  // ==================== WEB CRYPTO VAULT ENGINE ====================
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function computeLookupId(keyCode) {
    const data = new TextEncoder().encode("ns-club-id-v1:" + keyCode);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    return bytesToB64Url(hash).slice(0, 16);
  }

  async function unwrapMasterKey(keyCode, wrappedB64, iters) {
    const raw = b64ToBytes(wrappedB64);
    const salt = raw.subarray(0, 16);
    const iv = raw.subarray(16, 28);
    const ctWithTag = raw.subarray(28);

    const passKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(keyCode),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    const derived = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: iters, hash: "SHA-256" },
      passKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const masterRaw = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, derived, ctWithTag);
    return crypto.subtle.importKey("raw", masterRaw, { name: "AES-GCM" }, false, ["decrypt"]);
  }

  async function decryptVaultBytes(masterCryptoKey, encArrayBuffer) {
    const u8 = new Uint8Array(encArrayBuffer);
    const iv = u8.subarray(0, 12);
    const ctWithTag = u8.subarray(12);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv }, masterCryptoKey, ctWithTag);
  }

  async function attemptUnlock(rawCode, silent = false) {
    const code = normalizeKeyInput(rawCode);
    const errEl = $("#gateError");
    if (!silent) errEl.hidden = true;

    if (!window.crypto || !window.crypto.subtle) {
      showGateError("Ваш браузер не поддерживает Web Crypto API. Откройте ссылку по HTTPS в современном браузере.");
      return false;
    }

    if (!isValidKeyFormat(code)) {
      if (!silent) showGateError("Введите полный персональный ключ в формате NS-XXXX-XXXX.");
      return false;
    }

    setUnlockBusy(true);
    try {
      const keysResp = await fetch("keys.json?v=2", { cache: "no-cache" });
      if (!keysResp.ok) throw new Error("Не удалось загрузить файл проверки ключей.");
      const keysData = await keysResp.json();

      const lookupId = await computeLookupId(code);
      const wrapped = keysData.keys && keysData.keys[lookupId];
      if (!wrapped) {
        try {
          localStorage.removeItem(STORAGE_KEY);
        } catch {}
        if (!silent) {
          showGateError("Ключ не найден или был отозван. Проверьте правильность символов или напишите продавцу на Авито.");
        }
        return false;
      }

      const masterCryptoKey = await unwrapMasterKey(code, wrapped, keysData.iters || 100000);

      const coreResp = await fetch("vault-core.enc?v=2", { cache: "no-cache" });
      if (!coreResp.ok) throw new Error("Не удалось загрузить защищённые данные кабинета.");
      const coreDecrypted = await decryptVaultBytes(masterCryptoKey, await coreResp.arrayBuffer());
      const core = JSON.parse(new TextDecoder("utf-8").decode(coreDecrypted));

      state.activeKey = code;
      state.masterCryptoKey = masterCryptoKey;
      state.core = core;

      try {
        localStorage.setItem(STORAGE_KEY, code);
      } catch {}

      enterPortal();
      loadVaultMediaInBackground();
      return true;
    } catch (err) {
      console.error(err);
      if (!silent) {
        showGateError("Не удалось расшифровать доступ с этим ключом. Проверьте ключ или обновите страницу.");
      }
      return false;
    } finally {
      setUnlockBusy(false);
    }
  }

  async function loadVaultMediaInBackground() {
    if (state.mediaLoading || state.mediaLoaded || !state.masterCryptoKey) return;
    state.mediaLoading = true;
    try {
      const resp = await fetch("vault-media.enc?v=2");
      if (!resp.ok) return;
      const decrypted = await decryptVaultBytes(state.masterCryptoKey, await resp.arrayBuffer());
      const plain = new Uint8Array(decrypted);
      const view = new DataView(plain.buffer, plain.byteOffset, 4);
      const manifestLen = view.getUint32(0, false);
      const manifest = JSON.parse(new TextDecoder("utf-8").decode(plain.subarray(4, 4 + manifestLen)));
      const dataStart = 4 + manifestLen;

      for (const item of manifest) {
        const slice = plain.subarray(dataStart + item.offset, dataStart + item.offset + item.len);
        const blobUrl = URL.createObjectURL(new Blob([slice], { type: "image/webp" }));
        state.mediaUrls.set(item.id, blobUrl);
      }
      state.mediaLoaded = true;
      hydrateVaultImages();
    } catch (e) {
      console.error("Media decrypt error:", e);
    } finally {
      state.mediaLoading = false;
    }
  }

  function hydrateVaultImages(root = document) {
    if (!state.mediaUrls.size) return;
    $$("img[data-vault-img]", root).forEach((img) => {
      const id = img.dataset.vaultImg;
      const url = state.mediaUrls.get(id);
      if (url && img.getAttribute("src") !== url) {
        img.src = url;
        img.classList.add("loaded");
        const wrap = img.closest(".vault-img-wrap");
        if (wrap) {
          wrap.classList.remove("loading");
          wrap.dataset.zoomSrc = url;
        }
      }
    });
  }

  function showGateError(msg) {
    const el = $("#gateError");
    el.textContent = msg;
    el.hidden = false;
  }

  function setUnlockBusy(busy) {
    const btn = $("#unlockBtn");
    btn.disabled = busy;
    $(".btn-label", btn).textContent = busy ? "Проверяем ключ..." : "Открыть доступ";
    $(".btn-spinner", btn).hidden = !busy;
  }

  // ==================== RICH CONTENT RENDERER (WITH DEVICE-MATCHED SCREENSHOTS) ====================
  function renderBlocksHTML(blocks, scopeKey = "g") {
    return blocks
      .map((b, idx) => {
        if (b.type === "heading") {
          const tag = b.level <= 2 ? "h2" : "h3";
          const cls = b.level <= 2 ? "rich-h2" : "rich-h3";
          return `<${tag} class="${cls}">${escapeHtml(b.text)}</${tag}>`;
        }
        if (b.type === "p") {
          return `<p class="rich-p">${b.html}</p>`;
        }
        if (b.type === "ul" || b.type === "ol") {
          const items = b.items.map((it) => `<li>${it.html}</li>`).join("");
          return `<${b.type} class="rich-list">${items}</${b.type}>`;
        }
        if (b.type === "callout") {
          return `<div class="rich-callout">${b.html}</div>`;
        }
        if (b.type === "code") {
          return `<pre class="rich-code">${escapeHtml(b.text)}</pre>`;
        }
        if (b.type === "hr") {
          return `<hr class="rich-hr" />`;
        }
        if (b.type === "image") {
          const hasTwin = Boolean(b.mobileId);
          const flipKey = `${scopeKey}:${b.id}:${idx}`;
          const flipped = state.flippedImgs.has(flipKey);
          const showMobile = hasTwin && (isMobileDevice() ? !flipped : flipped);
          const activeImgId = showMobile ? b.mobileId : b.id;

          const url = state.mediaUrls.get(activeImgId) || "";
          const loadedCls = url ? "loaded" : "";
          const wrapCls = `${url ? "" : "loading"} ${showMobile ? "is-mobile" : ""}`;
          const capHtml = b.caption ? `<figcaption class="vault-caption">${escapeHtml(b.caption)}</figcaption>` : "";
          const mobileNoteHtml =
            showMobile && b.mobileNote ? `<div class="vault-mobile-note">📱 ${escapeHtml(b.mobileNote)}</div>` : "";

          const barHtml = hasTwin
            ? `
              <div class="vault-figure-bar">
                <span class="vault-device-tag ${showMobile ? "is-mobile" : ""}">
                  ${
                    showMobile
                      ? `📱 Вид на телефоне (${state.device === "iphone" ? "iPhone" : "Android / iOS"})`
                      : `<span class="vault-dots"><i></i><i></i><i></i></span> 💻 Вид на ПК`
                  }
                </span>
                <button type="button" class="vault-flip-btn" data-flip-img="${escapeHtml(flipKey)}">
                  ${showMobile ? "Показать на ПК" : "Показать на телефоне"}
                </button>
              </div>
            `
            : "";

          return `
            <figure class="vault-figure">
              ${barHtml}
              <div class="vault-img-wrap ${wrapCls}" ${url ? `data-zoom-src="${url}"` : ""} data-zoom-cap="${escapeHtml(b.caption || (showMobile ? "Мобильный интерфейс" : "Скриншот инструкции"))}">
                <img data-vault-img="${escapeHtml(activeImgId)}" ${url ? `src="${url}"` : ""} class="${loadedCls}" alt="${escapeHtml(b.caption || "Скриншот шага")}" />
              </div>
              ${mobileNoteHtml}
              ${capHtml}
            </figure>
          `;
        }
        return "";
      })
      .join("");
  }

  // ==================== EMAIL TYPO CHECKER WIDGET ====================
  function evaluateEmail(raw) {
    const cfg = state.core.emailCheck;
    const trimmed = String(raw || "").trim();
    if (!trimmed) return null;

    if (/\s/.test(trimmed)) {
      return {
        kind: "err",
        msg: "В адресе есть пробел — удалите его, иначе при входе выдаст ошибку.",
      };
    }
    const lower = trimmed.toLowerCase();
    const parts = lower.split("@");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      return {
        kind: "warn",
        msg: `Введите полный адрес целиком, например: ${cfg.placeholder}`,
      };
    }
    const [user, dom] = parts;
    if (cfg.badTypos.includes(dom)) {
      const fixed = `${user}@${cfg.targetDomain}`;
      return {
        kind: "err",
        msg: `Опечатка в домене «@${dom}»! Должно быть «@${cfg.targetDomain}».`,
        fix: fixed,
      };
    }
    if (cfg.blockedRu.some((d) => dom === d || dom.endsWith("." + d))) {
      return {
        kind: "err",
        msg: `Российский адрес (@${dom}) для регистрации на платформе не подходит — используйте именно @${cfg.targetDomain}.`,
      };
    }
    if (dom === cfg.targetDomain) {
      return {
        kind: "ok",
        msg: `✓ Формат идеальный! Адрес сохранён только в вашем браузере — можно копировать на Этапе 2.`,
      };
    }
    return {
      kind: "warn",
      msg: `Обратите внимание: указан домен @${dom}. Для самой стабильной работы рекомендуем @${cfg.targetDomain}.`,
    };
  }

  function renderEmailHelperHTML() {
    const cfg = state.core.emailCheck;
    const check = evaluateEmail(state.savedEmail);
    const statusHtml = check
      ? `
        <div class="email-status ${check.kind}">
          ${escapeHtml(check.msg)}
          ${check.fix ? `<button type="button" class="btn btn-primary btn-sm" style="margin-left:8px" data-fix-email="${escapeHtml(check.fix)}">Исправить на ${escapeHtml(check.fix)}</button>` : ""}
        </div>
      `
      : "";

    return `
      <div class="email-helper-card">
        <div class="email-helper-title">🛡️ Проверьте и сохраните вашу новую почту от опечаток</div>
        <div style="font-size:13px;color:var(--text-secondary)">
          Адрес хранится только у вас в браузере (никуда не отправляется). Мы сразу проверим, нет ли частых опечаток, и дадим кнопку копирования на Этапе 2.
        </div>
        <div class="email-helper-row">
          <input type="text" id="emailCheckInput" value="${escapeHtml(state.savedEmail)}" placeholder="${escapeHtml(cfg.placeholder)}" autocomplete="off" spellcheck="false" />
          <button type="button" class="btn btn-primary btn-sm" id="copySavedEmailBtn" ${!state.savedEmail.trim() ? "disabled" : ""}>Копировать email</button>
        </div>
        <div id="emailCheckStatus">${statusHtml}</div>
      </div>
    `;
  }

  function renderSavedEmailQuickBar() {
    const check = evaluateEmail(state.savedEmail);
    if (!state.savedEmail.trim() || !check || check.kind !== "ok") return "";
    return `
      <div class="saved-email-bar">
        <span>Ваша проверенная почта для регистрации: <code>${escapeHtml(state.savedEmail.trim())}</code></span>
        <button type="button" class="btn btn-primary btn-sm" data-copy-text="${escapeHtml(state.savedEmail.trim())}">Скопировать email</button>
      </div>
    `;
  }

  // ==================== INTERACTIVE DEVICE-MATCHED PLATFORM SIMULATOR ====================
  function renderPlatformSimulatorHTML() {
    const sim = state.core.simulator;
    const mobile = isMobileDevice();
    const s = state.simStep;

    const instructions = [
      `Шаг 1 из 4 · Нажмите на кнопку «Model ⌄» (${mobile ? "справа внизу на телефоне" : "в нижней панели окна на ПК"})`,
      "Шаг 2 из 4 · Нажмите на 3-ю вкладку «🖼 Картинка (Image)»",
      "Шаг 3 из 4 · Выберите модель для генерации или ретуши фото",
      "Шаг 4 из 4 · Промпт готов! При необходимости нажмите «+» (загрузить фото) и нажмите «→» (Отправить)",
      "🎉 Отлично! Вы за 10 секунд освоили интерфейс платформы — теперь смело повторяйте на реальном сайте!",
    ];

    const sheetOpen = s === 1 || s === 2;
    const showModels = s === 2;
    const chosenModel = state.simModel || "Model ⌄";

    const sheetHtml = sheetOpen
      ? `
        <div class="sim-sheet">
          <div style="font-size:11.5px;color:#9ca3af;font-weight:700">${showModels ? "Top Image Models" : "Выберите категорию моделей:"}</div>
          <div class="sim-cat-tabs">
            <button type="button" class="sim-cat-btn">T Текст</button>
            <button type="button" class="sim-cat-btn">&lt;/&gt; Код</button>
            <button type="button" class="sim-cat-btn ${s === 1 ? "sim-pulse" : "active"}" data-sim-action="image-tab">🖼 Картинка</button>
            <button type="button" class="sim-cat-btn">🌐 Поиск</button>
          </div>
          ${
            showModels
              ? sim.models
                  .map(
                    (m) => `
                <button type="button" class="sim-model-opt sim-pulse" data-sim-model="${escapeHtml(m.id)}">
                  <strong>${escapeHtml(m.id)} · ${escapeHtml(m.badge)}</strong>
                  <small>${escapeHtml(m.desc)}</small>
                </button>
              `
                  )
                  .join("")
              : `<div style="font-size:12px;color:#9ca3af">Нажмите на подсвеченную вкладку «🖼 Картинка», чтобы открыть фото-модели.</div>`
          }
        </div>
      `
      : s === 4
      ? `
        <div class="sim-done-banner">
          <div><strong>🎉 Запрос отправлен в ${escapeHtml(chosenModel)}!</strong></div>
          <div style="font-size:12.5px">На реальной платформе картинка появится здесь через 20–40 секунд.</div>
          <button type="button" class="btn btn-outline btn-sm" data-sim-action="reset">Пройти тренажёр ещё раз</button>
        </div>
      `
      : `<div style="text-align:center;color:#9ca3af;font-size:15px;font-weight:700;padding:18px 0">🏛 ${escapeHtml(sim.brand)} · ${mobile ? "Мобильный экран" : "Экран ПК"}</div>`;

    return `
      <div class="sim-card" id="platformSimulator">
        <div class="sim-head">
          <div>
            <h3>🎮 Интерактивный тренажёр интерфейса (${mobile ? "вид на телефоне" : "вид на ПК"})</h3>
            <p>Потренируйтесь за 10 секунд нажимать нужные кнопки ровно там, где они находятся на вашем устройстве.</p>
          </div>
          <button type="button" class="btn btn-outline btn-sm" data-sim-action="reset">Сначала</button>
        </div>

        <div class="sim-instruction">
          <span>${escapeHtml(instructions[s])}</span>
          ${s < 4 ? `<span style="font-size:11.5px;opacity:0.85">Нажимайте на пульсирующую кнопку ↓</span>` : ""}
        </div>

        <div class="sim-shell ${mobile ? "is-mobile" : "is-pc"}">
          ${
            mobile
              ? `<div class="sim-mobile-notch"></div>`
              : `<div class="sim-pc-bar"><span class="dot"></span><span class="dot"></span><span class="dot"></span><span style="margin-left:6px">${escapeHtml(sim.brand)} · Desktop</span></div>`
          }
          <div class="sim-viewport">
            <div class="sim-top-mock">
              <span class="sim-logo-mock">${mobile ? "☰" : `🏛 ${escapeHtml(sim.brand)}`}</span>
              <span>${mobile ? "Профиль · Вошли ✓" : "Режим: Chat / Direct · Вошли ✓"}</span>
            </div>

            ${sheetHtml}

            <div class="sim-prompt-mock">
              <div class="sim-prompt-txt ${s < 3 ? "placeholder" : ""}">
                ${s >= 3 ? escapeHtml(sim.samplePrompt) : "Ask anything..."}
              </div>
              <div class="sim-prompt-bar">
                <div class="sim-bar-left">
                  <button type="button" class="sim-btn" title="Прикрепить своё фото для ретуши" data-sim-action="plus">+</button>
                  <button type="button" class="sim-btn">Chat ⌄</button>
                </div>
                <div class="sim-bar-right">
                  <button type="button" class="sim-btn ${s === 0 ? "sim-pulse" : ""}" data-sim-action="open-model">${escapeHtml(chosenModel)}</button>
                  <button type="button" class="sim-btn sim-btn-send ${s === 3 ? "sim-pulse" : ""}" data-sim-action="send">→</button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;
  }

  // ==================== PORTAL RENDERING ====================
  function enterPortal() {
    $("#gateScreen").hidden = true;
    $("#portalShell").hidden = false;
    $("#activeKeyBadge").textContent = state.activeKey;

    renderStartTab();
    renderHelpTab();
    renderPromptsTab();
    renderBonusesTab();

    const params = new URLSearchParams(window.location.search);
    const urlTab = params.get("tab");
    const urlSub = params.get("sub");
    const urlDev = params.get("device");
    const urlMode = params.get("mode");

    if (urlDev && ["iphone", "android", "pc"].includes(urlDev)) {
      state.device = urlDev;
    }
    if (urlMode && ["list", "wizard"].includes(urlMode)) {
      state.readMode = urlMode;
    }
    renderStartTab();

    if (urlSub && ["flow", "vpn", "pdf"].includes(urlSub)) {
      state.bonusSub = urlSub;
      renderBonusesTab();
    }
    if (urlTab && ["start", "help", "prompts", "bonuses"].includes(urlTab)) {
      switchTab(urlTab);
    } else {
      switchTab("start");
    }
  }

  function renderStageBodyHTML(st, nextStage) {
    const extraTop = st.id === "stage-2" ? renderSavedEmailQuickBar() : st.id === "stage-3" ? renderPlatformSimulatorHTML() : "";
    const extraBottom = st.id === "stage-1" ? renderEmailHelperHTML() : "";

    if (state.readMode === "wizard" && Array.isArray(st.steps) && st.steps.length > 1) {
      const idx = Math.max(0, Math.min(state.stageStepIdx[st.id] || 0, st.steps.length - 1));
      const curStep = st.steps[idx];
      const isLast = idx === st.steps.length - 1;

      return `
        ${extraTop}
        <div class="wizard-box">
          <div class="wizard-top">
            <span class="wizard-counter">${escapeHtml(curStep.label)} · (${idx + 1} из ${st.steps.length})</span>
            <div class="wizard-dots">
              ${st.steps
                .map(
                  (_, i) =>
                    `<button type="button" class="wizard-dot ${i === idx ? "active" : i < idx ? "passed" : ""}" data-wiz-stage="${st.id}" data-wiz-idx="${i}">${i + 1}</button>`
                )
                .join("")}
            </div>
          </div>

          <div class="wizard-step-card">
            ${renderBlocksHTML(curStep.blocks, `${st.id}-w${idx}`)}
          </div>

          ${isLast ? extraBottom : ""}

          <div class="wizard-nav">
            <button type="button" class="btn btn-outline btn-sm" data-wiz-stage="${st.id}" data-wiz-idx="${idx - 1}" ${idx === 0 ? "disabled" : ""}>&larr; Назад</button>
            ${
              !isLast
                ? `<button type="button" class="btn btn-primary btn-sm" data-wiz-stage="${st.id}" data-wiz-idx="${idx + 1}">Следующий шаг &rarr;</button>`
                : nextStage
                ? `<button type="button" class="btn btn-primary btn-sm" data-finish-stage="${st.id}" data-next-anchor="#${nextStage.id}">✓ Завершить этап и к Этапу ${nextStage.num} &rarr;</button>`
                : `<button type="button" class="btn btn-primary btn-sm" data-finish-stage="${st.id}" data-jump-tab="prompts">✓ Готово! К 1000 промптам &rarr;</button>`
            }
          </div>
        </div>
      `;
    }

    return `
      ${extraTop}
      ${renderBlocksHTML(st.blocks, st.id)}
      ${extraBottom}
    `;
  }

  function renderStartTab() {
    const core = state.core;
    const stages = core.main.stages;
    const doneCount = stages.filter((s) => state.doneStages.has(s.id)).length;
    const pct = Math.round((doneCount / stages.length) * 100);
    const dev = core.deviceGuides[state.device] || core.deviceGuides.pc;

    const stagesHtml = stages
      .map((st, idx) => {
        const isDone = state.doneStages.has(st.id);
        const nextStage = stages[idx + 1];
        return `
          <article class="stage-card ${isDone ? "is-done" : ""}" id="${st.id}">
            <div class="stage-head">
              <div>
                <span class="stage-badge">${escapeHtml(st.badge)}</span>
                <h2>${escapeHtml(st.title)}</h2>
                <p class="stage-sub">${escapeHtml(st.subtitle)}</p>
              </div>
              <button type="button" class="stage-check-btn ${isDone ? "checked" : ""}" data-toggle-stage="${st.id}">
                <span>${isDone ? "✓ Этап выполнен" : "Отметить выполненным"}</span>
              </button>
            </div>
            <div class="stage-body">
              ${renderStageBodyHTML(st, nextStage)}
            </div>
            <div class="stage-foot">
              <button type="button" class="stage-check-btn ${isDone ? "checked" : ""}" data-toggle-stage="${st.id}">
                <span>${isDone ? "✓ Выполнено" : "Готово, отметить этап"}</span>
              </button>
              ${
                nextStage
                  ? `<a class="btn btn-outline btn-sm" href="#${nextStage.id}">Перейти к Этапу ${nextStage.num} &rarr;</a>`
                  : `<button type="button" class="btn btn-primary btn-sm" data-jump-tab="prompts">Открыть 1000 готовых промптов &rarr;</button>`
              }
            </div>
          </article>
        `;
      })
      .join("");

    const capsHtml = core.main.capabilities
      .map(
        (g, idx) => `
          <div class="acc-item ${idx === 0 ? "open" : ""}" data-acc>
            <button type="button" class="acc-trigger" data-acc-toggle>
              <span class="acc-left">
                <span class="acc-title-wrap">
                  <span>${escapeHtml(g.title)}</span>
                </span>
              </span>
              <svg class="acc-chevron" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
            <div class="acc-panel">
              ${renderBlocksHTML(g.blocks, `cap-${idx}`)}
            </div>
          </div>
        `
      )
      .join("");

    $("#startMount").innerHTML = `
      <div class="club-hero">
        <div class="club-hero-top">
          <div>
            <h1>Пошаговое получение доступа</h1>
            <p class="club-hero-sub">Пройдите 3 коротких этапа (~7 минут). Выберите ваше устройство ниже — скриншоты, стрелки и тренажёр автоматически подстроятся под ваш экран.</p>
          </div>
          <button type="button" class="btn btn-outline btn-sm" data-jump-tab="help">Что-то не получается?</button>
        </div>

        <div class="progress-box">
          <div class="progress-head">
            <span>Прогресс запуска: ${doneCount} из ${stages.length} этапов</span>
            <span>${pct}%</span>
          </div>
          <div class="progress-bar-track">
            <div class="progress-bar-fill" style="width:${pct}%"></div>
          </div>
        </div>

        <div class="controls-grid">
          <div class="device-bar">
            <span class="device-bar-label">Ваше устройство (меняет скриншоты и тренажёр):</span>
            <div class="device-pills">
              <button type="button" class="device-pill ${state.device === "iphone" ? "active" : ""}" data-set-device="iphone">📱 iPhone / iPad</button>
              <button type="button" class="device-pill ${state.device === "android" ? "active" : ""}" data-set-device="android">🤖 Android</button>
              <button type="button" class="device-pill ${state.device === "pc" ? "active" : ""}" data-set-device="pc">💻 ПК (Windows / Mac)</button>
            </div>
          </div>

          <div class="device-bar">
            <span class="device-bar-label">Режим чтения шагов:</span>
            <div class="mode-pills">
              <button type="button" class="mode-pill ${state.readMode === "list" ? "active" : ""}" data-set-mode="list">📄 Списком</button>
              <button type="button" class="mode-pill ${state.readMode === "wizard" ? "active" : ""}" data-set-mode="wizard">👆 Пошагово (1 шаг = 1 экран)</button>
            </div>
          </div>
        </div>

        <div class="device-tips-card">
          <div class="device-tips-title">💡 ${escapeHtml(dev.badge)}:</div>
          <ul class="device-tips-list">
            ${dev.tips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
          </ul>
        </div>
      </div>

      <nav class="jump-nav" aria-label="Быстрый переход по этапам">
        <a class="jump-pill" href="#sec-intro">Введение</a>
        ${stages
          .map(
            (s) =>
              `<a class="jump-pill ${state.doneStages.has(s.id) ? "done" : ""}" href="#${s.id}">${state.doneStages.has(s.id) ? "✓ " : ""}Этап ${s.num}</a>`
          )
          .join("")}
        <a class="jump-pill" href="#platformSimulator">🎮 Тренажёр</a>
        <a class="jump-pill" href="#sec-caps">Все возможности</a>
        <button type="button" class="jump-pill" data-jump-tab="prompts">База 1000 промптов</button>
        <button type="button" class="jump-pill" data-jump-tab="bonuses" data-jump-sub="vpn">Бесплатный VPN</button>
      </nav>

      <article class="stage-card" id="sec-intro">
        <div class="stage-head">
          <div>
            <span class="stage-badge">Перед стартом</span>
            <h2>Что вы получите и что понадобится</h2>
          </div>
        </div>
        <div class="stage-body">
          ${renderBlocksHTML(core.main.intro, "intro")}
        </div>
      </article>

      ${stagesHtml}

      <div class="section-block-head" id="sec-caps">
        <h2>Все возможности платформы простыми словами</h2>
        <button type="button" class="btn btn-outline btn-sm" id="toggleAllCapsBtn">Раскрыть все разделы</button>
      </div>
      <div class="acc-list" id="capsAccordion">
        ${capsHtml}
      </div>

      <div class="review-banner">
        <div>
          <h3>Всё получилось и нейросети заработали?</h3>
          <p>Буду очень благодарен за пару слов в отзыве на Авито — это помогает развивать сборник и держать доступ бесплатным и актуальным.</p>
        </div>
        <a class="btn btn-primary" href="${escapeHtml(core.links.avitoReviewUrl)}" target="_blank" rel="noopener noreferrer">Оставить отзыв на Авито &rarr;</a>
      </div>
    `;

    hydrateVaultImages($("#startMount"));

    // Wire email checker live input
    const emailInp = $("#emailCheckInput");
    if (emailInp) {
      emailInp.addEventListener("input", () => {
        state.savedEmail = emailInp.value;
        try {
          localStorage.setItem(STORAGE_EMAIL, state.savedEmail);
        } catch {}
        const statusWrap = $("#emailCheckStatus");
        const copyBtn = $("#copySavedEmailBtn");
        if (copyBtn) copyBtn.disabled = !state.savedEmail.trim();
        const check = evaluateEmail(state.savedEmail);
        if (statusWrap) {
          statusWrap.innerHTML = check
            ? `<div class="email-status ${check.kind}">${escapeHtml(check.msg)}${
                check.fix
                  ? `<button type="button" class="btn btn-primary btn-sm" style="margin-left:8px" data-fix-email="${escapeHtml(check.fix)}">Исправить на ${escapeHtml(check.fix)}</button>`
                  : ""
              }</div>`
            : "";
        }
      });
    }

    const copyEmailBtn = $("#copySavedEmailBtn");
    if (copyEmailBtn) {
      copyEmailBtn.addEventListener("click", () => {
        const val = state.savedEmail.trim();
        if (val) copyText(val, "Почта скопирована — вставьте её на Этапе 2!");
      });
    }

    const toggleAllBtn = $("#toggleAllCapsBtn");
    if (toggleAllBtn) {
      toggleAllBtn.addEventListener("click", () => {
        const items = $$("#capsAccordion .acc-item");
        const allOpen = items.every((it) => it.classList.contains("open"));
        items.forEach((it) => it.classList.toggle("open", !allOpen));
        toggleAllBtn.textContent = allOpen ? "Раскрыть все разделы" : "Свернуть все разделы";
      });
    }
  }

  function renderHelpTab() {
    const core = state.core;
    const cardsHtml = core.troubleshooter
      .map(
        (item, idx) => `
          <div class="acc-item ${idx === 0 ? "open" : ""}" data-acc>
            <button type="button" class="acc-trigger" data-acc-toggle>
              <span class="acc-left">
                <span class="acc-icon" aria-hidden="true">${item.icon}</span>
                <span class="acc-title-wrap">
                  <span class="acc-cat">${escapeHtml(item.category)}</span>
                  <span>${escapeHtml(item.title)}</span>
                </span>
              </span>
              <svg class="acc-chevron" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
            <div class="acc-panel">
              <p class="ts-summary"><strong>Причина:</strong> ${escapeHtml(item.summary)}</p>
              <ol class="ts-steps">
                ${item.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
              </ol>
            </div>
          </div>
        `
      )
      .join("");

    $("#helpMount").innerHTML = `
      <div class="club-hero">
        <h1>Помощник по частым ошибкам</h1>
        <p class="club-hero-sub">Нажмите на ситуацию, с которой столкнулись — здесь собраны проверенные решения по 99% вопросов покупателей.</p>
      </div>

      <div class="acc-list">
        ${cardsHtml}
      </div>

      <article class="stage-card" style="margin-top:24px">
        <div class="stage-head">
          <div>
            <span class="stage-badge">Дополнительно</span>
            <h2>Полезные советы из основной инструкции</h2>
          </div>
        </div>
        <div class="stage-body">
          ${renderBlocksHTML(core.main.faqOriginal, "faq")}
        </div>
      </article>
    `;

    hydrateVaultImages($("#helpMount"));
  }

  function renderPromptsTab() {
    const core = state.core;
    $("#promptsMount").innerHTML = `
      <div class="prompts-bar">
        <div>
          <h2>Интерактивная база 1000 промптов</h2>
          <p>Живой конструктор скобок, примеры До/После, подбор моделей и копирование в 1 клик.</p>
        </div>
        <div class="prompts-bar-actions">
          <a class="btn btn-primary btn-sm" href="${escapeHtml(core.links.promptsBaseUrl)}" target="_blank" rel="noopener noreferrer">Открыть на весь экран &nearr;</a>
          <a class="btn btn-outline btn-sm" href="${escapeHtml(core.links.pdfUrl)}" target="_blank" rel="noopener noreferrer">Скачать PDF v2.0 (8.5 МБ)</a>
        </div>
      </div>
      <div class="prompts-frame-wrap">
        <iframe id="promptsIframe" class="prompts-iframe" title="База 1000 промптов НейроШеф" loading="lazy"></iframe>
      </div>
    `;
  }

  function renderBonusesTab() {
    const core = state.core;
    const sub = state.bonusSub;

    let bodyHtml = "";
    if (sub === "flow") {
      bodyHtml = `
        <article class="stage-card">
          <div class="stage-head">
            <div>
              <span class="stage-badge">Бонус №1 · Видео и фото</span>
              <h2>${escapeHtml(core.flow.title)}</h2>
              <p class="stage-sub">Рекомендуем проходить с ПК в режиме Инкогнито с включённым VPN или DNS.</p>
            </div>
          </div>
          <div class="stage-body">
            ${renderBlocksHTML(core.flow.blocks, "flow")}
          </div>
        </article>
      `;
    } else if (sub === "vpn") {
      bodyHtml = `
        <article class="stage-card">
          <div class="stage-head">
            <div>
              <span class="stage-badge">Инструкция · Бесплатный VPN</span>
              <h2>${escapeHtml(core.vpn.title)}</h2>
              <p class="stage-sub">Рабочие бесплатные способы для Android, iPhone, Windows и Mac (включая обход белых списков).</p>
            </div>
          </div>
          <div class="stage-body">
            ${renderBlocksHTML(core.vpn.blocks, "vpn")}
          </div>
        </article>
      `;
    } else {
      bodyHtml = `
        <div class="pdf-card">
          <span class="stage-badge" style="align-self:flex-start">Бонус №2 · Сборник v2.0</span>
          <h2>Иллюстрированный сборник 1000 промптов (PDF, 259 стр.)</h2>
          <p class="rich-p">
            Удобная книга в формате PDF с кликабельным оглавлением по всем 20 категориям, таблицей лучших моделей, 16 примерами генераций (включая развороты «До / После») и 17 разборами текстовых/бизнес-ответов.
          </p>
          <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:6px">
            <a class="btn btn-primary" href="${escapeHtml(core.links.pdfUrl)}" target="_blank" rel="noopener noreferrer">📥 Скачать PDF v2.0 с Google Диска</a>
            <button type="button" class="btn btn-outline" data-jump-tab="prompts">Открыть интерактивную веб-версию &rarr;</button>
          </div>
        </div>
      `;
    }

    $("#bonusesMount").innerHTML = `
      <div class="club-hero">
        <h1>VPN, Бонус по видео и PDF-сборник</h1>
        <p class="club-hero-sub">Все дополнительные материалы, включённые в ваш доступ, собраны здесь.</p>
      </div>

      <div class="sub-tabs" role="tablist">
        <button type="button" class="sub-tab-btn ${sub === "flow" ? "active" : ""}" data-bonus-sub="flow">🎬 Бесплатные видео (Veo 3.1)</button>
        <button type="button" class="sub-tab-btn ${sub === "vpn" ? "active" : ""}" data-bonus-sub="vpn">🛡️ Бесплатный VPN для РФ</button>
        <button type="button" class="sub-tab-btn ${sub === "pdf" ? "active" : ""}" data-bonus-sub="pdf">📘 PDF 1000 промптов v2.0</button>
      </div>

      ${bodyHtml}
    `;

    hydrateVaultImages($("#bonusesMount"));
  }

  // ==================== NAVIGATION & LIGHTBOX ====================
  function switchTab(tabName) {
    state.tab = tabName;
    $$(".portal-tab").forEach((s) => s.classList.toggle("active", s.id === `tab-${tabName}`));
    $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));

    if (tabName === "prompts" && !state.promptsIframeLoaded && state.core) {
      const iframe = $("#promptsIframe");
      if (iframe) {
        const curTheme = document.documentElement.getAttribute("data-theme") || "dark";
        iframe.src = `${state.core.links.promptsBaseUrl}?theme=${curTheme}`;
        state.promptsIframeLoaded = true;
      }
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function openLightbox(src, caption = "") {
    if (!src) return;
    $("#lightboxImg").src = src;
    $("#lightboxCaption").textContent = caption;
    $("#lightbox").hidden = false;
  }

  function closeLightbox() {
    $("#lightbox").hidden = true;
    $("#lightboxImg").src = "";
  }

  function logout() {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {}
    state.activeKey = null;
    state.masterCryptoKey = null;
    state.core = null;
    state.promptsIframeLoaded = false;
    for (const url of state.mediaUrls.values()) {
      URL.revokeObjectURL(url);
    }
    state.mediaUrls.clear();
    state.mediaLoaded = false;
    state.mediaLoading = false;
    $("#portalShell").hidden = true;
    $("#gateScreen").hidden = false;
    $("#keyInput").value = "";
    $("#gateError").hidden = true;
    $("#keyInput").focus();
    showToast("Вы вышли из кабинета");
  }

  // ==================== EVENT WIRING ====================
  function bindEvents() {
    const keyInput = $("#keyInput");
    keyInput.addEventListener("input", () => {
      keyInput.value = normalizeKeyInput(keyInput.value);
      $("#gateError").hidden = true;
    });

    $("#pasteKeyBtn").addEventListener("click", async () => {
      try {
        const txt = await navigator.clipboard.readText();
        if (txt) {
          keyInput.value = normalizeKeyInput(txt);
          $("#gateError").hidden = true;
          showToast("Ключ вставлен");
        }
      } catch {
        keyInput.focus();
        showToast("Вставьте ключ через Ctrl+V или долгим нажатием");
      }
    });

    $("#keyForm").addEventListener("submit", (e) => {
      e.preventDefault();
      attemptUnlock(keyInput.value, false);
    });

    $("#logoutBtn").addEventListener("click", logout);
    $("#brandHome").addEventListener("click", () => switchTab("start"));

    $$(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("#lightboxClose").addEventListener("click", closeLightbox);
    $("#lightbox").addEventListener("click", (e) => {
      if (e.target === $("#lightbox")) closeLightbox();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("#lightbox").hidden) closeLightbox();
    });

    // Delegated interactive actions inside decrypted portal
    document.addEventListener("click", (e) => {
      const devBtn = e.target.closest("[data-set-device]");
      if (devBtn) {
        state.device = devBtn.dataset.setDevice;
        state.flippedImgs.clear();
        try {
          localStorage.setItem(STORAGE_DEVICE, state.device);
        } catch {}
        renderStartTab();
        showToast(
          state.device === "pc"
            ? "Показан вид для ПК (Windows / Mac)"
            : `Показан мобильный вид (${state.device === "iphone" ? "iPhone" : "Android"})`
        );
        return;
      }

      const modeBtn = e.target.closest("[data-set-mode]");
      if (modeBtn) {
        state.readMode = modeBtn.dataset.setMode;
        try {
          localStorage.setItem(STORAGE_MODE, state.readMode);
        } catch {}
        renderStartTab();
        return;
      }

      const flipBtn = e.target.closest("[data-flip-img]");
      if (flipBtn) {
        const k = flipBtn.dataset.flipImg;
        if (state.flippedImgs.has(k)) state.flippedImgs.delete(k);
        else state.flippedImgs.add(k);
        renderStartTab();
        return;
      }

      const wizBtn = e.target.closest("[data-wiz-stage]");
      if (wizBtn && !wizBtn.disabled) {
        const sid = wizBtn.dataset.wizStage;
        const nextIdx = Number(wizBtn.dataset.wizIdx);
        state.stageStepIdx[sid] = nextIdx;
        renderStartTab();
        const card = $(`#${sid}`);
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }

      const finBtn = e.target.closest("[data-finish-stage]");
      if (finBtn) {
        const sid = finBtn.dataset.finishStage;
        state.doneStages.add(sid);
        saveJson(STORAGE_DONE, [...state.doneStages]);
        renderStartTab();
        showToast("Этап завершён!");
        const anchor = finBtn.dataset.nextAnchor;
        if (anchor) {
          const target = $(anchor);
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        return;
      }

      const fixBtn = e.target.closest("[data-fix-email]");
      if (fixBtn) {
        state.savedEmail = fixBtn.dataset.fixEmail;
        try {
          localStorage.setItem(STORAGE_EMAIL, state.savedEmail);
        } catch {}
        renderStartTab();
        showToast("Опечатка исправлена!");
        return;
      }

      const copyBtn = e.target.closest("[data-copy-text]");
      if (copyBtn) {
        copyText(copyBtn.dataset.copyText, "Скопировано в буфер обмена!");
        return;
      }

      const simAct = e.target.closest("[data-sim-action]");
      if (simAct) {
        const act = simAct.dataset.simAction;
        if (act === "reset") {
          state.simStep = 0;
          state.simModel = "";
        } else if (act === "open-model" && state.simStep === 0) {
          state.simStep = 1;
        } else if (act === "image-tab" && state.simStep === 1) {
          state.simStep = 2;
        } else if (act === "plus") {
          showToast("Кнопка «+» прикрепляет ваше фото для ретуши или замены фона");
          return;
        } else if (act === "send" && state.simStep === 3) {
          state.simStep = 4;
          showToast("Тренажёр пройден!");
        }
        const simEl = $("#platformSimulator");
        if (simEl) {
          simEl.outerHTML = renderPlatformSimulatorHTML();
        }
        return;
      }

      const simMod = e.target.closest("[data-sim-model]");
      if (simMod) {
        state.simModel = simMod.dataset.simModel;
        state.simStep = 3;
        const simEl = $("#platformSimulator");
        if (simEl) {
          simEl.outerHTML = renderPlatformSimulatorHTML();
        }
        return;
      }

      const stageBtn = e.target.closest("[data-toggle-stage]");
      if (stageBtn) {
        const sid = stageBtn.dataset.toggleStage;
        if (state.doneStages.has(sid)) {
          state.doneStages.delete(sid);
        } else {
          state.doneStages.add(sid);
          showToast("Этап отмечен как выполненный!");
        }
        saveJson(STORAGE_DONE, [...state.doneStages]);
        renderStartTab();
        return;
      }

      const accBtn = e.target.closest("[data-acc-toggle]");
      if (accBtn) {
        const item = accBtn.closest("[data-acc]");
        if (item) item.classList.toggle("open");
        return;
      }

      const jumpBtn = e.target.closest("[data-jump-tab]");
      if (jumpBtn) {
        const t = jumpBtn.dataset.jumpTab;
        const sub = jumpBtn.dataset.jumpSub;
        if (sub) {
          state.bonusSub = sub;
          renderBonusesTab();
        }
        switchTab(t);
        return;
      }

      const subBtn = e.target.closest("[data-bonus-sub]");
      if (subBtn) {
        state.bonusSub = subBtn.dataset.bonusSub;
        renderBonusesTab();
        return;
      }

      const zoomEl = e.target.closest("[data-zoom-src]");
      if (zoomEl) {
        openLightbox(zoomEl.dataset.zoomSrc, zoomEl.dataset.zoomCap || "");
      }
    });
  }

  // ==================== BOOT ====================
  async function init() {
    initTheme();
    bindEvents();

    const params = new URLSearchParams(window.location.search);
    const urlKey = params.get("key");
    if (urlKey) {
      const cleanParams = new URLSearchParams(window.location.search);
      cleanParams.delete("key");
      const qs = cleanParams.toString();
      const newUrl = window.location.pathname + (qs ? `?${qs}` : "") + window.location.hash;
      try {
        window.history.replaceState({}, "", newUrl);
      } catch {}
      $("#keyInput").value = normalizeKeyInput(urlKey);
      const ok = await attemptUnlock(urlKey, false);
      if (ok) return;
    }

    const savedKey = localStorage.getItem(STORAGE_KEY);
    if (savedKey) {
      $("#keyInput").value = normalizeKeyInput(savedKey);
      const ok = await attemptUnlock(savedKey, true);
      if (ok) return;
    }
  }

  init();
})();
