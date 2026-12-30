"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const DEFAULT_COMPANY_NAME = "Aurora Document Services";

  const state = {
    csrfToken: "",
    username: "",
    mustChangePassword: false,
    settings: { company_name: "Aurora Document Services" },
    page: 1,
    pageSize: 20,
    totalPages: 1,
    total: 0,
    itemsById: new Map(),
    search: "",
    statusFilter: "all",
    serverOffsetMs: 0,
    listRequestId: 0,
    searchTimer: null,
    confirmCallback: null,
    lastFocused: null,
  };

  // -------------------------------------------------------------------------
  // Basic helpers and API client
  // -------------------------------------------------------------------------

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeButton(label, className, onClick) {
    const btn = makeEl("button", className, label);
    btn.type = "button";
    btn.addEventListener("click", onClick);
    return btn;
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { Accept: "application/json", "X-Training-App": "1" };
    let body;

    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }

    const response = await fetch(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
    });

    let data = {};
    try {
      data = await response.json();
    } catch (_) {
      data = {};
    }

    if (!response.ok) {
      if (response.status === 401 && data.code === "AUTH_REQUIRED") {
        showLogin(true);
      }
      const err = new Error(data.error || `خطأ غير متوقع (${response.status}).`);
      err.status = response.status;
      err.code = data.code;
      throw err;
    }
    return data;
  }

  function toast(message, type = "success", duration = 3600) {
    const item = makeEl("div", `toast toast-${type}`, message);
    $("toast_container").appendChild(item);
    window.setTimeout(() => {
      item.remove();
    }, duration);
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "ltr-input";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    if (!ok) throw new Error("تعذّر النسخ تلقائيًا. انسخ الرابط يدويًا من صفحة التحقق.");
  }

  function fullVerifyUrl(item) {
    return window.location.origin + item.verify_path;
  }

  // Generate a 32-char URL-safe token identical to Python's secrets.token_urlsafe(24)
  function generateLinkToken() {
    const bytes = new Uint8Array(24);
    crypto.getRandomValues(bytes);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function extractTokenFromInput(raw) {
    const value = String(raw || "").trim();
    if (!value) return "";
    if (value.includes("?") || value.startsWith("t=") || value.includes("&t=")) {
      try {
        const qIdx = value.indexOf("?");
        const rawQuery = qIdx >= 0 ? value.slice(qIdx + 1) : value;
        const query = rawQuery.split("#")[0];
        const params = new URLSearchParams(query);
        const t = params.get("t");
        if (t) return t.trim();
      } catch (_) {}
    }
    return value;
  }

  function updateTokenLinkPreview() {
    const el = $("f_public_token");
    if (!el || !$("pv_verify_url")) return;
    const raw = el.value.trim();
    const clean = raw ? extractTokenFromInput(raw) : "";
    const suffix = clean ? `verify?t=${clean}` : "verify?t=<رمز-عشوائي-عند-الحفظ>";
    $("pv_verify_url").textContent = `${window.location.origin}/${suffix}`;
  }

  // -------------------------------------------------------------------------
  // Modals
  // -------------------------------------------------------------------------

  function openModal(id, focusId) {
    state.lastFocused = document.activeElement;
    $(id).hidden = false;
    document.body.classList.add("modal-open");
    window.setTimeout(() => {
      const target = focusId ? $(focusId) : $(id).querySelector("input, select, button");
      if (target) target.focus();
    }, 20);
  }

  function closeModal(id) {
    $(id).hidden = true;
    if (id === "confirm_modal") state.confirmCallback = null;
    if (!document.querySelector(".modal-backdrop:not([hidden])")) {
      document.body.classList.remove("modal-open");
    }
    if (state.lastFocused && typeof state.lastFocused.focus === "function" && document.contains(state.lastFocused)) {
      state.lastFocused.focus();
    }
  }

  function anyModalOpen() {
    return Boolean(document.querySelector(".modal-backdrop:not([hidden])"));
  }

  function askConfirm(message, onConfirm) {
    state.confirmCallback = onConfirm;
    $("confirm_message").textContent = message;
    openModal("confirm_modal", "confirm_yes_btn");
  }

  // -------------------------------------------------------------------------
  // Authentication and session
  // -------------------------------------------------------------------------

  function showLogin(fromSessionExpiry = false) {
    state.csrfToken = "";
    state.itemsById.clear();
    $("dashboard_view").hidden = true;
    $("login_view").hidden = false;
    $("login_password").value = "";
    $("login_error").hidden = !fromSessionExpiry;
    if (fromSessionExpiry) {
      $("login_error").textContent = "انتهت جلسة الدخول. سجّل الدخول مرة أخرى.";
    }
    document.querySelectorAll(".modal-backdrop").forEach((m) => { m.hidden = true; });
    document.body.classList.remove("modal-open");
    window.setTimeout(() => $("login_password").focus(), 30);
  }

  function enterDashboard(sessionData) {
    state.csrfToken = sessionData.csrf_token || "";
    state.username = sessionData.username || "admin";
    state.mustChangePassword = Boolean(sessionData.must_change_password);
    if (sessionData.settings) applySettingsToState(sessionData.settings);
    loadSettings();

    $("admin_user_pill").textContent = `المستخدم: ${state.username}`;
    $("password_banner").hidden = !state.mustChangePassword;
    $("login_view").hidden = true;
    $("dashboard_view").hidden = false;
    $("login_error").hidden = true;
    $("login_password").value = "";

    loadRecords();
  }

  async function handleLogin(event) {
    event.preventDefault();
    $("login_error").hidden = true;
    const username = $("login_username").value.trim();
    const password = $("login_password").value;
    if (!username || !password) {
      $("login_error").textContent = "أدخل اسم المستخدم وكلمة المرور.";
      $("login_error").hidden = false;
      return;
    }

    const btn = $("login_submit");
    btn.disabled = true;
    try {
      const data = await api("/api/admin/login", {
        method: "POST",
        body: { username, password },
      });
      enterDashboard(data);
      if (state.mustChangePassword) {
        toast("تم الدخول. ننصحك بتغيير كلمة المرور الافتراضية.", "success", 4500);
      }
    } catch (err) {
      $("login_error").textContent = err.message;
      $("login_error").hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogout() {
    try {
      await api("/api/admin/logout", { method: "POST", body: {} });
    } catch (_) {
      // Even if session already expired, return to login screen.
    }
    showLogin(false);
  }

  function openPasswordModal() {
    $("password_form").reset();
    $("pw_error").hidden = true;
    openModal("password_modal", "pw_current");
  }

  async function handlePasswordChange(event) {
    event.preventDefault();
    $("pw_error").hidden = true;
    const currentPassword = $("pw_current").value;
    const newPassword = $("pw_new").value;
    const confirmPassword = $("pw_confirm").value;

    if (newPassword !== confirmPassword) {
      $("pw_error").textContent = "تأكيد كلمة المرور لا يطابق الكلمة الجديدة.";
      $("pw_error").hidden = false;
      return;
    }

    const btn = $("pw_submit_btn");
    btn.disabled = true;
    try {
      await api("/api/admin/password", {
        method: "POST",
        body: { current_password: currentPassword, new_password: newPassword },
      });
      state.mustChangePassword = false;
      $("password_banner").hidden = true;
      closeModal("password_modal");
      toast("تم تغيير كلمة المرور بنجاح.");
    } catch (err) {
      $("pw_error").textContent = err.message;
      $("pw_error").hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------------
  // Company settings and brand links
  // -------------------------------------------------------------------------

  function applySettingsToState(settings) {
    if (!settings || typeof settings !== "object") return;
    state.settings = { ...state.settings, ...settings };
    const companyName = state.settings.company_name || DEFAULT_COMPANY_NAME;
    $("admin_company_subtitle").textContent = companyName;
    $("f_issuer").value = companyName;
    const logoVersion = String(state.settings.logo_version || "1");
    const logoSrc = `/brand/logo-header?v=${encodeURIComponent(logoVersion)}`;
    if ($("admin_brand_logo")) $("admin_brand_logo").src = logoSrc;
    if ($("login_brand_logo")) $("login_brand_logo").src = logoSrc;
    if ($("favicon_link")) $("favicon_link").setAttribute("href", `/brand/favicon?v=${encodeURIComponent(logoVersion)}`);
  }

  async function loadSettings() {
    try {
      const data = await api("/api/admin/settings");
      if (data && data.settings) applySettingsToState(data.settings);
    } catch (_) {
      // Keep existing cached settings if request fails.
    }
  }

  const SETTINGS_TEXT_FIELDS = [
    ["s_company_name", "company_name"],
    ["s_support_email", "support_email"],
    ["s_header_title", "header_title"],
    ["s_tab_title", "tab_title"],
    ["s_default_ref", "default_ref"],
    ["s_footer_note", "footer_note"],
    ["s_company_website", "company_website"],
    ["s_privacy_url", "privacy_url"],
    ["s_terms_url", "terms_url"],
    ["s_social_facebook", "social_facebook"],
    ["s_social_twitter", "social_twitter"],
    ["s_social_instagram", "social_instagram"],
    ["s_social_youtube", "social_youtube"],
    ["s_social_linkedin", "social_linkedin"],
  ];

  function refreshLogoPreviews() {
    const v = encodeURIComponent(String(state.settings.logo_version || "1"));
    $("s_header_logo_preview").src = `/brand/logo-header?v=${v}`;
    $("s_footer_logo_preview").src = `/brand/logo-footer?v=${v}`;
    $("s_favicon_logo_preview").src = `/brand/favicon?v=${v}`;
  }

  async function openSettingsModal() {
    $("settings_error").hidden = true;
    $("s_logo_header_file").value = "";
    $("s_logo_footer_file").value = "";
    $("s_logo_favicon_file").value = "";
    await loadSettings();
    for (const [inputId, key] of SETTINGS_TEXT_FIELDS) {
      $(inputId).value = state.settings[key] ?? "";
    }
    refreshLogoPreviews();
    openModal("settings_modal", "s_company_name");
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        const comma = result.indexOf(",");
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.onerror = () => reject(new Error("تعذّر قراءة ملف الصورة."));
      reader.readAsDataURL(file);
    });
  }

  async function uploadLogoFile(kind, file) {
    if (!file) return;
    const dataBase64 = await readFileAsBase64(file);
    const res = await api("/api/admin/settings/logo", {
      method: "POST",
      body: { kind, data_base64: dataBase64 },
    });
    if (res.settings) applySettingsToState(res.settings);
  }

  async function handleSettingsSave(event) {
    event.preventDefault();
    $("settings_error").hidden = true;
    const payload = {};
    for (const [inputId, key] of SETTINGS_TEXT_FIELDS) {
      payload[key] = $(inputId).value;
    }

    const btn = $("s_save_btn");
    btn.disabled = true;
    try {
      const res = await api("/api/admin/settings", { method: "PUT", body: payload });
      if (res.settings) applySettingsToState(res.settings);

      const headerFile = $("s_logo_header_file").files[0];
      const footerFile = $("s_logo_footer_file").files[0];
      const faviconFile = $("s_logo_favicon_file").files[0];
      if (headerFile) await uploadLogoFile("header", headerFile);
      if (footerFile) await uploadLogoFile("footer", footerFile);
      if (faviconFile) await uploadLogoFile("favicon", faviconFile);

      closeModal("settings_modal");
      toast("تم حفظ إعدادات الشركة والروابط بنجاح. ستظهر فورًا في صفحة التحقق.");
      await loadRecords();
    } catch (err) {
      $("settings_error").textContent = err.message || "تعذّر حفظ الإعدادات.";
      $("settings_error").hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  async function resetLogo(kind) {
    const btnMap = { header: "s_reset_header_logo", footer: "s_reset_footer_logo", favicon: "s_reset_favicon_logo" };
    const fileMap = { header: "s_logo_header_file", footer: "s_logo_footer_file", favicon: "s_logo_favicon_file" };
    const btn = $(btnMap[kind]);
    btn.disabled = true;
    try {
      const res = await api("/api/admin/settings/logo/reset", {
        method: "POST",
        body: { kind },
      });
      if (res.settings) applySettingsToState(res.settings);
      $(fileMap[kind]).value = "";
      refreshLogoPreviews();
      toast(kind === "favicon" ? "تمت استعادة أيقونة الموقع الافتراضية." : "تمت استعادة الشعار الافتراضي.");
    } catch (err) {
      $("settings_error").textContent = err.message || "تعذّر استعادة الشعار.";
      $("settings_error").hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  function previewLocalLogo(inputId, previewId) {
    const input = $(inputId);
    const file = input.files && input.files[0];
    if (!file) return;
    readFileAsBase64(file).then((b64) => {
      const isIco = /\.ico$/i.test(file.name || "");
      const mime = isIco ? "image/x-icon" : (file.type || "image/png");
      $(previewId).src = `data:${mime};base64,${b64}`;
    }).catch(() => {
      refreshLogoPreviews();
    });
  }

  // -------------------------------------------------------------------------
  // Records list, stats, filters, pagination
  // -------------------------------------------------------------------------

  const STATUS_LABELS = {
    valid: "سارية",
    expired: "منتهية الصلاحية",
    revoked: "موقوفة",
  };

  async function loadRecords() {
    const requestId = ++state.listRequestId;
    const params = new URLSearchParams({
      q: state.search,
      status: state.statusFilter,
      page: String(state.page),
      page_size: String(state.pageSize),
    });

    try {
      const data = await api(`/api/admin/records?${params.toString()}`);
      if (requestId !== state.listRequestId) return;

      state.page = data.page;
      state.pageSize = data.page_size;
      state.totalPages = data.total_pages;
      state.total = data.total;

      const serverMs = new Date(data.server_time_utc).getTime();
      if (Number.isFinite(serverMs)) state.serverOffsetMs = serverMs - Date.now();

      updateClock();
      renderStats(data.stats || {});
      renderTable(data.items || []);
      renderPagination();
    } catch (err) {
      if (err.code !== "AUTH_REQUIRED") {
        toast(err.message, "error", 5000);
      }
    }
  }

  function renderStats(stats) {
    const map = {
      stat_total: "total",
      stat_valid: "valid",
      stat_expired: "expired",
      stat_revoked: "revoked",
      stat_override: "override",
      stat_inactive: "inactive",
    };
    for (const [id, key] of Object.entries(map)) {
      $(id).textContent = String(stats[key] ?? 0);
    }
  }

  function renderTable(items) {
    const tbody = $("records_tbody");
    tbody.replaceChildren();
    state.itemsById.clear();

    items.forEach((item) => {
      state.itemsById.set(item.id, item);
      const tr = makeEl("tr", item.is_active ? "" : "is-inactive");

      // 1. Reference
      const refTd = makeEl("td");
      refTd.appendChild(makeEl("code", "ref-code", item.reference_number));
      tr.appendChild(refTd);

      // 2. Customer and type
      const nameTd = makeEl("td");
      nameTd.appendChild(makeEl("span", "cell-main", item.customer_name));
      nameTd.appendChild(makeEl("span", "cell-sub", item.document_type));
      tr.appendChild(nameTd);

      // 3. Issue datetime
      const issueTd = makeEl("td");
      issueTd.appendChild(makeEl("span", "cell-main", item.issued_at_display));
      issueTd.appendChild(makeEl("span", "cell-sub", `UTC${item.timezone_offset}`));
      tr.appendChild(issueTd);

      // 4. Valid until
      const validTd = makeEl("td");
      validTd.appendChild(makeEl("span", "cell-main", item.valid_until_display));
      validTd.appendChild(makeEl("span", "cell-sub", item.valid_until_time ? "حتى وقت محدد" : "حتى نهاية اليوم 23:59:59"));
      tr.appendChild(validTd);

      // 5. Status badges
      const statusTd = makeEl("td");
      const badges = makeEl("div", "row-actions");
      if (!item.is_active) {
        badges.appendChild(makeEl("span", "badge badge-inactive", "غير مفعّل"));
      } else {
        const statusKey = ["valid", "expired", "revoked"].includes(item.computed_status) ? item.computed_status : "revoked";
        badges.appendChild(makeEl("span", `badge badge-${statusKey}`, STATUS_LABELS[statusKey]));
      }
      if (item.is_override && item.is_active) {
        badges.appendChild(makeEl("span", "badge badge-manual", "يدوي"));
      }
      statusTd.appendChild(badges);
      tr.appendChild(statusTd);

      // 6. Verify link actions
      const linkTd = makeEl("td");
      const linkPathEl = makeEl("code", "link-token-text ltr-input", `verify?t=${item.public_token}`);
      linkPathEl.title = fullVerifyUrl(item);
      linkTd.appendChild(linkPathEl);
      const linkActions = makeEl("div", "link-actions");
      linkActions.appendChild(makeButton("نسخ الرابط", "btn btn-outline btn-sm", async () => {
        try {
          await copyText(fullVerifyUrl(item));
          toast(`تم نسخ رابط السجل ${item.reference_number}.`);
        } catch (err) {
          toast(err.message || "تعذّر نسخ الرابط.", "error");
        }
      }));
      linkActions.appendChild(makeButton("فتح", "btn btn-outline btn-sm", () => {
        window.open(item.verify_path, "_blank", "noopener");
      }));
      linkActions.appendChild(makeButton("تعديل الامتداد", "btn btn-outline btn-sm", () => openRecordEditor(item, "f_public_token")));
      linkTd.appendChild(linkActions);
      tr.appendChild(linkTd);

      // 7. Row management actions
      const actionTd = makeEl("td");
      const rowActions = makeEl("div", "row-actions");
      rowActions.appendChild(makeButton("تعديل", "btn btn-outline btn-sm", () => openRecordEditor(item)));
      rowActions.appendChild(makeButton("تجديد الرمز", "btn btn-outline btn-sm", () => confirmRotateToken(item)));
      rowActions.appendChild(makeButton("حذف", "btn btn-danger btn-sm", () => confirmDelete(item)));
      actionTd.appendChild(rowActions);
      tr.appendChild(actionTd);

      tbody.appendChild(tr);
    });

    $("empty_state").hidden = items.length !== 0;
  }

  function renderPagination() {
    $("pagination_info").textContent = `إجمالي النتائج المطابقة: ${state.total} — صفحة ${state.page} من ${state.totalPages}`;
    $("prev_page_btn").disabled = state.page <= 1;
    $("next_page_btn").disabled = state.page >= state.totalPages;
    $("page_size_select").value = String(state.pageSize);
  }

  function confirmRotateToken(item) {
    askConfirm(
      `سيتم توليد رمز رابط جديد للسجل (${item.reference_number})، وسيُصبح الرابط القديم غير صالح. سيتم نسخ الرابط الجديد تلقائيًا بعد نجاح العملية. متابعة؟`,
      async () => {
        const data = await api(`/api/admin/records/${item.id}/rotate-token`, { method: "POST", body: {} });
        closeModal("confirm_modal");
        try {
          await copyText(fullVerifyUrl(data.item));
          toast("تم تجديد رابط التحقق ونسخ الرابط الجديد.");
        } catch (_) {
          toast("تم تجديد الرابط، لكن تعذّر النسخ التلقائي. استخدم زر «نسخ الرابط» في الجدول.", "error", 6000);
        }
        await loadRecords();
      }
    );
  }

  function confirmDelete(item) {
    askConfirm(
      `سيتم حذف السجل (${item.reference_number}) نهائيًا ولن يظهر رابطه بعد ذلك. هل أنت متأكد؟`,
      async () => {
        await api(`/api/admin/records/${item.id}`, { method: "DELETE" });
        closeModal("confirm_modal");
        toast(`تم حذف السجل ${item.reference_number}.`);
        if (state.itemsById.size === 1 && state.page > 1) state.page -= 1;
        await loadRecords();
      }
    );
  }

  // -------------------------------------------------------------------------
  // Add / edit modal and date/time logic
  // -------------------------------------------------------------------------

  function populateOffsets() {
    const offsets = [];
    for (let h = -12; h <= 14; h += 1) {
      const sign = h >= 0 ? "+" : "-";
      offsets.push(`${sign}${String(Math.abs(h)).padStart(2, "0")}:00`);
    }
    ["-03:30", "+03:30", "+04:30", "+05:30", "+05:45", "+06:30", "+09:30"].forEach((extra) => offsets.push(extra));
    offsets.sort((a, b) => parseOffsetMinutes(a) - parseOffsetMinutes(b));

    const select = $("f_offset");
    select.replaceChildren();
    offsets.forEach((off) => {
      const option = makeEl("option", "", `UTC${off}`);
      option.value = off;
      select.appendChild(option);
    });
    select.value = "+04:00";
  }

  function parseOffsetMinutes(offsetStr) {
    const match = /^([+-])(\d{2}):(\d{2})$/.exec(String(offsetStr || "+04:00"));
    if (!match) return 240;
    const sign = match[1] === "+" ? 1 : -1;
    return sign * (Number(match[2]) * 60 + Number(match[3]));
  }

  function shiftedDateForOffset(epochMs, offsetStr) {
    return new Date(epochMs + parseOffsetMinutes(offsetStr) * 60_000);
  }

  function localDatetimeInputValue(epochMs, offsetStr, includeSeconds = true) {
    const d = shiftedDateForOffset(epochMs, offsetStr);
    const base = d.toISOString().slice(0, includeSeconds ? 19 : 16);
    return base;
  }

  function localDateInputValue(epochMs, offsetStr) {
    return shiftedDateForOffset(epochMs, offsetStr).toISOString().slice(0, 10);
  }

  function parseLocalToEpoch(localValue, offsetStr) {
    const raw = String(localValue || "").trim();
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(raw);
    if (!m) return NaN;
    const [, ys, mos, ds, hs, mins, secs] = m;
    const asUtc = Date.UTC(Number(ys), Number(mos) - 1, Number(ds), Number(hs), Number(mins), Number(secs || 0));
    const d = new Date(asUtc);
    if (d.getUTCFullYear() !== Number(ys) || d.getUTCMonth() !== Number(mos) - 1 || d.getUTCDate() !== Number(ds)) {
      return NaN;
    }
    return asUtc - parseOffsetMinutes(offsetStr) * 60_000;
  }

  function formatPreviewDisplay(epochMs, offsetStr, includeTime) {
    const d = shiftedDateForOffset(epochMs, offsetStr);
    const day = String(d.getUTCDate()).padStart(2, "0");
    const mon = MONTHS[d.getUTCMonth()];
    const year = d.getUTCFullYear();
    const datePart = `${day}-${mon}-${year}`;
    if (!includeTime) return datePart;
    return `${datePart} ${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
  }

  function updatePreview() {
    const offset = $("f_offset").value || "+04:00";
    const issuedMs = parseLocalToEpoch($("f_issued_at").value, offset);
    const dateVal = $("f_valid_date").value;
    const timeVal = $("f_valid_time").value;
    const expiryMs = dateVal
      ? parseLocalToEpoch(`${dateVal}T${timeVal || "23:59:59"}`, offset)
      : NaN;

    $("pv_issued").textContent = Number.isFinite(issuedMs)
      ? `${formatPreviewDisplay(issuedMs, offset, true)} (UTC${offset})`
      : "—";
    $("pv_valid").textContent = Number.isFinite(expiryMs)
      ? `${formatPreviewDisplay(expiryMs, offset, Boolean(timeVal))}${timeVal ? " (UTC" + offset + ")" : ` حتى 23:59:59 (UTC${offset})`}`
      : "—";

    let statusText = "—";
    if (!$("f_is_active").checked) {
      statusText = "لن يظهر في صفحة التحقق (السجل غير مفعّل)";
    } else {
      const mode = $("f_status_mode").value;
      if (mode === "valid") statusText = "سارية (محددة يدويًا)";
      else if (mode === "expired") statusText = "منتهية الصلاحية (محددة يدويًا)";
      else if (mode === "revoked") statusText = "موقوفة (محددة يدويًا)";
      else if (Number.isFinite(expiryMs)) {
        const nowMs = Date.now() + state.serverOffsetMs;
        statusText = nowMs > expiryMs ? "منتهية الصلاحية (تلقائي من التاريخ)" : "سارية (تلقائي من التاريخ)";
      }
    }
    $("pv_status").textContent = statusText;
  }

  function openRecordEditor(item, focusId) {
    $("record_form").reset();
    $("f_issuer").value = state.settings.company_name || DEFAULT_COMPANY_NAME;

    if (item) {
      $("record_modal_title").textContent = `تعديل السجل: ${item.reference_number}`;
      $("record_id").value = String(item.id);
      $("f_reference").value = item.reference_number;
      $("f_public_token").value = item.public_token || "";
      $("f_customer").value = item.customer_name;
      $("f_type").value = item.document_type;
      $("f_issued_at").value = item.issued_at_local;
      $("f_offset").value = item.timezone_offset;
      if (!$("f_offset").value) {
        const opt = makeEl("option", "", `UTC${item.timezone_offset}`);
        opt.value = item.timezone_offset;
        $("f_offset").appendChild(opt);
        $("f_offset").value = item.timezone_offset;
      }
      $("f_valid_date").value = item.valid_until_date;
      $("f_valid_time").value = item.valid_until_time || "";
      $("f_status_mode").value = item.status_mode;
      $("f_is_active").checked = Boolean(item.is_active);
      $("f_notes").value = item.admin_notes || "";
    } else {
      $("record_modal_title").textContent = "إضافة مستند جديد";
      $("record_id").value = "";
      $("f_reference").value = "";
      $("f_public_token").value = generateLinkToken();
      $("f_customer").value = "";
      $("f_type").value = "No Liability Letter";
      $("f_offset").value = "+04:00";
      const nowMs = Date.now() + state.serverOffsetMs;
      $("f_issued_at").value = localDatetimeInputValue(nowMs, "+04:00", true);
      $("f_valid_date").value = localDateInputValue(nowMs + 7 * 86_400_000, "+04:00");
      $("f_valid_time").value = "";
      $("f_status_mode").value = "auto";
      $("f_is_active").checked = true;
      $("f_notes").value = "";
    }

    updatePreview();
    updateTokenLinkPreview();
    openModal("record_modal", focusId || "f_customer");
    if (focusId === "f_public_token") {
      window.setTimeout(() => $("f_public_token").select(), 60);
    }
  }

  async function handleRecordSave(event) {
    event.preventDefault();
    const id = $("record_id").value;
    const offset = $("f_offset").value;

    if (Number.isNaN(parseLocalToEpoch($("f_issued_at").value, offset))) {
      toast("تاريخ ووقت الإصدار غير صالحين.", "error");
      $("f_issued_at").focus();
      return;
    }

    const tokenValue = extractTokenFromInput($("f_public_token").value);
    $("f_public_token").value = tokenValue;
    updateTokenLinkPreview();
    if (tokenValue && !/^[A-Za-z0-9_-]{1,120}$/.test(tokenValue)) {
      toast("رمز رابط الشهادة يجب أن يكون حروفًا إنجليزية أو أرقامًا (مع - و _ فقط) دون مسافات وبحد أقصى 120 حرفًا.", "error", 6000);
      $("f_public_token").focus();
      return;
    }

    const payload = {
      reference_number: $("f_reference").value.trim().toUpperCase(),
      public_token: tokenValue,
      customer_name: $("f_customer").value,
      document_type: $("f_type").value,
      issued_at_local: $("f_issued_at").value,
      timezone_offset: offset,
      valid_until_date: $("f_valid_date").value,
      valid_until_time: $("f_valid_time").value,
      status_mode: $("f_status_mode").value,
      is_active: $("f_is_active").checked,
      admin_notes: $("f_notes").value,
    };

    const btn = $("record_submit_btn");
    btn.disabled = true;
    try {
      if (id) {
        await api(`/api/admin/records/${id}`, { method: "PUT", body: payload });
        toast("تم تحديث بيانات السجل بنجاح.");
      } else {
        await api("/api/admin/records", { method: "POST", body: payload });
        toast("تم إضافة المستند بنجاح. يمكنك نسخ رابطه من الجدول.");
        state.page = 1;
      }
      closeModal("record_modal");
      await loadRecords();
    } catch (err) {
      toast(err.message, "error", 5200);
    } finally {
      btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------------
  // Clock and auto-refresh
  // -------------------------------------------------------------------------

  function updateClock() {
    const now = new Date(Date.now() + state.serverOffsetMs);
    $("server_clock_utc").textContent = now.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }

  // -------------------------------------------------------------------------
  // Events and bootstrap
  // -------------------------------------------------------------------------

  function bindEvents() {
    $("login_form").addEventListener("submit", handleLogin);
    $("logout_btn").addEventListener("click", handleLogout);
    $("password_form").addEventListener("submit", handlePasswordChange);
    $("open_password_modal").addEventListener("click", openPasswordModal);
    $("change_pw_banner_btn").addEventListener("click", openPasswordModal);

    $("open_settings_modal").addEventListener("click", openSettingsModal);
    $("settings_form").addEventListener("submit", handleSettingsSave);
    $("s_reset_header_logo").addEventListener("click", () => resetLogo("header"));
    $("s_reset_footer_logo").addEventListener("click", () => resetLogo("footer"));
    $("s_reset_favicon_logo").addEventListener("click", () => resetLogo("favicon"));
    $("s_logo_header_file").addEventListener("change", () => previewLocalLogo("s_logo_header_file", "s_header_logo_preview"));
    $("s_logo_footer_file").addEventListener("change", () => previewLocalLogo("s_logo_footer_file", "s_footer_logo_preview"));
    $("s_logo_favicon_file").addEventListener("change", () => previewLocalLogo("s_logo_favicon_file", "s_favicon_logo_preview"));

    $("add_record_btn").addEventListener("click", () => openRecordEditor(null));
    $("record_form").addEventListener("submit", handleRecordSave);
    $("f_public_token").addEventListener("input", updateTokenLinkPreview);
    $("f_public_token").addEventListener("blur", () => {
      const v = extractTokenFromInput($("f_public_token").value);
      $("f_public_token").value = v;
      updateTokenLinkPreview();
    });
    $("f_gen_token_btn").addEventListener("click", () => {
      $("f_public_token").value = generateLinkToken();
      updateTokenLinkPreview();
    });
    $("f_copy_token_btn").addEventListener("click", async () => {
      const token = extractTokenFromInput($("f_public_token").value) || generateLinkToken();
      $("f_public_token").value = token;
      updateTokenLinkPreview();
      try {
        await copyText(`${window.location.origin}/verify?t=${token}`);
        toast("تم نسخ رابط الشهادة بالامتداد المحدد.");
      } catch (err) {
        toast(err.message || "تعذّر نسخ الرابط.", "error");
      }
    });

    ["f_issued_at", "f_offset", "f_valid_date", "f_valid_time", "f_status_mode", "f_is_active"].forEach((id) => {
      $(id).addEventListener("input", updatePreview);
      $(id).addEventListener("change", updatePreview);
    });

    $("f_offset").addEventListener("change", () => {
      // Keep the currently displayed wall time and recompute against the new offset in preview.
      updatePreview();
    });

    $("f_issued_at").addEventListener("change", () => {
      // If user changes issue date only on desktop pickers, also offer sensible default validity if untouched.
      updatePreview();
    });

    $("search_input").addEventListener("input", () => {
      window.clearTimeout(state.searchTimer);
      state.searchTimer = window.setTimeout(() => {
        state.search = $("search_input").value.trim();
        state.page = 1;
        loadRecords();
      }, 280);
    });

    $("status_filter").addEventListener("change", () => {
      state.statusFilter = $("status_filter").value;
      state.page = 1;
      loadRecords();
    });

    $("refresh_btn").addEventListener("click", () => loadRecords());
    $("prev_page_btn").addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        loadRecords();
      }
    });
    $("next_page_btn").addEventListener("click", () => {
      if (state.page < state.totalPages) {
        state.page += 1;
        loadRecords();
      }
    });
    $("page_size_select").addEventListener("change", () => {
      state.pageSize = Number($("page_size_select").value) || 20;
      state.page = 1;
      loadRecords();
    });

    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.getAttribute("data-close")));
    });

    document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
      backdrop.addEventListener("click", (event) => {
        if (event.target === backdrop && backdrop.id !== "confirm_modal") {
          closeModal(backdrop.id);
        }
      });
    });

    $("confirm_yes_btn").addEventListener("click", async () => {
      if (!state.confirmCallback) {
        closeModal("confirm_modal");
        return;
      }
      const callback = state.confirmCallback;
      const btn = $("confirm_yes_btn");
      btn.disabled = true;
      try {
        await callback();
        state.confirmCallback = null;
      } catch (err) {
        toast(err.message || "تعذّر تنفيذ الإجراء.", "error", 5000);
      } finally {
        btn.disabled = false;
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      const openModals = Array.from(document.querySelectorAll(".modal-backdrop:not([hidden])"));
      if (openModals.length) {
        const top = openModals[openModals.length - 1];
        state.confirmCallback = top.id === "confirm_modal" ? null : state.confirmCallback;
        closeModal(top.id);
      }
    });

    window.setInterval(updateClock, 1000);
    window.setInterval(() => {
      if ($("dashboard_view").hidden) return;
      if (document.visibilityState !== "visible") return;
      if (anyModalOpen()) return;
      loadRecords();
    }, 30_000);
  }

  async function init() {
    populateOffsets();
    bindEvents();

    try {
      const pub = await api("/api/public-config");
      if (pub && pub.site) applySettingsToState(pub.site);
    } catch (_) {
      // Public logo config is optional for initial render.
    }

    try {
      const session = await api("/api/admin/session");
      if (session.authenticated) {
        enterDashboard(session);
      } else {
        showLogin(false);
      }
    } catch (_) {
      showLogin(false);
      $("login_error").textContent = "تعذّر الاتصال بالخادم. تأكد من تشغيل app.py ثم أعد تحميل الصفحة.";
      $("login_error").hidden = false;
    }
  }

  init();
})();
