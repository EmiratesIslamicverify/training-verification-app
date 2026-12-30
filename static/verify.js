"use strict";

(() => {
  const $ = (id) => document.getElementById(id);

  function setText(el, value) {
    const text = String(value);
    if (el && el.textContent !== text) el.textContent = text;
  }

  const DEFAULT_SITE = {
    company_name: "Aurora Document Services",
    support_email: "support@aurora-documents.example",
    header_title: "Verify Document",
    tab_title: "Document Verification Centre",
    footer_note: "Aurora Document Services — Document Verification Portal",
    default_ref: "DEMO-EXPIRED-02",
    company_website: "",
    privacy_url: "",
    terms_url: "",
    social_facebook: "",
    social_twitter: "",
    social_instagram: "",
    social_youtube: "",
    social_linkedin: "",
    copyright_line: "Copyright © 2026",
    logo_version: "1",
  };

  const STATUS_ICONS = {
    valid: "/static/icon-valid.svg",
    expired: "/static/icon-expired.svg",
    revoked: "/static/icon-revoked.svg",
    notfound: "/static/icon-notfound.svg",
  };

  const STATUS_TITLES = {
    valid: "This document is valid",
    expired: "This document is expired",
    revoked: "This document is revoked",
  };

  let currentSite = { ...DEFAULT_SITE };
  let requestSeq = 0;
  let lastLogoVersion = null;

  // Managed links — clicking is prevented only when an optional link URL is not set yet.
  const managedLinks = new Map();

  function safeUrl(raw, fallback = "") {
    const value = raw === null || raw === undefined ? "" : String(raw).trim();
    return value || fallback;
  }

  function configureLink(el, url, openInNewTab) {
    if (!el) return;
    const clean = safeUrl(url, "");
    managedLinks.set(el, clean);
    const href = clean || "#";
    if (el.getAttribute("href") !== href) el.setAttribute("href", href);
    if (clean && openInNewTab) {
      if (el.getAttribute("target") !== "_blank") el.setAttribute("target", "_blank");
      if (el.getAttribute("rel") !== "noopener noreferrer") el.setAttribute("rel", "noopener noreferrer");
    } else {
      if (el.hasAttribute("target")) el.removeAttribute("target");
      if (el.hasAttribute("rel")) el.removeAttribute("rel");
    }
  }

  function applySite(rawSite) {
    currentSite = { ...DEFAULT_SITE, ...(rawSite || {}) };

    setText($("header_title"), currentSite.header_title ?? "Verify Document");
    const tabTitle = String(currentSite.tab_title ?? DEFAULT_SITE.tab_title);
    if (document.title !== tabTitle) document.title = tabTitle;
    setText($("footer_note_line"), currentSite.footer_note ?? DEFAULT_SITE.footer_note);
    setText($("copyright_line"), currentSite.copyright_line ?? DEFAULT_SITE.copyright_line);

    const supportEmail = String(currentSite.support_email ?? DEFAULT_SITE.support_email).trim();
    const supportLink = $("support_email_link");
    if (supportLink) {
      setText(supportLink, supportEmail);
      const mailHref = `mailto:${encodeURIComponent(supportEmail).replace(/%40/g, "@")}`;
      if (supportLink.getAttribute("href") !== mailHref) supportLink.setAttribute("href", mailHref);
    }

    const logoVersion = String(currentSite.logo_version || "1");
    if (logoVersion !== lastLogoVersion) {
      lastLogoVersion = logoVersion;
      const suffix = `?v=${encodeURIComponent(logoVersion)}`;
      setImageSrc($("header_logo_img"), `/brand/logo-header${suffix}`);
      setImageSrc($("footer_logo_img"), `/brand/logo-footer${suffix}`);
      const faviconEl = $("favicon_link");
      if (faviconEl && faviconEl.getAttribute("href") !== `/brand/favicon${suffix}`) {
        faviconEl.setAttribute("href", `/brand/favicon${suffix}`);
      }
    }

    // Logo (top-left) and X close button (top-right) -> company main website.
    const homeUrl = safeUrl(currentSite.company_website, "/") || "/";
    configureLink($("brand_link"), homeUrl, false);
    configureLink($("close_link"), homeUrl, false);

    // Footer policy links (same tab).
    configureLink($("privacy_link"), currentSite.privacy_url, false);
    configureLink($("terms_link"), currentSite.terms_url, false);

    // Five social media links (same tab).
    configureLink($("social_facebook"), currentSite.social_facebook, false);
    configureLink($("social_twitter"), currentSite.social_twitter, false);
    configureLink($("social_instagram"), currentSite.social_instagram, false);
    configureLink($("social_youtube"), currentSite.social_youtube, false);
    configureLink($("social_linkedin"), currentSite.social_linkedin, false);
  }

  function setImageSrc(img, src) {
    if (img && img.getAttribute("src") !== src) img.setAttribute("src", src);
  }

  function renderRecord(rec) {
    const status = Object.prototype.hasOwnProperty.call(STATUS_TITLES, rec.status) ? rec.status : "revoked";
    setImageSrc($("status_icon"), STATUS_ICONS[status]);
    setText($("status_title"), STATUS_TITLES[status]);
    setText($("status_desc"), `This is an authentic document issued by ${rec.document_issuer} on ${rec.issued_at_display}`);

    setText($("field_issuer"), rec.document_issuer ?? "—");
    setText($("field_type"), rec.document_type || "—");
    setText($("field_customer"), rec.customer_name || "—");
    setText($("field_ref"), rec.reference_number || "—");
    setText($("field_valid_till"), rec.valid_until_display || "—");
  }

  function renderNotFound(reason) {
    let title = "Document not found";
    let desc = "We could not find a document matching the provided reference. Please check the reference number and try again.";

    if (reason === "invalid_link") {
      title = "Invalid verification link";
      desc = "This verification link is not valid. Please use a valid link or search by reference number.";
    } else if (reason === "empty") {
      title = "Document Verification";
      desc = "Please enter a reference number to verify a document.";
    } else if (reason === "network") {
      title = "Verification temporarily unavailable";
      desc = "Could not reach the verification service. Please check your connection and try again.";
    }

    setImageSrc($("status_icon"), STATUS_ICONS.notfound);
    setText($("status_title"), title);
    setText($("status_desc"), desc);

    setText($("field_issuer"), currentSite.company_name || "—");
    setText($("field_type"), "—");
    setText($("field_customer"), "—");
    setText($("field_ref"), "—");
    setText($("field_valid_till"), "—");
  }

  async function runVerification() {
    const seq = ++requestSeq;
    const params = new URLSearchParams(window.location.search);
    const token = (params.get("t") || "").trim();
    const ref = (params.get("ref") || "").trim();

    const query = new URLSearchParams();
    if (token) query.set("t", token);
    else if (ref) query.set("ref", ref);

    const suffix = query.toString() ? `?${query.toString()}` : "";
    try {
      const response = await fetch(`/api/verify${suffix}`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      if (seq !== requestSeq) return;
      const data = await response.json();
      if (seq !== requestSeq) return;

      if (data && data.site) applySite(data.site);
      if (data && data.found && data.record) {
        renderRecord(data.record);
      } else {
        renderNotFound((data && data.reason) || "not_found");
      }
    } catch (_) {
      if (seq !== requestSeq) return;
      renderNotFound("network");
    }
  }

  function bindEvents() {
    // Prevent placeholder navigation on links that have no URL configured yet.
    managedLinks.forEach((_, el) => {
      el.addEventListener("click", (event) => {
        if (!managedLinks.get(el)) event.preventDefault();
      });
    });

    window.addEventListener("popstate", () => {
      runVerification();
    });
  }

  bindEvents();
  runVerification();
})();
