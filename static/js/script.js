/**
 * Password Strength Checker – Real-Time Client-Side Analysis
 *
 * Includes:
 * - Local real-time strength evaluation (0–30 Weak, 31–60 Medium, 61–100 Strong)
 * - Configurable Password Policy Checker (NIST / Corporate / High Security)
 * - Opt-in Have I Been Pwned k-anonymity check (sends only 5-char SHA-1 prefix)
 * - Multi-language support (English, Hindi, Spanish)
 *
 * Security notes:
 * - Typing triggers zero network requests.
 * - Passwords are never logged or stored in localStorage, sessionStorage, or cookies.
 */

const I18N = {
  en: {
    title: "Password Strength Checker",
    subtitle: "Real-time client-side analysis. Your input stays in this browser tab and is never sent or stored.",
    password_label: "Password",
    show: "Show",
    hide: "Hide",
    copy_btn: "Copy",
    copied: "Copied",
    clear_btn: "Clear",
    empty_error: "Please enter a password to evaluate.",
    analyze_btn: "Analyze Password",
    generate_btn: "Generate Strong Password",
    hibp_btn: "Check Breach Database",
    strength_label: "Strength",
    waiting: "Waiting",
    weak: "Weak",
    medium: "Medium",
    strong: "Strong",
    tip_note: "Length and unpredictability matter most. A long passphrase (e.g., River!Cloud7Garden) is stronger than a short password with symbols (e.g., Rahul@123).",
    policy_title: "Policy checker",
    policy_empty: "Enter a password to check compliance against the selected policy.",
    empty_state: "Start typing a password on the left to inspect its length, blocklist status, predictable patterns, character types, policy compliance, and improvement tips.",
    breakdown_title: "Analysis breakdown",
    summary_title: "Summary",
    suggestions_title: "Suggestions to improve",
    chk_length: "Length",
    chk_common: "Common List",
    chk_patterns: "Patterns",
    chk_upper: "Uppercase",
    chk_lower: "Lowercase",
    chk_number: "Numbers",
    chk_special: "Special",
    pass: "Pass",
    fail: "Fail",
    matched: "Matched",
    passed: "Passed",
    review: "Review",
    clear: "Clear",
    yes: "Yes",
    no: "No",
    hibp_checking: "Checking k-anonymity breach database (sending only 5-char SHA-1 prefix)...",
    hibp_safe: "Good news: this password was not found in the HIBP breach dataset.",
    hibp_found: "Warning: found in {count} known data breaches. Do not use this password.",
    hibp_error: "Could not reach HIBP right now (network/offline). Local checks still apply.",
    hibp_empty: "Enter a password first to check the breach database.",
  },
  hi: {
    title: "पासवर्ड स्ट्रेंथ चेकर",
    subtitle: "रियल-टाइम ब्राउज़र विश्लेषण। आपका पासवर्ड इस टैब में ही रहता है और कभी स्टोर नहीं होता।",
    password_label: "पासवर्ड",
    show: "दिखाएँ",
    hide: "छुपाएँ",
    copy_btn: "कॉपी",
    copied: "कॉपी हुआ",
    clear_btn: "साफ़ करें",
    empty_error: "कृपया जाँच के लिए एक पासवर्ड दर्ज करें।",
    analyze_btn: "पासवर्ड जाँचें",
    generate_btn: "मज़बूत पासवर्ड बनाएँ",
    hibp_btn: "ब्रीच डेटाबेस जाँचें",
    strength_label: "मज़बूती",
    waiting: "प्रतीक्षा में",
    weak: "कमज़ोर",
    medium: "मध्यम",
    strong: "मज़बूत",
    tip_note: "लंबाई और अनिश्चितता सबसे महत्वपूर्ण हैं। एक लंबा पासफ़्रेज़ छोटे जटिल पासवर्ड से बेहतर होता है।",
    policy_title: "पॉलिसी चेकर",
    policy_empty: "चुनी गई पॉलिसी के विरुद्ध जाँच के लिए पासवर्ड दर्ज करें।",
    empty_state: "लंबाई, कॉमन ब्लॉकलिस्ट, पैटर्न, पॉलिसी और सुधार सुझाव देखने के लिए बाईं ओर पासवर्ड लिखें।",
    breakdown_title: "विश्लेषण विवरण",
    summary_title: "सारांश",
    suggestions_title: "सुधार के सुझाव",
    chk_length: "लंबाई",
    chk_common: "कॉमन सूची",
    chk_patterns: "पैटर्न",
    chk_upper: "अपरकेस",
    chk_lower: "लोअरकेस",
    chk_number: "अंक",
    chk_special: "विशेष चिह्न",
    pass: "पास",
    fail: "फेल",
    matched: "मैच हुआ",
    passed: "पास",
    review: "जाँचें",
    clear: "साफ़",
    yes: "हाँ",
    no: "नहीं",
    hibp_checking: "k-anonymity ब्रीच डेटाबेस जाँचा जा रहा है (केवल 5-अक्षर SHA-1 प्रीफ़िक्स भेजा गया)...",
    hibp_safe: "अच्छी खबर: यह पासवर्ड HIBP ब्रीच डेटासेट में नहीं मिला।",
    hibp_found: "चेतावनी: यह पासवर्ड {count} ज्ञात डेटा ब्रीच में मिला। इसका उपयोग न करें।",
    hibp_error: "अभी HIBP से कनेक्ट नहीं हो सका। लोकल जाँच अभी भी सक्रिय है।",
    hibp_empty: "ब्रीच डेटाबेस जाँचने के लिए पहले पासवर्ड दर्ज करें।",
  },
  es: {
    title: "Verificador de Contraseñas",
    subtitle: "Análisis local en tiempo real. Tu contraseña permanece en tu navegador y nunca se almacena.",
    password_label: "Contraseña",
    show: "Mostrar",
    hide: "Ocultar",
    copy_btn: "Copiar",
    copied: "Copiado",
    clear_btn: "Limpiar",
    empty_error: "Por favor, introduce una contraseña para evaluar.",
    analyze_btn: "Analizar",
    generate_btn: "Generar segura",
    hibp_btn: "Comprobar filtraciones",
    strength_label: "Seguridad",
    waiting: "Esperando",
    weak: "Débil",
    medium: "Media",
    strong: "Fuerte",
    tip_note: "La longitud y la impredecibilidad son lo más importante. Una frase larga es mejor que una contraseña corta con símbolos.",
    policy_title: "Verificador de política",
    policy_empty: "Introduce una contraseña para comprobar el cumplimiento de la política.",
    empty_state: "Empieza a escribir a la izquierda para ver longitud, lista común, patrones, cumplimiento y consejos.",
    breakdown_title: "Desglose del análisis",
    summary_title: "Resumen",
    suggestions_title: "Sugerencias para mejorar",
    chk_length: "Longitud",
    chk_common: "Lista común",
    chk_patterns: "Patrones",
    chk_upper: "Mayúsculas",
    chk_lower: "Minúsculas",
    chk_number: "Números",
    chk_special: "Especiales",
    pass: "Cumple",
    fail: "Falla",
    matched: "Coincide",
    passed: "Bien",
    review: "Revisar",
    clear: "Limpio",
    yes: "Sí",
    no: "No",
    hibp_checking: "Consultando base de filtraciones (solo prefijo SHA-1 de 5 caracteres)...",
    hibp_safe: "Buenas noticias: esta contraseña no aparece en las filtraciones conocidas de HIBP.",
    hibp_found: "Advertencia: encontrada en {count} filtraciones conocidas. No la uses.",
    hibp_error: "No se pudo conectar con HIBP ahora mismo. El análisis local sigue activo.",
    hibp_empty: "Introduce primero una contraseña para comprobar filtraciones.",
  },
};

const POLICIES = {
  nist: [
    { label: "Minimum 12 characters", test: (r) => r.length >= 12 },
    { label: "Not in common blocklist", test: (r) => !r.isCommon },
    { label: "No predictable patterns", test: (r) => !r.anyPattern },
  ],
  corporate: [
    { label: "Minimum 10 characters", test: (r) => r.length >= 10 },
    { label: "At least 3 character types", test: (r) => r.diversityCount >= 3 },
    { label: "Not in common blocklist", test: (r) => !r.isCommon },
  ],
  high: [
    { label: "Minimum 16 characters", test: (r) => r.length >= 16 },
    { label: "All 4 character types", test: (r) => r.diversityCount === 4 },
    { label: "Not in common blocklist", test: (r) => !r.isCommon },
    { label: "No predictable patterns", test: (r) => !r.anyPattern },
  ],
};

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("password-form");
  const passwordInput = document.getElementById("password");
  const toggleBtn = document.getElementById("toggle-password");
  const copyBtn = document.getElementById("copy-btn");
  const clearBtn = document.getElementById("clear-btn");
  const generateBtn = document.getElementById("generate-btn");
  const hibpBtn = document.getElementById("hibp-btn");
  const hibpResult = document.getElementById("hibp-result");
  const validationMsg = document.getElementById("validation-msg");
  const policySelect = document.getElementById("policy-select");
  const policyResult = document.getElementById("policy-result");

  const resultSection = document.getElementById("result-section");
  const emptyState = document.getElementById("empty-state");
  const strengthBadge = document.getElementById("strength-badge");
  const strengthBar = document.getElementById("strength-bar");
  const scoreValue = document.getElementById("score-value");
  const checksGrid = document.getElementById("checks-grid");
  const reasonsSection = document.getElementById("reasons-section");
  const reasonsList = document.getElementById("reasons-list");
  const suggestionsList = document.getElementById("suggestions-list");

  const COMMON_PASSWORDS = new Set([
    "123456",
    "password",
    "123456789",
    "qwerty",
    "admin",
    "password123",
    "welcome",
    "admin123",
    "welcome123",
  ]);

  function getLang() {
    const lang = document.documentElement.getAttribute("data-lang") || "en";
    return I18N[lang] ? lang : "en";
  }

  function t(key) {
    const lang = getLang();
    return I18N[lang][key] || I18N.en[key] || key;
  }

  function applyStaticTranslations() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
    toggleBtn.textContent = passwordInput.type === "text" ? t("hide") : t("show");
  }

  function toggleVisibility() {
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    toggleBtn.textContent = showing ? t("show") : t("hide");
    toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  }

  function resetHibp() {
    if (!hibpResult) return;
    hibpResult.className = "hibp-box d-none mb-3";
    hibpResult.textContent = "";
  }

  function clearAll() {
    passwordInput.value = "";
    passwordInput.type = "password";
    toggleBtn.textContent = t("show");
    validationMsg.classList.add("d-none");
    resultSection.classList.add("d-none");
    if (emptyState) emptyState.classList.remove("d-none");
    strengthBadge.className = "status-pill neutral";
    strengthBadge.textContent = t("waiting");
    scoreValue.textContent = "0";
    strengthBar.style.width = "0%";
    strengthBar.style.backgroundColor = "transparent";
    checksGrid.innerHTML = "";
    reasonsList.innerHTML = "";
    if (suggestionsList) suggestionsList.innerHTML = "";
    resetHibp();
    renderPolicy(null);
  }

  function generateSecurePassword(length = 16) {
    const alphabet =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
    const bytes = new Uint32Array(length);
    window.crypto.getRandomValues(bytes);
    let result = "";
    for (let i = 0; i < length; i++) {
      result += alphabet[bytes[i] % alphabet.length];
    }
    return result;
  }

  function detectPatterns(password) {
    const lower = password.toLowerCase();
    const seqDigits = /(012|123|234|345|456|567|678|789|890)/;
    const seqLetters =
      /(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i;
    const repeats = /(.)\1{3,}/;
    const repeatedSubstr = /(.{2,})\1+/i;
    const keyboardWalks = ["qwerty", "asdfgh", "zxcvbn", "qwert", "12345"];

    return {
      hasSeqNumbers: seqDigits.test(password),
      hasSeqLetters: seqLetters.test(password),
      hasRepeats: repeats.test(password),
      hasRepeatedSubstr: repeatedSubstr.test(password),
      hasKeyboardWalk: keyboardWalks.some((w) => lower.includes(w)),
    };
  }

  function analyzePasswordLocal(password) {
    const length = password.length;
    const hasUpper = /\p{Lu}/u.test(password) || /[A-Z]/.test(password);
    const hasLower = /\p{Ll}/u.test(password) || /[a-z]/.test(password);
    const hasNumber = /\p{N}/u.test(password) || /[0-9]/.test(password);
    const hasSpecial = /[^\p{L}\p{N}]/u.test(password);
    const isCommon = COMMON_PASSWORDS.has(password.trim().toLowerCase());
    const patterns = detectPatterns(password);
    const diversityCount = [hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;

    let lenScore = 10;
    if (length >= 15) lenScore = 30;
    else if (length >= 12) lenScore = 25;
    else if (length >= 8) lenScore = 20;

    const divScore =
      diversityCount >= 4 ? 10 : diversityCount === 3 ? 7 : diversityCount === 2 ? 4 : 0;

    const commonScore = isCommon ? 0 : 20;

    let patScore = 25;
    if (patterns.hasSeqLetters) patScore -= 12;
    if (patterns.hasSeqNumbers) patScore -= 12;
    if (patterns.hasRepeats) patScore -= 8;
    if (patterns.hasKeyboardWalk) patScore -= 10;
    if (patterns.hasRepeatedSubstr) patScore -= 6;
    patScore = Math.max(patScore, 0);

    const uniqueCount = new Set(password).size;
    const uniqueRatio = length > 0 ? uniqueCount / length : 0;
    const guessScore = Math.round(
      Math.min(15, uniqueRatio * 10 + (length >= 14 ? 5 : length >= 10 ? 3 : 0))
    );

    let score = Math.min(100, Math.max(0, lenScore + divScore + commonScore + patScore + guessScore));
    const anyPattern = Object.values(patterns).some(Boolean);

    let strengthLevel = "Weak";
    if (isCommon) {
      score = Math.min(score, 25);
      strengthLevel = "Weak";
    } else if (length < 8) {
      score = Math.min(score, 30);
      strengthLevel = "Weak";
    } else if (anyPattern && length < 12) {
      score = Math.min(score, 58);
      strengthLevel = score <= 30 ? "Weak" : "Medium";
    } else if (score <= 30) {
      strengthLevel = "Weak";
    } else if (score <= 60) {
      strengthLevel = "Medium";
    } else {
      strengthLevel = "Strong";
    }

    const reasons = [];
    if (length < 8) reasons.push("Very short password (under 8 characters).");
    else if (length < 12) reasons.push("Moderate length (8–11 characters); longer is stronger.");
    else reasons.push(`Good length (${length} characters).`);

    if (isCommon) reasons.push("Matches a commonly used password in the blocklist.");
    if (patterns.hasSeqLetters) reasons.push("Contains a predictable letter sequence.");
    if (patterns.hasSeqNumbers) reasons.push("Contains a predictable number sequence.");
    if (patterns.hasRepeats) reasons.push("Contains repeated characters.");
    if (patterns.hasRepeatedSubstr) reasons.push("Contains a repeated substring pattern.");
    if (patterns.hasKeyboardWalk) reasons.push("Contains a keyboard walk pattern (e.g., qwerty).");
    if (!anyPattern && !isCommon) reasons.push("No major predictable patterns detected.");

    const suggestions = [];
    if (isCommon) suggestions.push("Avoid commonly used passwords; choose something unique.");
    if (length < 12) suggestions.push("Use a longer password or passphrase (12+ characters recommended).");
    if (patterns.hasSeqLetters || patterns.hasSeqNumbers)
      suggestions.push("Avoid sequential letters or numbers (e.g., abc, 12345).");
    if (patterns.hasRepeats || patterns.hasRepeatedSubstr)
      suggestions.push("Avoid repeated characters or repeated patterns.");
    if (patterns.hasKeyboardWalk)
      suggestions.push("Avoid keyboard walks such as qwerty or asdfgh.");
    if (strengthLevel === "Medium" && suggestions.length === 0)
      suggestions.push("Add more length or unrelated words to increase unpredictability.");
    if (suggestions.length === 0)
      suggestions.push("Strong candidate! Store it in a password manager and avoid reusing it.");

    return {
      length,
      hasUpper,
      hasLower,
      hasNumber,
      hasSpecial,
      diversityCount,
      isCommon,
      patterns,
      anyPattern,
      score,
      strengthLevel,
      reasons,
      suggestions: [...new Set(suggestions)],
    };
  }

  function renderCheck(label, value, ok) {
    const div = document.createElement("div");
    div.className = `check-item ${ok ? "pass" : "warn"}`;
    const left = document.createElement("span");
    left.textContent = label;
    const right = document.createElement("strong");
    right.textContent = value;
    div.appendChild(left);
    div.appendChild(right);
    return div;
  }

  function renderPolicy(result) {
    if (!policyResult || !policySelect) return;
    if (!result) {
      policyResult.textContent = t("policy_empty");
      return;
    }
    const rules = POLICIES[policySelect.value] || POLICIES.nist;
    policyResult.innerHTML = "";
    rules.forEach((rule) => {
      const passed = rule.test(result);
      const row = document.createElement("div");
      row.className = "policy-row";
      const label = document.createElement("span");
      label.textContent = rule.label;
      const status = document.createElement("span");
      status.className = passed ? "policy-pass" : "policy-fail";
      status.textContent = passed ? t("pass") : t("fail");
      row.appendChild(label);
      row.appendChild(status);
      policyResult.appendChild(row);
    });
  }

  function renderAnalysis(password, showEmptyError = false) {
    if (!password) {
      resultSection.classList.add("d-none");
      if (emptyState) emptyState.classList.remove("d-none");
      strengthBadge.className = "status-pill neutral";
      strengthBadge.textContent = t("waiting");
      scoreValue.textContent = "0";
      strengthBar.style.width = "0%";
      strengthBar.style.backgroundColor = "transparent";
      validationMsg.classList.toggle("d-none", !showEmptyError);
      renderPolicy(null);
      return;
    }

    validationMsg.classList.add("d-none");
    if (emptyState) emptyState.classList.add("d-none");
    const result = analyzePasswordLocal(password);

    const pillMap = { Strong: "strong", Medium: "medium", Weak: "weak" };
    const barColorMap = { Strong: "var(--pass)", Medium: "var(--warn)", Weak: "var(--fail)" };
    const levelLabelMap = { Strong: t("strong"), Medium: t("medium"), Weak: t("weak") };

    strengthBadge.className = `status-pill ${pillMap[result.strengthLevel]}`;
    strengthBadge.textContent = levelLabelMap[result.strengthLevel];
    scoreValue.textContent = String(result.score);

    strengthBar.className = "progress-bar";
    strengthBar.style.backgroundColor = barColorMap[result.strengthLevel];
    strengthBar.style.width = `${result.score}%`;
    strengthBar.setAttribute("aria-valuenow", String(result.score));

    checksGrid.innerHTML = "";
    checksGrid.appendChild(renderCheck(t("chk_length"), `${result.length}`, result.length >= 12));
    checksGrid.appendChild(
      renderCheck(t("chk_common"), result.isCommon ? t("matched") : t("passed"), !result.isCommon)
    );
    checksGrid.appendChild(
      renderCheck(t("chk_patterns"), result.anyPattern ? t("review") : t("clear"), !result.anyPattern)
    );
    checksGrid.appendChild(renderCheck(t("chk_upper"), result.hasUpper ? t("yes") : t("no"), result.hasUpper));
    checksGrid.appendChild(renderCheck(t("chk_lower"), result.hasLower ? t("yes") : t("no"), result.hasLower));
    checksGrid.appendChild(renderCheck(t("chk_number"), result.hasNumber ? t("yes") : t("no"), result.hasNumber));
    checksGrid.appendChild(renderCheck(t("chk_special"), result.hasSpecial ? t("yes") : t("no"), result.hasSpecial));

    reasonsList.innerHTML = "";
    result.reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    });
    reasonsSection.classList.remove("d-none");

    if (suggestionsList) {
      suggestionsList.innerHTML = "";
      result.suggestions.forEach((tip) => {
        const li = document.createElement("li");
        li.textContent = tip;
        suggestionsList.appendChild(li);
      });
    }

    renderPolicy(result);
    resultSection.classList.remove("d-none");
  }

  async function sha1HexUpper(text) {
    const data = new TextEncoder().encode(text);
    const hashBuffer = await window.crypto.subtle.digest("SHA-1", data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  }

  async function checkBreachDatabase() {
    if (!hibpResult) return;
    const password = passwordInput.value;
    if (!password) {
      hibpResult.className = "hibp-box mb-3";
      hibpResult.textContent = t("hibp_empty");
      return;
    }

    hibpResult.className = "hibp-box mb-3";
    hibpResult.textContent = t("hibp_checking");

    try {
      const sha1 = await sha1HexUpper(password);
      const prefix = sha1.slice(0, 5);
      const suffix = sha1.slice(5);

      // k-anonymity: ONLY the 5-char SHA-1 prefix leaves the browser
      const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const text = await response.text();
      const lines = text.split(/\r?\n/);
      let count = 0;
      for (const line of lines) {
        const [hashSuffix, freq] = line.split(":");
        if (hashSuffix === suffix) {
          count = parseInt(freq, 10) || 0;
          break;
        }
      }

      if (count > 0) {
        hibpResult.className = "hibp-box breached mb-3";
        hibpResult.textContent = t("hibp_found").replace("{count}", count.toLocaleString());
      } else {
        hibpResult.className = "hibp-box safe mb-3";
        hibpResult.textContent = t("hibp_safe");
      }
    } catch (_err) {
      hibpResult.className = "hibp-box mb-3";
      hibpResult.textContent = t("hibp_error");
    }
  }

  async function copyPassword() {
    if (!copyBtn) return;
    const pwd = passwordInput.value;
    if (!pwd) return;
    try {
      await navigator.clipboard.writeText(pwd);
      copyBtn.textContent = t("copied");
      setTimeout(() => {
        copyBtn.textContent = t("copy_btn");
      }, 1500);
    } catch (_err) {
      // Fallback for restricted clipboard contexts
      const prevType = passwordInput.type;
      passwordInput.type = "text";
      passwordInput.select();
      document.execCommand("copy");
      passwordInput.type = prevType;
      copyBtn.textContent = t("copied");
      setTimeout(() => {
        copyBtn.textContent = t("copy_btn");
      }, 1500);
    }
  }

  toggleBtn.addEventListener("click", toggleVisibility);
  if (copyBtn) copyBtn.addEventListener("click", copyPassword);
  clearBtn.addEventListener("click", clearAll);

  passwordInput.addEventListener("input", () => {
    resetHibp();
    renderAnalysis(passwordInput.value, false);
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pwd = passwordInput.value;
    renderAnalysis(pwd, true);

    if (pwd) {
      // Save ONLY anonymous metadata — the raw password NEVER leaves the browser
      const r = analyzePasswordLocal(pwd);
      fetch("/history/record", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password_length: r.length,
          has_uppercase: r.hasUpper,
          has_lowercase: r.hasLower,
          has_number: r.hasNumber,
          has_special_char: r.hasSpecial,
          is_common: r.isCommon,
          strength_level: r.strengthLevel,
        }),
      }).catch(() => {});
    }
  });

  if (policySelect) {
    policySelect.addEventListener("change", () => {
      const pwd = passwordInput.value;
      renderPolicy(pwd ? analyzePasswordLocal(pwd) : null);
    });
  }

  if (hibpBtn) {
    hibpBtn.addEventListener("click", checkBreachDatabase);
  }

  if (generateBtn) {
    generateBtn.addEventListener("click", () => {
      resetHibp();
      const generated = generateSecurePassword(16);
      passwordInput.value = generated;
      passwordInput.type = "text";
      toggleBtn.textContent = t("hide");
      renderAnalysis(generated, false);
    });
  }

  window.addEventListener("psc:langchange", () => {
    applyStaticTranslations();
    renderAnalysis(passwordInput.value, false);
  });

  applyStaticTranslations();
});
