/**
 * Password Strength Checker – Real-Time Client-Side Analysis
 *
 * Security notes:
 * - Analysis runs 100% locally in the browser; no password is sent over the network.
 * - Passwords are never logged to the console or stored in localStorage,
 *   sessionStorage, or cookies.
 * - Score thresholds match the Flask backend:
 *     0–30  : Weak
 *     31–60 : Medium
 *     61–100: Strong
 */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("password-form");
  const passwordInput = document.getElementById("password");
  const toggleBtn = document.getElementById("toggle-password");
  const clearBtn = document.getElementById("clear-btn");
  const generateBtn = document.getElementById("generate-btn");
  const validationMsg = document.getElementById("validation-msg");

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

  function toggleVisibility() {
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    toggleBtn.textContent = showing ? "Show" : "Hide";
    toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  }

  function clearAll() {
    passwordInput.value = "";
    passwordInput.type = "password";
    toggleBtn.textContent = "Show";
    toggleBtn.setAttribute("aria-label", "Show password");
    validationMsg.classList.add("d-none");
    resultSection.classList.add("d-none");
    if (emptyState) emptyState.classList.remove("d-none");
    strengthBadge.className = "status-pill neutral";
    strengthBadge.textContent = "Waiting";
    scoreValue.textContent = "0";
    strengthBar.style.width = "0%";
    strengthBar.style.backgroundColor = "transparent";
    checksGrid.innerHTML = "";
    reasonsList.innerHTML = "";
    if (suggestionsList) suggestionsList.innerHTML = "";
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

    // 1. Length score (0–30)
    let lenScore = 0;
    if (length >= 15) lenScore = 30;
    else if (length >= 12) lenScore = 25;
    else if (length >= 8) lenScore = 20;
    else lenScore = 10;

    // 2. Character diversity (supporting, 0–10)
    const diversityCount = [hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;
    const divScore =
      diversityCount >= 4 ? 10 : diversityCount === 3 ? 7 : diversityCount === 2 ? 4 : 0;

    // 3. Common-password credit (0 or 20)
    const commonScore = isCommon ? 0 : 20;

    // 4. Predictable pattern score (0–25)
    let patScore = 25;
    if (patterns.hasSeqLetters) patScore -= 12;
    if (patterns.hasSeqNumbers) patScore -= 12;
    if (patterns.hasRepeats) patScore -= 8;
    if (patterns.hasKeyboardWalk) patScore -= 10;
    if (patterns.hasRepeatedSubstr) patScore -= 6;
    patScore = Math.max(patScore, 0);

    // 5. Simple unpredictability estimate (unique-char ratio + length bonus, 0–15)
    const uniqueCount = new Set(password).size;
    const uniqueRatio = length > 0 ? uniqueCount / length : 0;
    let guessScore = Math.round(Math.min(15, uniqueRatio * 10 + (length >= 14 ? 5 : length >= 10 ? 3 : 0)));

    let score = Math.min(100, Math.max(0, lenScore + divScore + commonScore + patScore + guessScore));

    const anyPattern = Object.values(patterns).some(Boolean);

    // Hard rules matching backend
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

    // Reasons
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

    if (!anyPattern && !isCommon) {
      reasons.push("No major predictable patterns detected.");
    }

    // Suggestions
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

  function renderAnalysis(password, showEmptyError = false) {
    if (!password) {
      resultSection.classList.add("d-none");
      if (emptyState) emptyState.classList.remove("d-none");
      strengthBadge.className = "status-pill neutral";
      strengthBadge.textContent = "Waiting";
      scoreValue.textContent = "0";
      strengthBar.style.width = "0%";
      strengthBar.style.backgroundColor = "transparent";
      if (showEmptyError) {
        validationMsg.classList.remove("d-none");
      } else {
        validationMsg.classList.add("d-none");
      }
      return;
    }

    validationMsg.classList.add("d-none");
    if (emptyState) emptyState.classList.add("d-none");
    const result = analyzePasswordLocal(password);

    const pillMap = {
      Strong: "strong",
      Medium: "medium",
      Weak: "weak",
    };
    const barColorMap = {
      Strong: "var(--pass)",
      Medium: "var(--warn)",
      Weak: "var(--fail)",
    };

    strengthBadge.className = `status-pill ${pillMap[result.strengthLevel]}`;
    strengthBadge.textContent = result.strengthLevel;
    scoreValue.textContent = String(result.score);

    strengthBar.className = "progress-bar";
    strengthBar.style.backgroundColor = barColorMap[result.strengthLevel];
    strengthBar.style.width = `${result.score}%`;
    strengthBar.setAttribute("aria-valuenow", String(result.score));

    checksGrid.innerHTML = "";
    checksGrid.appendChild(
      renderCheck("Length", `${result.length} chars`, result.length >= 12)
    );
    checksGrid.appendChild(
      renderCheck("Common List", result.isCommon ? "Matched" : "Passed", !result.isCommon)
    );
    checksGrid.appendChild(
      renderCheck("Patterns", result.anyPattern ? "Review" : "Clear", !result.anyPattern)
    );
    checksGrid.appendChild(
      renderCheck("Uppercase", result.hasUpper ? "Yes" : "No", result.hasUpper)
    );
    checksGrid.appendChild(
      renderCheck("Lowercase", result.hasLower ? "Yes" : "No", result.hasLower)
    );
    checksGrid.appendChild(
      renderCheck("Numbers", result.hasNumber ? "Yes" : "No", result.hasNumber)
    );
    checksGrid.appendChild(
      renderCheck("Special", result.hasSpecial ? "Yes" : "No", result.hasSpecial)
    );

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

    resultSection.classList.remove("d-none");
  }

  toggleBtn.addEventListener("click", toggleVisibility);
  clearBtn.addEventListener("click", clearAll);

  passwordInput.addEventListener("input", () => {
    renderAnalysis(passwordInput.value, false);
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    renderAnalysis(passwordInput.value, true);
  });

  if (generateBtn) {
    generateBtn.addEventListener("click", () => {
      const generated = generateSecurePassword(16);
      passwordInput.value = generated;
      passwordInput.type = "text";
      toggleBtn.textContent = "Hide";
      toggleBtn.setAttribute("aria-label", "Hide password");
      renderAnalysis(generated, false);
    });
  }
});
