/**
 * Password Strength Checker – Frontend JavaScript
 *
 * Handles:
 *   - Password show/hide toggle
 *   - Real‑time strength analysis without server round‑trip
 *   - Display of per‑check results (length, common‑password, patterns)
 *   - Display of suggestions
 *   - Input clearing (removes previous analysis)
 *
 * Design notes:
 *   - All analysis happens locally in the browser.
 *   - The password is never sent to the server in raw form (only its
 *     analysis results are optionally POSTed to /analyze if the backend is
 *     configured, but the UI never displays or logs the raw password).
 *   - Clearing the input removes the previous analysis UI.
 */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("password-form");
  const passwordInput = document.getElementById("password");
  const toggleBtn = document.getElementById("toggle-password");
  const analyzeBtn = document.getElementById("analyze-btn");
  const strengthResult = document.getElementById("strength-result");
  const suggestionsList = document.getElementById("suggestions-list");

  let visible = false;

  // --- Show/hide password toggle ---
  toggleBtn.addEventListener("click", () => {
    const type =
      passwordInput.getAttribute("type") === "password" ? "text" : "password";
    passwordInput.setAttribute("type", type);
    visible = type === "text";
    toggleBtn.textContent = visible ? "Hide" : "Show";
  });

  // --- Clear previous analysis when input changes ---
  let timeoutId = null;
  passwordInput.addEventListener("input", () => {
    clearTimeout(timeoutId);
    timeoutId = setTimeout(() => {
      // Remove previous analysis after a short delay
      strengthResult.classList.add("d-none");
      suggestionsList.innerHTML = "";
    }, 100);
  });

  // --- Analyze button click ---
  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const password = passwordInput.value;
    if (!password) {
      return;
    }

    // Perform local analysis
    const analysis = analyzePasswordLocal(password);

    // Display results
    displayAnalysis(analysis, password);

    // Optionally POST to backend (optional endpoint, never logs password)
    // await analyzeBackend(password);
  });
});

/**
 * analyzePasswordLocal – Run all local checks on the password string.
 * Returns a structured result that the UI can render.
 */
function analyzePasswordLocal(password) {
  // Length check
  const length = password.length;
  const minLen = 8;

  // Character analysis
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[!@#$%^&*()\-_=+{}[\]|;:'",.<>/?`~]/.test(password);

  // Common password detection (simplified blocklist)
  const commonWords = [
    "123456",
    "password",
    "123456789",
    "qwerty",
    "admin",
    "password123",
    "welcome",
  ];
  const lowerPwd = password.toLowerCase().trim();
  const isCommon = commonWords.includes(lowerPwd);

  // Pattern detection
  let hasSeqLetters = false;
  let hasSeqNumbers = false;
  let hasRepeats = false;
  let hasKeyboardWalk = false;

  // Simple sequential number check (123456 pattern)
  const seqNumPattern = /(012|123|234|345|456|567|678|789|890)/;
  hasSeqNumbers = seqNumPattern.test(password);

  // Simple sequential letter check (abc pattern)
  const seqLetterPattern =
    /(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i;
  hasSeqLetters = seqLetterPattern.test(password);

  // Repeated characters (4+ times)
  const repeatPattern = /(.)\1{3,}/;
  hasRepeats = repeatPattern.test(password);

  // Keyboard walk check
  const keyboardWalks = ["qwerty", "asdfgh", "zxcvbn"];
  hasKeyboardWalk = keyboardWalks.some((walk) =>
    password.toLowerCase().includes(walk),
  );

  // Determine strength level and score
  let strengthLevel = "Weak";
  let score = 0;
  const reasons = [];
  const suggestions = [];

  // Length contribution
  if (length >= 12) {
    score += 30;
    strengthLevel = "Strong";
  } else if (length >= 8) {
    score += 20;
    if (strengthLevel !== "Strong") {
      strengthLevel = "Medium";
    }
  } else if (length >= 7) {
    score += 10;
    strengthLevel = "Medium";
  } else {
    score += 0;
    strengthLevel = "Weak";
  }

  // Common password penalty
  if (isCommon) {
    score -= 20;
    reasons.push("Commonly used password");
    suggestions.push("Avoid commonly used passwords");
  }

  // Diversity boost
  const diversityCount = [hasUpper, hasLower, hasNumber, hasSpecial].filter(
    Boolean,
  ).length;
  if (diversityCount >= 4) {
    score += 15;
  } else if (diversityCount >= 3) {
    score += 10;
  } else if (diversityCount >= 2) {
    score += 5;
  }

  // Pattern penalties
  if (hasSeqLetters || hasSeqNumbers) {
    score -= 10;
    reasons.push("Predictable sequence");
    if (!suggestions.includes("Avoid sequential numbers or letters")) {
      suggestions.push("Avoid sequential numbers or letters");
    }
  }
  if (hasRepeats) {
    score -= 5;
    reasons.push("Repeated characters");
    if (!suggestions.includes("Avoid predictable repetitions")) {
      suggestions.push("Avoid predictable repetitions");
    }
  }
  if (hasKeyboardWalk) {
    score -= 5;
    reasons.push("Keyboard pattern walk");
    if (!suggestions.includes("Avoid keyboard pattern walks")) {
      suggestions.push("Avoid keyboard pattern walks (e.g. qwerty)");
    }
  }

  // Ensure score stays in 0-100 range
  score = Math.max(0, Math.min(100, score));

  // Adjust strength level based on final score
  if (score >= 80) {
    strengthLevel = "Strong";
  } else if (score >= 50) {
    strengthLevel = "Medium";
  } else {
    strengthLevel = "Weak";
  }

  // If common password, lower the level at least to Weak
  if (isCommon) {
    if (strengthLevel !== "Weak") {
      strengthLevel = "Weak";
    }
  }

  return {
    length,
    hasUpper,
    hasLower,
    hasNumber,
    hasSpecial,
    isCommon,
    strengthLevel,
    score,
    reasons,
    suggestions,
    hasSeqLetters,
    hasSeqNumbers,
    hasRepeats,
    hasKeyboardWalk,
  };
}

/**
 * displayAnalysis – Render the analysis results in the UI.
 */
function displayAnalysis(analysis, password) {
  const {
    length,
    hasUpper,
    hasLower,
    hasNumber,
    hasSpecial,
    isCommon,
    strengthLevel,
    score,
    reasons,
    suggestions,
    hasSeqLetters,
    hasSeqNumbers,
    hasRepeats,
    hasKeyboardWalk,
  } = analysis;

  // Update strength indicator
  const strengthClasses = {
    Strong: "bg-success",
    Medium: "bg-warning text-dark",
    Weak: "bg-danger",
  };

  strengthResult.removeAttribute("class");
  strengthResult.classList.add("alert", strengthClasses[strengthLevel]);
  strengthResult.setAttribute("role", "alert");

  // Update score text
  const scoreText = strengthResult.querySelector(".score-text");
  if (scoreText) {
    scoreText.textContent = `${score}`;
  } else {
    const span = document.createElement("span");
    span.className = "score-text";
    span.textContent = `${score}`;
    strengthResult.appendChild(span);
  }

  // Update strength level text
  const levelText = strengthResult.querySelector(".strength-level");
  if (levelText) {
    levelText.textContent = strengthLevel;
  } else {
    const span = document.createElement("span");
    span.className = "strength-level";
    span.textContent = strengthLevel;
    strengthResult.appendChild(span);
  }

  // Update per-check results
  const resultsContainer = strengthResult.querySelector(".per-check-results");
  if (resultsContainer) {
    resultsContainer.innerHTML = `
            <div class="row">
                <div class="col-6"><strong>Length:</strong> ${length}</div>
                <div class="col-6"><strong>Score:</strong> ${score}</div>
            </div>
            <div class="row mt-2">
                <div class="col-6"><strong>Uppercase:</strong> ${hasUpper ? "Yes" : "No"}</div>
                <div class="col-6"><strong>Lowercase:</strong> ${hasLower ? "Yes" : "No"}</div>
            </div>
            <div class="row mt-2">
                <div class="col-6"><strong>Numbers:</strong> ${hasNumber ? "Yes" : "No"}</div>
                <div class="col-6"><strong>Special chars:</strong> ${hasSpecial ? "Yes" : "No"}</div>
            </div>
            ${isCommon ? '<div class="row mt-2"><div class="col-12"><strong>⚠ Common password detected!</strong></div></div>' : ""}
            ${hasSeqLetters ? '<div class="row mt-2"><div class="col-12"><strong>⚠ Sequential letters detected</strong></div></div>' : ""}
            ${hasSeqNumbers ? '<div class="row mt-2"><div class="col-12"><strong>⚠ Sequential numbers detected</strong></div></div>' : ""}
            ${hasRepeats ? '<div class="row mt-2"><div class="col-12"><strong>⚠ Repeated characters detected</strong></div></div>' : ""}
            ${hasKeyboardWalk ? '<div class="row mt-2"><div class="col-12"><strong>⚠ Keyboard pattern walk detected</strong></div></div>' : ""}
        `;
  } else {
    // Insert results if container doesn't exist
    strengthResult.innerHTML += `
            <div class="per-check-results mt-3 small">
                <div class="row"><strong>Length:</strong> ${length}</div>
                <div class="row"><strong>Uppercase:</strong> ${hasUpper ? "Yes" : "No"}</div>
                <div class="row"><strong>Lowercase:</strong> ${hasLower ? "Yes" : "No"}</div>
                <div class="row"><strong>Numbers:</strong> ${hasNumber ? "Yes" : "No"}</div>
                <div class="row"><strong>Special chars:</strong> ${hasSpecial ? "Yes" : "No"}</div>
                ${isCommon ? '<div class="row"><strong>⚠ Common password detected!</strong></div>' : ""}
                ${hasSeqLetters ? '<div class="row"><strong>⚠ Sequential letters detected</strong></div>' : ""}
                ${hasSeqNumbers ? '<div class="row"><strong>⚠ Sequential numbers detected</strong></div>' : ""}
                ${hasRepeats ? '<div class="row"><strong>⚠ Repeated characters detected</strong></div>' : ""}
                ${hasKeyboardWalk ? '<div class="row"><strong>⚠ Keyboard pattern walk detected</strong></div>' : ""}
            </div>
        `;
  }

  // Update suggestions list
  suggestionsList.innerHTML = "";
  const uniqueSuggestions = [...new Set(suggestions)];
  uniqueSuggestions.forEach((suggestion) => {
    const li = document.createElement("li");
    li.className = "list-item";
    li.textContent = suggestion;
    suggestionsList.appendChild(li);
  });

  // Show the result
  strengthResult.classList.remove("d-none");
}
