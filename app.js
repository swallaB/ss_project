const architectureStages = [
  { id: "ingest", title: "Client File Intake", description: "A real file is loaded into the browser and prepared for protected backup.", chip: "Working copy" },
  { id: "encrypt", title: "AES-256 Encryption", description: "The file bytes are encrypted client-side using a passphrase-derived key.", chip: "PBKDF2 + AES-GCM" },
  { id: "vault", title: "Secure Cloud Vault", description: "Only ciphertext, IV, salt, and metadata are stored as cloud backup versions.", chip: "Encrypted object" },
  { id: "verify", title: "Integrity Verification", description: "Stored ciphertext and plaintext reference hashes are checked for tampering.", chip: "SHA-256" },
  { id: "recover", title: "Recovery Restore", description: "The newest clean version is decrypted and restored back to the endpoint.", chip: "Clean rollback" }
];

const timelineSteps = [
  { key: "loaded", title: "File Loaded", description: "A real file or sample dataset is placed on the endpoint." },
  { key: "backup", title: "Encrypted Backup", description: "The endpoint file is encrypted and a cloud backup version is created." },
  { key: "ransomware", title: "Endpoint Attack", description: "The working copy is overwritten to simulate ransomware impact." },
  { key: "tamper", title: "Vault Tamper Test", description: "Optional corruption of the newest cloud object triggers an integrity mismatch." },
  { key: "verify", title: "Integrity Check", description: "Hashes are checked to distinguish trusted versions from compromised ones." },
  { key: "recover", title: "Recovery", description: "The newest trusted backup is decrypted and restored." }
];

let state;

const els = {
  architectureFlow: document.getElementById("architectureFlow"),
  endpointStatus: document.getElementById("endpointStatus"),
  vaultStatus: document.getElementById("vaultStatus"),
  integrityStatus: document.getElementById("integrityStatus"),
  recoveryStatus: document.getElementById("recoveryStatus"),
  endpointCard: document.getElementById("endpointCard"),
  cryptoDetails: document.getElementById("cryptoDetails"),
  timeline: document.getElementById("timeline"),
  versionTable: document.getElementById("versionTable"),
  eventLog: document.getElementById("eventLog"),
  passphraseInput: document.getElementById("passphraseInput"),
  fileInput: document.getElementById("fileInput"),
  loadSampleBtn: document.getElementById("loadSampleBtn"),
  guidedDemoBtn: document.getElementById("guidedDemoBtn"),
  resetBtn: document.getElementById("resetBtn"),
  backupBtn: document.getElementById("backupBtn"),
  ransomwareBtn: document.getElementById("ransomwareBtn"),
  tamperCloudBtn: document.getElementById("tamperCloudBtn"),
  verifyBtn: document.getElementById("verifyBtn"),
  recoverBtn: document.getElementById("recoverBtn"),
  downloadRecoveredBtn: document.getElementById("downloadRecoveredBtn"),
  accessFileBtn: document.getElementById("accessFileBtn")
};

function createInitialState() {
  const initialState = {
    fileRecord: null,
    vaultVersions: [],
    stageFocus: "ingest",
    activeStep: null,
    completedSteps: [],
    eventIndex: 0,
    log: [],
    lastAccessResult: null,
    workingBlobUrl: null,
    recoveredBlobUrl: null,
    recoveredFileName: null,
    guidedDemoRunning: false
  };
  initialState.log.push({
    time: "Step 00",
    message: "System ready. Load a sample file or choose a real file to begin secure backup."
  });
  return initialState;
}

function createLog(message) {
  state.eventIndex += 1;
  return {
    time: `Step ${String(state.eventIndex).padStart(2, "0")}`,
    message
  };
}

function markStep(step, stage) {
  state.activeStep = step;
  state.stageFocus = stage;
  if (step && !state.completedSteps.includes(step)) {
    state.completedSteps.push(step);
  }
}

function previewTextFromBuffer(buffer) {
  const bytes = new Uint8Array(buffer.slice(0, 220));
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return text.replace(/\s+/g, " ").trim() || "[binary data]";
}

function base64FromBytes(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, i + chunk);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function bytesFromBase64(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function hexFromBytes(bytes, limit = bytes.length) {
  return Array.from(bytes.slice(0, limit), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return hexFromBytes(new Uint8Array(digest));
}

async function deriveKey(passphrase, salt) {
  const passBytes = new TextEncoder().encode(passphrase);
  const baseKey = await crypto.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 120000,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptBuffer(buffer, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const cipherBuffer = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, buffer);
  return {
    cipherBytes: new Uint8Array(cipherBuffer),
    salt,
    iv
  };
}

async function decryptBuffer(version, passphrase) {
  const key = await deriveKey(passphrase, bytesFromBase64(version.saltB64));
  const cipherBytes = bytesFromBase64(version.ciphertextB64);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytesFromBase64(version.ivB64) },
    key,
    cipherBytes
  );
  return plainBuffer;
}

async function loadArrayBufferAsFile(buffer, name, type = "text/plain") {
  if (state.workingBlobUrl) {
    URL.revokeObjectURL(state.workingBlobUrl);
  }
  if (state.recoveredBlobUrl) {
    URL.revokeObjectURL(state.recoveredBlobUrl);
  }
  const originalHash = await sha256Hex(buffer);
  state.fileRecord = {
    name,
    type,
    size: buffer.byteLength,
    originalBuffer: buffer.slice(0),
    workingBuffer: buffer.slice(0),
    endpointStatus: "healthy",
    originalHash,
    workingHash: originalHash,
    preview: previewTextFromBuffer(buffer),
    lastRecoveryHash: null,
    accessBlocked: false
  };
  state.workingBlobUrl = URL.createObjectURL(new Blob([buffer], { type }));
  state.lastAccessResult = {
    state: "available",
    message: "Current working file is available from the website and can be opened."
  };
  markStep("loaded", "ingest");
  state.log.unshift(createLog(`File loaded on endpoint: ${name} (${formatBytes(buffer.byteLength)}).`));
  render();
}

function formatBytes(bytes) {
  if (!bytes && bytes !== 0) {
    return "-";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function statusBadge(status) {
  const labels = {
    healthy: "Healthy",
    encrypted: "Encrypted backup exists",
    compromised: "Compromised",
    restored: "Recovered"
  };
  return `<span class="badge ${status}">${labels[status]}</span>`;
}

async function handleBackup() {
  if (!state.fileRecord) {
    state.log.unshift(createLog("Backup blocked. No file is currently loaded on the endpoint."));
    render();
    return;
  }
  const passphrase = els.passphraseInput.value.trim();
  if (!passphrase) {
    state.log.unshift(createLog("Backup blocked. Enter a passphrase to derive the encryption key."));
    render();
    return;
  }

  markStep("backup", "encrypt");
  const plainBuffer = state.fileRecord.workingBuffer.slice(0);
  const plaintextHash = await sha256Hex(plainBuffer);
  const { cipherBytes, salt, iv } = await encryptBuffer(plainBuffer, passphrase);
  const ciphertextHash = await sha256Hex(cipherBytes.buffer);
  const versionNumber = state.vaultVersions.length + 1;

  state.vaultVersions.unshift({
    version: versionNumber,
    fileName: state.fileRecord.name,
    size: plainBuffer.byteLength,
    createdAt: new Date().toLocaleTimeString(),
    plaintextHash,
    ciphertextHash,
    cipherPreview: hexFromBytes(cipherBytes, 32),
    ciphertextB64: base64FromBytes(cipherBytes),
    saltB64: base64FromBytes(salt),
    ivB64: base64FromBytes(iv),
    status: "clean",
    verified: "trusted"
  });

  state.fileRecord.endpointStatus = "healthy";
  state.fileRecord.workingHash = plaintextHash;
  state.fileRecord.preview = previewTextFromBuffer(plainBuffer);
  state.fileRecord.lastRecoveryHash = plaintextHash;
  state.fileRecord.accessBlocked = false;
  if (state.workingBlobUrl) {
    URL.revokeObjectURL(state.workingBlobUrl);
  }
  state.workingBlobUrl = URL.createObjectURL(new Blob([plainBuffer], { type: state.fileRecord.type || "application/octet-stream" }));
  state.lastAccessResult = {
    state: "available",
    message: `Current working file is available from the website. Protected backup v${versionNumber} is stored in the cloud vault.`
  };
  state.stageFocus = "vault";
  state.log.unshift(createLog(`Encrypted backup v${versionNumber} created. Only ciphertext and cryptographic metadata were stored in the cloud vault.`));
  render();
}

async function simulateRansomware() {
  if (!state.fileRecord) {
    state.log.unshift(createLog("Ransomware simulation skipped because no endpoint file is loaded."));
    render();
    return;
  }

  const ransomText = [
    "!!! YOUR FILES HAVE BEEN ENCRYPTED !!!",
    "Recover by restoring from clean backup.",
    `Original file: ${state.fileRecord.name}`,
    `Time: ${new Date().toLocaleString()}`
  ].join("\n");
  const tamperedBuffer = new TextEncoder().encode(ransomText).buffer;
  state.fileRecord.workingBuffer = tamperedBuffer;
  state.fileRecord.endpointStatus = "compromised";
  state.fileRecord.workingHash = await sha256Hex(tamperedBuffer);
  state.fileRecord.preview = previewTextFromBuffer(tamperedBuffer);
  state.fileRecord.accessBlocked = true;
  if (state.workingBlobUrl) {
    URL.revokeObjectURL(state.workingBlobUrl);
    state.workingBlobUrl = null;
  }
  state.lastAccessResult = {
    state: "blocked",
    message: "Access denied. The current working file is no longer available to open from the website because the endpoint copy has been encrypted by ransomware."
  };
  markStep("ransomware", "ingest");
  state.log.unshift(createLog("Endpoint ransomware simulation complete. The working copy was overwritten while encrypted backups remained in the vault."));
  render();
}

async function tamperLatestVersion() {
  const latest = state.vaultVersions[0];
  if (!latest) {
    state.log.unshift(createLog("Cloud tamper test skipped because no backup version exists yet."));
    render();
    return;
  }

  const cipherBytes = bytesFromBase64(latest.ciphertextB64);
  cipherBytes[0] = cipherBytes[0] ^ 0xff;
  const versionNumber = Math.max(...state.vaultVersions.map((version) => version.version)) + 1;

  state.vaultVersions.unshift({
    version: versionNumber,
    fileName: latest.fileName,
    size: latest.size,
    createdAt: new Date().toLocaleTimeString(),
    plaintextHash: latest.plaintextHash,
    ciphertextHash: await sha256Hex(cipherBytes.buffer),
    cipherPreview: hexFromBytes(cipherBytes, 32),
    ciphertextB64: base64FromBytes(cipherBytes),
    saltB64: latest.saltB64,
    ivB64: latest.ivB64,
    status: "compromised",
    verified: "mismatch"
  });
  markStep("tamper", "vault");
  state.log.unshift(createLog(`Compromised cloud version v${versionNumber} was created from trusted backup v${latest.version}. Earlier clean versions remain preserved for recovery.`));
  render();
}

async function verifyVaultIntegrity() {
  if (!state.vaultVersions.length) {
    state.log.unshift(createLog("Integrity verification skipped because the cloud vault is empty."));
    render();
    return;
  }

  let mismatches = 0;
  for (const version of state.vaultVersions) {
    const actualCipherHash = await sha256Hex(bytesFromBase64(version.ciphertextB64).buffer);
    if (version.status === "compromised" || version.verified === "mismatch") {
      version.verified = "mismatch";
      version.status = "compromised";
      mismatches += 1;
    } else if (actualCipherHash !== version.ciphertextHash) {
      version.verified = "mismatch";
      version.status = "compromised";
      mismatches += 1;
    } else {
      version.verified = "trusted";
      version.status = "clean";
    }
  }

  markStep("verify", "verify");
  state.log.unshift(createLog(
    mismatches
      ? `Integrity verification found ${mismatches} compromised vault version${mismatches > 1 ? "s" : ""}. Clean historical backups remain eligible for restore.`
      : "Integrity verification completed successfully. All stored cloud versions are trusted."
  ));
  render();
}

async function recoverCleanVersion() {
  if (!state.fileRecord || !state.vaultVersions.length) {
    state.log.unshift(createLog("Recovery blocked because a file and at least one backup version are required."));
    render();
    return;
  }

  const passphrase = els.passphraseInput.value.trim();
  if (!passphrase) {
    state.log.unshift(createLog("Recovery blocked. Enter the backup passphrase to decrypt a clean vault version."));
    render();
    return;
  }

  const cleanVersion = state.vaultVersions.find((version) => version.verified !== "mismatch" && version.status !== "compromised");
  if (!cleanVersion) {
    state.log.unshift(createLog("Recovery failed. No trusted backup version is available in the vault."));
    render();
    return;
  }

  try {
    const plainBuffer = await decryptBuffer(cleanVersion, passphrase);
    const recoveredHash = await sha256Hex(plainBuffer);
    if (recoveredHash !== cleanVersion.plaintextHash) {
      throw new Error("Recovered plaintext hash does not match the stored clean hash.");
    }

    state.fileRecord.workingBuffer = plainBuffer.slice(0);
    state.fileRecord.workingHash = recoveredHash;
    state.fileRecord.endpointStatus = "restored";
    state.fileRecord.preview = previewTextFromBuffer(plainBuffer);
    state.fileRecord.lastRecoveryHash = recoveredHash;
    state.fileRecord.accessBlocked = false;
    if (state.workingBlobUrl) {
      URL.revokeObjectURL(state.workingBlobUrl);
    }
    state.workingBlobUrl = URL.createObjectURL(new Blob([plainBuffer], { type: state.fileRecord.type || "application/octet-stream" }));
    state.lastAccessResult = {
      state: "available",
      message: `Access restored. Clean backup v${cleanVersion.version} is now available to open from the website.`
    };
    state.recoveredFileName = `recovered_${state.fileRecord.name}`;
    if (state.recoveredBlobUrl) {
      URL.revokeObjectURL(state.recoveredBlobUrl);
    }
    state.recoveredBlobUrl = URL.createObjectURL(new Blob([plainBuffer], { type: state.fileRecord.type || "application/octet-stream" }));
    markStep("recover", "recover");
    state.log.unshift(createLog(`Recovery successful. Clean backup v${cleanVersion.version} was decrypted and restored to the endpoint.`));
  } catch (error) {
    state.log.unshift(createLog(`Recovery failed. ${error.message}`));
  }

  render();
}

function attemptCurrentFileAccess() {
  if (!state.fileRecord) {
    state.log.unshift(createLog("Open file request failed because no endpoint file is loaded."));
    render();
    return;
  }

  if (state.fileRecord.accessBlocked || state.fileRecord.endpointStatus === "compromised" || !state.workingBlobUrl) {
    state.lastAccessResult = {
      state: "blocked",
      message: "Open failed. The current working file cannot be opened because the active endpoint copy is compromised."
    };
    state.log.unshift(createLog("User tried to open the current working file from the website, but access was denied because the active copy is compromised."));
  } else {
    window.open(state.workingBlobUrl, "_blank", "noopener,noreferrer");
    state.lastAccessResult = {
      state: "available",
      message: "Open successful. The current working file is available from the website."
    };
    state.log.unshift(createLog("User opened the current working file directly from the website."));
  }

  render();
}

function downloadRecoveredFile() {
  if (!state.recoveredBlobUrl || !state.recoveredFileName) {
    state.log.unshift(createLog("Download skipped because no recovered file is available yet."));
    render();
    return;
  }

  const anchor = document.createElement("a");
  anchor.href = state.recoveredBlobUrl;
  anchor.download = state.recoveredFileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  state.log.unshift(createLog(`Recovered file downloaded as ${state.recoveredFileName}.`));
  render();
}

function renderArchitecture() {
  els.architectureFlow.innerHTML = architectureStages.map((stage, index) => `
    <article class="flow-card ${state.stageFocus === stage.id ? "active" : ""}">
      <div class="flow-step">0${index + 1}</div>
      <h3>${stage.title}</h3>
      <p>${stage.description}</p>
      <span class="flow-chip">${stage.chip}</span>
    </article>
  `).join("");
}

function renderStats() {
  const record = state.fileRecord;
  const trustedCount = state.vaultVersions.filter((version) => version.verified === "trusted").length;
  const mismatchCount = state.vaultVersions.filter((version) => version.verified === "mismatch").length;

  els.endpointStatus.textContent = record ? capitalize(record.endpointStatus) : "Waiting";
  els.vaultStatus.textContent = state.vaultVersions.length ? `${state.vaultVersions.length} Version${state.vaultVersions.length > 1 ? "s" : ""}` : "Empty";
  els.integrityStatus.textContent = !state.vaultVersions.length ? "Unchecked" : mismatchCount ? `${mismatchCount} Alert${mismatchCount > 1 ? "s" : ""}` : "Trusted";
  els.recoveryStatus.textContent = trustedCount ? "Available" : "Idle";
}

function renderEndpoint() {
  if (!state.fileRecord) {
    els.endpointCard.innerHTML = `
      <div class="empty-state">
        <h3>No endpoint file loaded</h3>
        <p>Load the sample dataset or choose a real file to demonstrate actual encryption and cloud backup.</p>
      </div>
    `;
    return;
  }

  const record = state.fileRecord;
  const accessState = state.lastAccessResult || {
    state: "available",
    message: "Current working file is available from the website."
  };
  const previewMarkup = record.endpointStatus === "compromised"
    ? `
      <div class="preview-box blocked-preview">
        <span>Working file access</span>
        <pre>ACCESS BLOCKED
The website cannot open the active file because the endpoint copy is encrypted by ransomware.
Recover the previous clean version from the secure cloud vault.</pre>
      </div>
    `
    : `
      <div class="preview-box">
        <span>Working file preview</span>
        <pre>${escapeHtml(record.preview)}</pre>
      </div>
    `;
  els.endpointCard.innerHTML = `
    <div class="endpoint-top">
      <div>
        <h3>${record.name}</h3>
        <p>${formatBytes(record.size)} - ${record.type || "application/octet-stream"}</p>
      </div>
      ${statusBadge(record.endpointStatus)}
    </div>
    <div class="data-grid">
      <div class="data-box">
        <span>Original SHA-256</span>
        <strong>${record.originalHash.slice(0, 24)}...</strong>
      </div>
      <div class="data-box">
        <span>Working SHA-256</span>
        <strong>${record.workingHash.slice(0, 24)}...</strong>
      </div>
    </div>
    <div class="access-banner ${accessState.state}">
      <strong>${accessState.state === "blocked" ? "Endpoint Access Failed" : "Endpoint Access Available"}</strong>
      <p>${accessState.message}</p>
    </div>
    ${previewMarkup}
  `;
}

function renderCryptoDetails() {
  const latest = state.vaultVersions[0];
  if (!latest) {
    els.cryptoDetails.innerHTML = `
      <div class="empty-state">
        <h3>No encrypted backup yet</h3>
        <p>Once you run backup, this panel will show the real ciphertext preview, salt, IV, and integrity hashes.</p>
      </div>
    `;
    return;
  }

  els.cryptoDetails.innerHTML = `
    <div class="crypto-grid">
      <div class="data-box wide">
        <span>Plaintext hash</span>
        <strong>${latest.plaintextHash}</strong>
      </div>
      <div class="data-box wide">
        <span>Ciphertext hash</span>
        <strong>${latest.ciphertextHash}</strong>
      </div>
      <div class="data-box">
        <span>Salt</span>
        <strong>${latest.saltB64}</strong>
      </div>
      <div class="data-box">
        <span>IV</span>
        <strong>${latest.ivB64}</strong>
      </div>
      <div class="preview-box full">
        <span>Encrypted cloud object preview</span>
        <pre>${latest.cipherPreview}...</pre>
      </div>
    </div>
  `;
}

function renderTimeline() {
  els.timeline.innerHTML = timelineSteps.map((step, index) => {
    const done = state.completedSteps.includes(step.key);
    const active = state.activeStep === step.key;
    return `
      <article class="timeline-step ${done ? "done" : ""} ${active ? "active" : ""}">
        <div class="timeline-index">${index + 1}</div>
        <div>
          <h3>${step.title}</h3>
          <p>${step.description}</p>
        </div>
      </article>
    `;
  }).join("");
}

function renderVersions() {
  if (!state.vaultVersions.length) {
    els.versionTable.innerHTML = `
      <div class="empty-state">
        <h3>Cloud vault is empty</h3>
        <p>Back up the endpoint file to create the first encrypted version.</p>
      </div>
    `;
    return;
  }

  els.versionTable.innerHTML = state.vaultVersions.map((version) => `
    <section class="version-group">
      <div class="version-head">
        <div>
          <h3>Version v${version.version}</h3>
          <p>${version.fileName} - ${formatBytes(version.size)} - ${version.createdAt}</p>
        </div>
        <div class="version-badges">
          <span class="badge ${version.status === "clean" ? "encrypted" : "compromised"}">${capitalize(version.status)}</span>
          <span class="badge ${version.verified === "trusted" ? "healthy" : "compromised"}">${capitalize(version.verified)}</span>
        </div>
      </div>
      <div class="version-list">
        <div class="version-row"><span>Plaintext hash</span><span>${version.plaintextHash.slice(0, 30)}...</span></div>
        <div class="version-row"><span>Ciphertext hash</span><span>${version.ciphertextHash.slice(0, 30)}...</span></div>
        <div class="version-row"><span>Cipher preview</span><span>${version.cipherPreview}...</span></div>
        <div class="version-row"><span>Stored object</span><span>${version.ciphertextB64.slice(0, 44)}...</span></div>
      </div>
    </section>
  `).join("");
}

function renderLog() {
  els.eventLog.innerHTML = state.log.map((entry) => `
    <article class="log-entry">
      <div class="log-time">${entry.time}</div>
      <p>${entry.message}</p>
    </article>
  `).join("");
}

function renderButtons() {
  const hasFile = Boolean(state.fileRecord);
  const hasVault = state.vaultVersions.length > 0;
  const hasRecovered = Boolean(state.recoveredBlobUrl);
  const canOpenWorkingFile = hasFile && Boolean(state.workingBlobUrl) && !state.fileRecord.accessBlocked && state.fileRecord.endpointStatus !== "compromised";

  els.backupBtn.disabled = !hasFile || state.guidedDemoRunning;
  els.ransomwareBtn.disabled = !hasFile || state.guidedDemoRunning;
  els.tamperCloudBtn.disabled = !hasVault || state.guidedDemoRunning;
  els.verifyBtn.disabled = !hasVault || state.guidedDemoRunning;
  els.recoverBtn.disabled = !hasVault || state.guidedDemoRunning;
  els.downloadRecoveredBtn.disabled = !hasRecovered || state.guidedDemoRunning;
  els.guidedDemoBtn.disabled = state.guidedDemoRunning;
  els.accessFileBtn.disabled = !hasFile || state.guidedDemoRunning;
  els.accessFileBtn.textContent = canOpenWorkingFile ? "Open Current Working File" : "Open Denied for Current File";
}

function render() {
  renderArchitecture();
  renderStats();
  renderEndpoint();
  renderCryptoDetails();
  renderTimeline();
  renderVersions();
  renderLog();
  renderButtons();
}

function capitalize(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function escapeHtml(text) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

async function loadSampleFile() {
  const sampleText = [
    "Quarterly revenue report",
    "Region,Revenue,Status",
    "North,1420000,Verified",
    "South,1190000,Verified",
    "West,1315000,Verified",
    "Disaster recovery note: keep versioned encrypted backups for critical records."
  ].join("\n");
  const buffer = new TextEncoder().encode(sampleText).buffer;
  await loadArrayBufferAsFile(buffer, "quarterly_revenue_report.csv", "text/csv");
}

async function runGuidedDemo() {
  if (state.guidedDemoRunning) {
    return;
  }
  state.guidedDemoRunning = true;
  render();

  await loadSampleFile();
  await wait(800);
  await handleBackup();
  await wait(900);
  await simulateRansomware();
  await wait(900);
  await tamperLatestVersion();
  await wait(900);
  await verifyVaultIntegrity();
  await wait(900);
  await recoverCleanVersion();
  state.guidedDemoRunning = false;
  state.log.unshift(createLog("Guided demo complete. The endpoint was compromised, the latest vault copy was tampered with, and the system still restored a clean trusted version."));
  render();
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

els.fileInput.addEventListener("change", async (event) => {
  const [file] = event.target.files || [];
  if (!file) {
    return;
  }
  const buffer = await file.arrayBuffer();
  await loadArrayBufferAsFile(buffer, file.name, file.type);
});

els.loadSampleBtn.addEventListener("click", loadSampleFile);
els.guidedDemoBtn.addEventListener("click", runGuidedDemo);
els.backupBtn.addEventListener("click", handleBackup);
els.ransomwareBtn.addEventListener("click", simulateRansomware);
els.tamperCloudBtn.addEventListener("click", tamperLatestVersion);
els.verifyBtn.addEventListener("click", verifyVaultIntegrity);
els.recoverBtn.addEventListener("click", recoverCleanVersion);
els.downloadRecoveredBtn.addEventListener("click", downloadRecoveredFile);
els.accessFileBtn.addEventListener("click", attemptCurrentFileAccess);
els.resetBtn.addEventListener("click", () => {
  if (state.workingBlobUrl) {
    URL.revokeObjectURL(state.workingBlobUrl);
  }
  if (state.recoveredBlobUrl) {
    URL.revokeObjectURL(state.recoveredBlobUrl);
  }
  state = createInitialState();
  els.fileInput.value = "";
  render();
});

state = createInitialState();
render();
