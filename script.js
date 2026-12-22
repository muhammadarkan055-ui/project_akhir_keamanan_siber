/**
 * =========================================================================
 * LAB TANDA TANGAN DIGITAL RSA - LOGIKA APLIKASI & KRIPTOGRAFI
 * Menggunakan Web Crypto API untuk operasi nyata (RSA-PSS / RSASSA-PKCS1-v1_5)
 * =========================================================================
 */

// State global aplikasi selama sesi berlangsung
const AppState = {
  wcScheme: 'RSA-PSS', // 'RSA-PSS' | 'RSASSA-PKCS1-v1_5'
  wcModulusLength: 2048,
  wcKeyPair: null, // { publicKey, privateKey, publicPem, privatePem }
  lastSignaturePacket: null,
  signedMessages: {}, // hash SHA-256 -> pesan asli yang ditandatangani
  liveHashHex: '',
  keyGenRun: 0, // penanda proses pembangkitan kunci terbaru (agar hasil lama diabaikan)
};

// -------------------------------------------------------------------------
// 1. UTILITAS UI, TOAST & TAB NAVIGATION
// -------------------------------------------------------------------------
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const palette = {
    info: 'bg-navy-900 border-sky-500/40 text-sky-200',
    success: 'bg-navy-900 border-emerald-500/40 text-emerald-200',
    error: 'bg-navy-900 border-rose-500/40 text-rose-200',
    warn: 'bg-navy-900 border-amber-500/40 text-amber-200',
  };

  const toast = document.createElement('div');
  toast.className = `pointer-events-auto rounded-xl border px-4 py-3 text-xs sm:text-sm shadow-xl transition-all ${palette[type] || palette.info}`;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(6px)';
    setTimeout(() => toast.remove(), 220);
  }, 3200);
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.add('hidden');
  });
  const targetPanel = document.getElementById(`panel-${tabName}`);
  if (targetPanel) targetPanel.classList.remove('hidden');

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const isActive = btn.dataset.tab === tabName;
    btn.className = isActive
      ? 'tab-btn flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-medium transition-all border whitespace-nowrap bg-sky-500/15 text-sky-300 border-sky-500/40'
      : 'tab-btn flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-medium transition-all border whitespace-nowrap bg-navy-900/70 text-slate-400 border-slate-800 hover:text-slate-200 hover:border-slate-700';
  });
}

function updatePipelineStatus({ keyReady, sigReady, verStatus }) {
  const keyPill = document.getElementById('status-key-pill');
  const sigPill = document.getElementById('status-sig-pill');
  const verPill = document.getElementById('status-ver-pill');

  if (keyReady !== undefined && keyPill) {
    keyPill.textContent = keyReady ? '1. Kunci: Siap' : '1. Kunci: Belum Ada';
    keyPill.className = keyReady
      ? 'px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 whitespace-nowrap'
      : 'px-3 py-1.5 rounded-lg border border-slate-800 bg-navy-900 text-slate-400 whitespace-nowrap';
  }

  if (sigReady !== undefined && sigPill) {
    sigPill.textContent = sigReady ? '2. Tanda Tangan: Dibuat' : '2. Tanda Tangan: Kosong';
    sigPill.className = sigReady
      ? 'px-3 py-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 text-sky-300 whitespace-nowrap'
      : 'px-3 py-1.5 rounded-lg border border-slate-800 bg-navy-900 text-slate-400 whitespace-nowrap';
  }

  if (verStatus !== undefined && verPill) {
    if (verStatus === 'valid') {
      verPill.textContent = '3. Verifikasi: VALID';
      verPill.className = 'px-3 py-1.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 text-emerald-300 font-semibold whitespace-nowrap';
    } else if (verStatus === 'invalid') {
      verPill.textContent = '3. Verifikasi: GAGAL / DIUBAH';
      verPill.className = 'px-3 py-1.5 rounded-lg border border-rose-500/50 bg-rose-500/15 text-rose-300 font-semibold whitespace-nowrap';
    } else {
      verPill.textContent = '3. Verifikasi: Menunggu';
      verPill.className = 'px-3 py-1.5 rounded-lg border border-slate-800 bg-navy-900 text-slate-400 whitespace-nowrap';
    }
  }
}

// -------------------------------------------------------------------------
// 2. HASHING SHA-256 & KONVERSI BUFFER / BASE64 / PEM
// -------------------------------------------------------------------------
async function computeSha256Hex(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const clean = base64.replace(/\s+/g, '');
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function formatPem(base64Str, label) {
  const chunks = base64Str.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${chunks.join('\n')}\n-----END ${label}-----`;
}

// -------------------------------------------------------------------------
// 3. PEMBANGKITAN KUNCI (WEB CRYPTO API)
// -------------------------------------------------------------------------
async function generateWebCryptoKeys() {
  const runId = ++AppState.keyGenRun;
  const modulusLength = parseInt(document.getElementById('key-size-select').value, 10) || 2048;
  const scheme = document.getElementById('scheme-select').value || 'RSA-PSS';

  const btn = document.getElementById('generate-keys-btn');
  const label = document.getElementById('generate-btn-label');
  btn.disabled = true;
  label.textContent = `Membangkitkan Kunci ${modulusLength}-bit...`;

  // Kosongkan tampilan kunci lama selama kunci baru dibuat
  AppState.wcKeyPair = null;
  updatePipelineStatus({ keyReady: false });
  document.getElementById('wc-public-pem').textContent = '';
  document.getElementById('wc-private-pem').textContent = '';
  document.getElementById('wc-key-meta').textContent = 'Sedang membangkitkan...';

  try {
    const algorithm =
      scheme === 'RSA-PSS'
        ? {
            name: 'RSA-PSS',
            modulusLength,
            publicExponent: new Uint8Array([1, 0, 1]), // 65537
            hash: 'SHA-256',
          }
        : {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
          };

    const keyPair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
    const spkiBuffer = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    const pkcs8Buffer = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

    // Jika pilihan diganti lagi saat proses berjalan, abaikan hasil yang sudah usang
    if (runId !== AppState.keyGenRun) return;

    const publicPem = formatPem(arrayBufferToBase64(spkiBuffer), 'PUBLIC KEY');
    const privatePem = formatPem(arrayBufferToBase64(pkcs8Buffer), 'PRIVATE KEY');

    AppState.wcScheme = scheme;
    AppState.wcModulusLength = modulusLength;
    AppState.wcKeyPair = {
      publicKey: keyPair.publicKey,
      privateKey: keyPair.privateKey,
      publicPem,
      privatePem,
    };

    document.getElementById('wc-public-pem').textContent = publicPem;
    document.getElementById('wc-private-pem').textContent = privatePem;
    document.getElementById('wc-key-meta').textContent = `${scheme} • ${modulusLength}-bit`;
    document.getElementById('active-engine-badge').textContent = `Mode: Web Crypto (${scheme}, ${modulusLength}b)`;

    updatePipelineStatus({ keyReady: true });
    showToast(`Pasangan kunci ${modulusLength}-bit (${scheme}) berhasil dibuat.`, 'success');
  } catch (err) {
    if (runId !== AppState.keyGenRun) return;
    console.error(err);
    document.getElementById('wc-key-meta').textContent = 'Gagal dibangkitkan';
    showToast('Gagal membangkitkan kunci Web Crypto: ' + err.message, 'error');
  } finally {
    if (runId === AppState.keyGenRun) {
      btn.disabled = false;
      label.textContent = 'Bangkitkan Pasangan Kunci RSA';
    }
  }
}

// -------------------------------------------------------------------------
// 4. PENANDATANGANAN PESAN (SIGNING)
// -------------------------------------------------------------------------
async function refreshLiveHash() {
  const msg = document.getElementById('message-input').value || '';
  const hex = await computeSha256Hex(msg);
  AppState.liveHashHex = hex;
  document.getElementById('live-msg-hash').textContent = hex;
}

async function handleSignMessage() {
  const message = document.getElementById('message-input').value;
  const signer = document.getElementById('signer-name-input').value.trim() || 'Anonim';

  if (!message) {
    showToast('Pesan tidak boleh kosong sebelum ditandatangani.', 'warn');
    return;
  }

  const sha256Hex = await computeSha256Hex(message);

  if (!AppState.wcKeyPair) {
    showToast('Pilih panjang kunci dan skema di Tab 1 terlebih dahulu untuk membuat kunci.', 'error');
    switchTab('keys');
    return;
  }

  try {
    const encoder = new TextEncoder();
    const dataBytes = encoder.encode(message);
    const signAlgorithm =
      AppState.wcScheme === 'RSA-PSS'
        ? { name: 'RSA-PSS', saltLength: 32 }
        : { name: 'RSASSA-PKCS1-v1_5' };

    const sigBuffer = await crypto.subtle.sign(
      signAlgorithm,
      AppState.wcKeyPair.privateKey,
      dataBytes
    );
    const signatureBase64 = arrayBufferToBase64(sigBuffer);

    const packet = {
      version: '1.0',
      engine: 'WebCrypto',
      scheme: AppState.wcScheme,
      hashAlgorithm: 'SHA-256',
      modulusBits: AppState.wcModulusLength,
      signer,
      timestamp: new Date().toISOString(),
      messageSha256Hex: sha256Hex,
      signatureBase64,
      publicKeyPem: AppState.wcKeyPair.publicPem,
    };

    AppState.lastSignaturePacket = packet;
    AppState.signedMessages[sha256Hex] = message;
    document.getElementById('signature-json-output').value = JSON.stringify(packet, null, 2);
    document.getElementById('sign-steps-box').textContent = [
      `1. Pesan diubah ke byte UTF-8 (${dataBytes.length} byte) & di-hash dengan SHA-256.`,
      `2. Digest SHA-256: ${sha256Hex}`,
      `3. Tanda tangan dihitung menggunakan Private Key (${AppState.wcScheme}, ${AppState.wcModulusLength}-bit).`,
      `4. Hasil tanda tangan (Base64, ${signatureBase64.length} karakter) siap diverifikasi.`,
    ].join('\n');

    // Otomatis sinkronkan ke tab verifikasi agar mahasiswa bisa langsung menguji
    document.getElementById('verify-message-input').value = message;
    document.getElementById('verify-signature-input').value = JSON.stringify(packet, null, 2);

    updatePipelineStatus({ sigReady: true, verStatus: 'pending' });
    showToast('Pesan berhasil ditandatangani menggunakan Web Crypto API.', 'success');
  } catch (err) {
    console.error(err);
    showToast('Gagal menandatangani pesan: ' + err.message, 'error');
  }
}

// -------------------------------------------------------------------------
// 5. VERIFIKASI TANDA TANGAN & DETEKSI MANIPULASI
// -------------------------------------------------------------------------
function renderVerdict({ isValid, title, description, currentHash, originalHash, steps }) {
  const box = document.getElementById('verification-verdict-box');
  document.getElementById('verify-current-hash').textContent = currentHash || '-';
  document.getElementById('verify-original-hash').textContent = originalHash || '-';
  document.getElementById('verify-steps-box').textContent = steps || '-';

  if (isValid === true) {
    box.className = 'p-4 rounded-xl bg-emerald-950/50 border border-emerald-500/50 text-emerald-100 transition-all';
    box.innerHTML = `
      <div class="flex items-center gap-2">
        <span class="inline-block w-2.5 h-2.5 rounded-full bg-emerald-400"></span>
        <span class="text-xs font-mono uppercase tracking-wider text-emerald-300">Tanda Tangan Valid &amp; Terotentikasi</span>
      </div>
      <div class="text-base sm:text-lg font-bold text-white mt-1">${title}</div>
      <p class="text-xs sm:text-sm text-emerald-200/90 mt-1">${description}</p>
    `;
    updatePipelineStatus({ verStatus: 'valid' });
  } else {
    box.className = 'p-4 rounded-xl bg-rose-950/50 border border-rose-500/50 text-rose-100 transition-all';
    box.innerHTML = `
      <div class="flex items-center gap-2">
        <span class="inline-block w-2.5 h-2.5 rounded-full bg-rose-400"></span>
        <span class="text-xs font-mono uppercase tracking-wider text-rose-300">Peringatan: Verifikasi Gagal / Terdeteksi Manipulasi</span>
      </div>
      <div class="text-base sm:text-lg font-bold text-white mt-1">${title}</div>
      <p class="text-xs sm:text-sm text-rose-200/90 mt-1">${description}</p>
    `;
    updatePipelineStatus({ verStatus: 'invalid' });
  }
}

async function handleVerifySignature() {
  const verifyMessage = document.getElementById('verify-message-input').value;
  const rawSigInput = document.getElementById('verify-signature-input').value.trim();

  if (!rawSigInput) {
    showToast('Masukkan data tanda tangan (JSON) terlebih dahulu.', 'warn');
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(rawSigInput);
  } catch {
    showToast('Format input tanda tangan harus berupa JSON valid dari hasil penandatanganan.', 'error');
    return;
  }

  const currentHashHex = await computeSha256Hex(verifyMessage);
  const originalHashHex = parsed.messageSha256Hex || '(Tidak tercantum pada paket)';
  const hashMatches = currentHashHex === originalHashHex;

  // Verifikasi mode Web Crypto API
  if (!AppState.wcKeyPair || !parsed.signatureBase64) {
    showToast('Pastikan kunci Web Crypto sudah dibangkitkan dan paket JSON memiliki signatureBase64.', 'error');
    return;
  }

  try {
    const encoder = new TextEncoder();
    const msgBytes = encoder.encode(verifyMessage);
    const sigBytes = base64ToArrayBuffer(parsed.signatureBase64);
    const scheme = parsed.scheme || AppState.wcScheme;

    const verifyAlgorithm =
      scheme === 'RSA-PSS'
        ? { name: 'RSA-PSS', saltLength: 32 }
        : { name: 'RSASSA-PKCS1-v1_5' };

    const cryptoValid = await crypto.subtle.verify(
      verifyAlgorithm,
      AppState.wcKeyPair.publicKey,
      sigBytes,
      msgBytes
    );

    const steps = [
      `1. Skema verifikasi: ${scheme} dengan SHA-256 & Public Key (${AppState.wcModulusLength}-bit).`,
      `2. Hash SHA-256 pesan saat ini: ${currentHashHex}`,
      `3. Hash SHA-256 saat ditandatangani: ${originalHashHex}`,
      `4. Hasil crypto.subtle.verify(): ${cryptoValid ? 'TRUE (VALID)' : 'FALSE (TIDAK VALID)'}.`,
    ].join('\n');

    if (cryptoValid && hashMatches) {
      renderVerdict({
        isValid: true,
        title: 'Tanda Tangan Digital VALID — Integritas Terjaga',
        description: 'Pesan tidak berubah sejak ditandatangani dan keaslian penandatangan terkonfirmasi oleh Public Key.',
        currentHash: currentHashHex,
        originalHash: originalHashHex,
        steps,
      });
      showToast('Verifikasi berhasil: Tanda tangan digital VALID!', 'success');
    } else {
      renderVerdict({
        isValid: false,
        title: !hashMatches ? 'Pesan Terdeteksi Telah Diubah (Tampered)!' : 'Tanda Tangan Tidak Valid!',
        description: !hashMatches
          ? 'Sedikit saja perubahan pada pesan menghasilkan hash SHA-256 yang berbeda total (efek avalanche) sehingga tanda tangan gagal diverifikasi.'
          : 'Tanda tangan tidak cocok dengan pesan atau tidak dibuat dengan pasangan kunci privat yang sesuai.',
        currentHash: currentHashHex,
        originalHash: originalHashHex,
        steps,
      });
      showToast('Verifikasi gagal: Pesan mungkin telah dimanipulasi.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Terjadi kesalahan saat verifikasi: ' + err.message, 'error');
  }
}

function simulateTampering() {
  const ta = document.getElementById('verify-message-input');
  const current = ta.value || '';
  if (!current) {
    showToast('Tidak ada pesan untuk dimanipulasi.', 'warn');
    return;
  }
  // Sisipkan karakter perubahan yang jelas
  ta.value = current + ' [DIUBAH]';
  showToast('Pesan dimodifikasi (+ "[DIUBAH]"). Klik "Verifikasi Tanda Tangan Digital" untuk melihat hasilnya.', 'warn');
}

function restoreOriginalMessage() {
  let hash;
  try {
    hash = JSON.parse(document.getElementById('verify-signature-input').value).messageSha256Hex;
  } catch {
    hash = null;
  }
  const original = AppState.signedMessages[hash];
  if (original === undefined) {
    showToast('Pesan asli untuk tanda tangan ini tidak tersimpan di sesi ini.', 'warn');
    return;
  }
  document.getElementById('verify-message-input').value = original;
  updatePipelineStatus({ verStatus: 'pending' });
  showToast('Pesan asli dipulihkan. Klik "Verifikasi Tanda Tangan Digital" untuk memeriksanya.', 'success');
}

// -------------------------------------------------------------------------
// 6. SALIN KE CLIPBOARD & UNDUH JSON
// -------------------------------------------------------------------------
function copyFromElement(elementId) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const text = el.value !== undefined ? el.value : el.textContent;
  if (!text || text.trim() === '') {
    showToast('Tidak ada konten untuk disalin.', 'warn');
    return;
  }

  const helper = document.createElement('textarea');
  helper.value = text;
  document.body.appendChild(helper);
  helper.select();
  try {
    document.execCommand('copy');
    showToast('Teks berhasil disalin ke clipboard.', 'success');
  } catch {
    showToast('Gagal menyalin teks.', 'error');
  } finally {
    document.body.removeChild(helper);
  }
}

function downloadSignatureJson() {
  const jsonText = document.getElementById('signature-json-output').value.trim();
  if (!jsonText) {
    showToast('Belum ada tanda tangan digital untuk diunduh.', 'warn');
    return;
  }
  const blob = new Blob([jsonText], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `rsa-digital-signature-${Date.now()}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showToast('File tanda tangan (.json) berhasil diunduh.', 'success');
}

// -------------------------------------------------------------------------
// 7. INISIALISASI EVENT LISTENERS
// -------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  // Tab navigation
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Generate keys button
  document.getElementById('generate-keys-btn').addEventListener('click', generateWebCryptoKeys);

  // Kunci dibangkitkan otomatis saat panjang kunci atau skema diganti
  document.getElementById('key-size-select').addEventListener('change', generateWebCryptoKeys);
  document.getElementById('scheme-select').addEventListener('change', generateWebCryptoKeys);

  // Live SHA-256 hash on message typing
  document.getElementById('message-input').addEventListener('input', refreshLiveHash);

  // Sample document button
  document.getElementById('sample-msg-btn').addEventListener('click', async () => {
    document.getElementById('message-input').value =
      'SURAT KEPUTUSAN DIGITAL #2026-INF-05\nPerihal: Pengesahan Proyek Mata Kuliah Pengantar Keamanan Siber.\nStatus: Terverifikasi Kriptografis RSA.';
    await refreshLiveHash();
    showToast('Contoh dokumen resmi dimuat.', 'info');
  });

  // Sign & navigation buttons
  document.getElementById('sign-message-btn').addEventListener('click', handleSignMessage);
  document.getElementById('go-to-verify-btn').addEventListener('click', () => switchTab('verify'));
  document.getElementById('download-sig-json-btn').addEventListener('click', downloadSignatureJson);

  // Verify buttons
  document.getElementById('verify-signature-btn').addEventListener('click', handleVerifySignature);
  document.getElementById('simulate-tamper-btn').addEventListener('click', simulateTampering);
  document.getElementById('restore-message-btn').addEventListener('click', restoreOriginalMessage);
  document.getElementById('load-latest-sig-btn').addEventListener('click', () => {
    if (!AppState.lastSignaturePacket) {
      showToast('Belum ada tanda tangan terakhir di sesi ini.', 'warn');
      return;
    }
    document.getElementById('verify-signature-input').value = JSON.stringify(
      AppState.lastSignaturePacket,
      null,
      2
    );
    showToast('Tanda tangan terakhir dimuat ke kolom verifikasi.', 'info');
  });

  // Copy buttons
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', () => copyFromElement(btn.dataset.copyTarget));
  });

  // Hitung hash awal. Kunci sengaja TIDAK dibangkitkan di sini:
  // kolom Public/Private Key dikosongkan sampai pengguna memilih panjang kunci/skema.
  refreshLiveHash();
});
