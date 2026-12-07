import { element } from "./scanner.js";

const MAX_RECEIPT_BYTES = 512 * 1024;

export function download(contents, name, type) {
  const url = URL.createObjectURL(new Blob([contents], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function initShieldProof(root) {
  const form = root.querySelector("[data-receipt-form]");
  const input = form.querySelector("textarea");
  const submit = form.querySelector('button[type="submit"]');
  const file = root.querySelector("[data-receipt-file]");
  const feedback = root.querySelector("[data-receipt-status]");
  const verdict = root.querySelector("[data-verification]");
  const mode = root.querySelector("[data-key-mode]");
  const fingerprint = root.querySelector("[data-key-fingerprint]");
  const keyButton = root.querySelector("[data-key-download]");
  const tamper = root.querySelector("[data-receipt-tamper]");
  const restore = root.querySelector("[data-receipt-restore]");
  let original = null;

  function render(title, detail, state) {
    verdict.dataset.state = state;
    verdict.replaceChildren(element("strong", "", title), element("p", "", detail));
  }

  function reset() {
    render("Awaiting receipt", "Verify against this deployment’s current public key.", "");
    feedback.textContent = "";
  }

  input.addEventListener("input", reset);
  tamper.addEventListener("click", () => {
    if (original === null) return;
    const modified = JSON.parse(original);
    modified.payload.final_decision = modified.payload.final_decision === "BLOCK" ? "ALLOW" : "BLOCK";
    input.value = JSON.stringify(modified, null, 2);
    reset();
    feedback.textContent = "Final decision changed in the copy. Verify it again to test the signature.";
  });
  restore.addEventListener("click", () => {
    if (original === null) return;
    input.value = original;
    reset();
    feedback.textContent = "Verified original restored.";
  });
  file.addEventListener("change", async () => {
    const selected = file.files[0];
    file.value = "";
    if (!selected) return;
    if (selected.size > MAX_RECEIPT_BYTES) {
      feedback.textContent = "The receipt exceeds 512 KiB.";
      return;
    }
    try {
      input.value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await selected.arrayBuffer());
      reset();
    } catch {
      feedback.textContent = "Could not read the receipt as UTF-8 JSON.";
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const raw = input.value;
    reset();
    if (new TextEncoder().encode(raw).length > MAX_RECEIPT_BYTES) {
      feedback.textContent = "The receipt exceeds 512 KiB.";
      return;
    }
    submit.disabled = true;
    feedback.textContent = "Verifying signature…";
    try {
      const response = await fetch("/api/v1/shieldproof/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: raw,
        signal: AbortSignal.timeout(10000),
      });
      const result = await response.json();
      if (input.value !== raw) return;
      feedback.textContent = "";
      if (!response.ok) {
        render("Could not verify", result.error?.message ?? "Verification failed.", "BLOCK");
      } else if (result.valid) {
        original = raw;
        tamper.disabled = false;
        restore.disabled = false;
        render("Signature verified", `Receipt ${result.receipt_id} matches this deployment’s public key.`, "ALLOW");
      } else if (result.status === "key_mismatch") {
        render("Signing key mismatch", "Use the trusted public key for the original deployment or signing session.", "REVIEW");
      } else {
        render("Invalid signature", "The signed fields or signature do not match the current public key.", "BLOCK");
      }
    } catch {
      if (input.value === raw) feedback.textContent = "The verification service could not be reached.";
    } finally {
      submit.disabled = false;
    }
  });

  fetch("/api/v1/shieldproof/public-key", { signal: AbortSignal.timeout(5000) }).then(async (response) => {
    if (!response.ok) throw new Error("Public key unavailable");
    const key = await response.json();
    mode.textContent = key.key_mode === "ephemeral"
      ? "Temporary development key. It changes when the application restarts. Save the public key to verify receipts later."
      : "Persistent deployment key. Keep a trusted copy when rotating keys.";
    fingerprint.textContent = key.public_key_fingerprint;
    keyButton.disabled = false;
    keyButton.addEventListener("click", () => download(
      key.public_key_pem, `shieldproof-${key.public_key_fingerprint.split(":")[1].slice(0, 16)}.pem`, "application/x-pem-file",
    ));
  }).catch(() => { mode.textContent = "Current public key unavailable."; });

  return (receipt) => {
    input.value = JSON.stringify(receipt, null, 2);
    reset();
    location.hash = "shieldproof";
    requestAnimationFrame(() => input.focus());
  };
}
