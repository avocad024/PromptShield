import { copyText, initScanner } from "./scanner.js";

document.querySelectorAll("[data-scanner]").forEach(initScanner);

const mobileToggle = document.querySelector(".mobile-toggle");
const menu = document.querySelector(".topnav");
mobileToggle?.addEventListener("click", () => {
  mobileToggle.setAttribute("aria-expanded", String(menu.classList.toggle("open")));
});
menu?.addEventListener("click", (event) => {
  if (event.target.closest("a")) {
    menu.classList.remove("open");
    mobileToggle.setAttribute("aria-expanded", "false");
  }
});

const stageDetails = {
  input: "Live in Phase 1. Validate text payload size and allowed input format.",
  inspect: "Live in Phase 1. Normalize the payload, evaluate rules, and return explainable evidence.",
  policy: "Planned for Phase 2. A server-controlled policy will hold or block requests before they reach a model.",
  model: "Planned for Phase 2. Only policy-approved content will reach the configured model adapter.",
  outbound: "Planned for Phase 2. Inspect a model response and apply the outbound policy.",
  response: "Planned for Phase 2. Return the approved or sanitized response to the client.",
};
const pipeline = [...document.querySelectorAll("[data-stage]")];
for (const stage of pipeline) {
  stage.addEventListener("click", () => {
    for (const item of pipeline) item.setAttribute("aria-pressed", String(stage === item));
    document.querySelector("#stage-detail").textContent = stageDetails[stage.dataset.stage];
  });
}

for (const button of document.querySelectorAll("[data-copy]")) {
  const label = button.textContent;
  let reset;
  button.addEventListener("click", async () => {
    try {
      await copyText(document.getElementById(button.dataset.copy).textContent);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select code to copy";
    }
    clearTimeout(reset);
    reset = setTimeout(() => { button.textContent = label; }, 1600);
  });
}

const sidebarToggle = document.querySelector(".sidebar-toggle");
if (sidebarToggle) {
  const shell = document.querySelector(".console-shell");
  const sidebar = document.querySelector(".sidebar");
  const mobile = matchMedia("(max-width:760px)");
  const syncSidebar = () => {
    const visible = mobile.matches ? shell.classList.contains("nav-open") : !shell.classList.contains("nav-closed");
    sidebarToggle.setAttribute("aria-expanded", String(visible));
  };
  sidebarToggle.addEventListener("click", () => {
    shell.classList.toggle(mobile.matches ? "nav-open" : "nav-closed");
    syncSidebar();
  });
  sidebar.addEventListener("click", (event) => {
    if (mobile.matches && event.target.closest("a")) {
      shell.classList.remove("nav-open");
      syncSidebar();
    }
  });
  const updateSection = () => {
    for (const link of sidebar.querySelectorAll('a[href^="/console#"]')) {
      const active = link.hash === (location.hash || "#scanner");
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  };
  addEventListener("hashchange", updateSection);
  mobile.addEventListener("change", syncSidebar);
  updateSection();
  syncSidebar();
}

const health = document.querySelector("[data-health]");
if (health) {
  const label = document.querySelector("[data-health-text]");
  fetch("/api/v1/health", { signal: AbortSignal.timeout(5000) }).then(async (response) => {
    if (!response.ok) throw new Error("Health check failed");
    const body = await response.json();
    if (body.status !== "ok") throw new Error("Scanner unavailable");
    health.dataset.state = "online";
    label.textContent = "Backend connected";
    document.querySelector("[data-version]").textContent = `v${body.ruleset_version}`;
  }).catch(() => {
    health.dataset.state = "offline";
    label.textContent = "Backend unavailable";
  });
}
