/* ============================================================================
   Eselwanderung oder Alpakatrekking — Encrypted Bounded Regional Map
   Locations are AES-256-GCM encrypted in encrypted-data.js and decrypted only
   via the QR code link (#access=...) or passphrase on the lock screen.
   ============================================================================ */

const ANIMAL_EMOJI = {
  alpaca: "🦙",
  donkey: "🫏"
};

const SESSION_KEY = "esel-alpaka-unlocked-locations-v3";
const INTRO_SEEN_KEY = "esel-alpaka-intro-seen-v2";
const PICKED_KEY = "esel-alpaka-picked-location-v1";
const WEB3FORMS_ENDPOINT = "https://api.web3forms.com/submit";

function normalizeDecryptedPayload(parsed) {
  if (Array.isArray(parsed)) {
    return { locations: parsed, notify: { web3formsKey: "" } };
  }
  if (parsed && Array.isArray(parsed.locations)) {
    return {
      locations: parsed.locations,
      notify: parsed.notify && typeof parsed.notify === "object"
        ? { web3formsKey: String(parsed.notify.web3formsKey || "").trim() }
        : { web3formsKey: "" }
    };
  }
  throw new Error("Invalid decrypted map payload.");
}

/* ============================================================================
   Web Crypto AES-256-GCM Decryption
   ============================================================================ */

function fromBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function decryptLocations(passphrase) {
  const payload = window.ENCRYPTED_MAP_PAYLOAD;
  if (!payload || !payload.ciphertext) {
    throw new Error("Missing encrypted map payload.");
  }

  if (!window.crypto || !window.crypto.subtle) {
    throw new Error(
      "Web Crypto requires HTTPS or localhost. Open this site via GitHub Pages or a local server."
    );
  }

  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase.trim()),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: fromBase64(payload.salt),
      iterations: payload.iterations || 200000,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(payload.iv) },
    aesKey,
    fromBase64(payload.ciphertext)
  );

  const jsonText = new TextDecoder().decode(decryptedBuffer);
  return JSON.parse(jsonText);
}

/* ============================================================================
   QR Link & Password Gate
   ============================================================================ */

const lockScreen = document.getElementById("lock-screen");
const lockCard = document.getElementById("lock-card");
const appShell = document.getElementById("app");
const unlockForm = document.getElementById("unlock-form");
const passwordInput = document.getElementById("password-input");
const togglePasswordBtn = document.getElementById("toggle-password");
const unlockBtn = document.getElementById("unlock-btn");
const lockError = document.getElementById("lock-error");
const introOverlay = document.getElementById("intro-overlay");
const introCloseBtn = document.getElementById("intro-close-btn");
const introCtaBtn = document.getElementById("intro-cta-btn");
const reopenIntroBtn = document.getElementById("btn-open-intro");

function hasSeenIntro() {
  try {
    return localStorage.getItem(INTRO_SEEN_KEY) === "1";
  } catch (_) {
    return false;
  }
}

function openIntroCard() {
  if (!introOverlay) return;
  introOverlay.classList.add("is-visible");
  introOverlay.setAttribute("aria-hidden", "false");
  if (introCtaBtn) introCtaBtn.focus();
}

function closeIntroCard({ markSeen = true } = {}) {
  if (!introOverlay) return;
  introOverlay.classList.remove("is-visible");
  introOverlay.setAttribute("aria-hidden", "true");
  if (markSeen) {
    try {
      localStorage.setItem(INTRO_SEEN_KEY, "1");
    } catch (_) {}
  }
}

if (introCloseBtn) {
  introCloseBtn.addEventListener("click", () => closeIntroCard({ markSeen: true }));
}

if (introCtaBtn) {
  introCtaBtn.addEventListener("click", () => closeIntroCard({ markSeen: true }));
}

if (introOverlay) {
  introOverlay.addEventListener("click", (e) => {
    if (e.target === introOverlay) closeIntroCard({ markSeen: true });
  });
}

if (reopenIntroBtn) {
  reopenIntroBtn.addEventListener("click", () => openIntroCard());
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && introOverlay && introOverlay.classList.contains("is-visible")) {
    closeIntroCard({ markSeen: true });
  }
});

function getAccessTokenFromUrl() {
  // Prefer #access=... (never sent to server logs); fallback to ?access=...
  const hash = window.location.hash.replace(/^#/, "");
  if (hash) {
    const hashParams = new URLSearchParams(hash);
    const fromHash = hashParams.get("access") || hashParams.get("key");
    if (fromHash) return fromHash;
  }

  const queryParams = new URLSearchParams(window.location.search);
  return queryParams.get("access") || queryParams.get("key");
}

function cleanSecretFromUrl() {
  if (window.location.hash || window.location.search) {
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch (_) {}
  }
}

function revealMap(bundle) {
  const normalized = normalizeDecryptedPayload(bundle);
  appShell.classList.remove("app-locked");
  appShell.setAttribute("aria-hidden", "false");
  lockScreen.classList.add("is-unlocked");

  initMap(normalized.locations, normalized.notify);

  if (!hasSeenIntro()) {
    openIntroCard();
  }
}

function triggerError(message) {
  lockError.textContent = message;
  lockCard.classList.remove("shake");
  void lockCard.offsetWidth; // restart animation
  lockCard.classList.add("shake");
}

async function attemptUnlock(passphrase, { silent = false } = {}) {
  unlockBtn.disabled = true;
  unlockBtn.querySelector("span").textContent = "Unlocking...";
  lockError.textContent = "";

  try {
    const raw = await decryptLocations(passphrase);
    const bundle = normalizeDecryptedPayload(raw);
    try {
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(bundle));
    } catch (_) {}
    cleanSecretFromUrl();
    revealMap(bundle);
    return true;
  } catch (err) {
    unlockBtn.disabled = false;
    unlockBtn.querySelector("span").textContent = "Unlock Map";
    if (!silent) {
      const msg =
        err && err.message && err.message.includes("Web Crypto")
          ? err.message
          : "Incorrect passphrase. Please try again.";
      triggerError(msg);
      passwordInput.select();
    }
    return false;
  }
}

togglePasswordBtn.addEventListener("click", () => {
  const isPassword = passwordInput.type === "password";
  passwordInput.type = isPassword ? "text" : "password";
  togglePasswordBtn.setAttribute(
    "aria-label",
    isPassword ? "Hide passphrase" : "Show passphrase"
  );
  togglePasswordBtn.title = isPassword ? "Hide passphrase" : "Show passphrase";
});

unlockForm.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!passwordInput.value.trim()) return;
  attemptUnlock(passwordInput.value);
});

/* ============================================================================
   Bounded Map Initialization (Runs Only After Unlock)
   ============================================================================ */

let mapInitialized = false;

function initMap(locations, notifyConfig = { web3formsKey: "" }) {
  if (mapInitialized) return;
  mapInitialized = true;

  // Update header filter counts dynamically from decrypted locations
  const alpacaCount = locations.filter((l) => l.animal === "alpaca").length;
  const donkeyCount = locations.filter((l) => l.animal === "donkey").length;
  document.getElementById("count-all").textContent = String(locations.length);
  document.getElementById("count-alpaca").textContent = String(alpacaCount);
  document.getElementById("count-donkey").textContent = String(donkeyCount);

  // Tight bounds of all decrypted locations (used to choose the initial "All" zoom)
  const LOCATIONS_BOUNDS = L.latLngBounds(
    locations.map((loc) => [loc.lat, loc.lng])
  );

  // Shift center slightly north so upward-pointing 52px pins look optically centered
  const DEFAULT_CENTER = L.latLng(
    (LOCATIONS_BOUNDS.getSouth() + LOCATIONS_BOUNDS.getNorth()) / 2 + 0.03,
    (LOCATIONS_BOUNDS.getWest() + LOCATIONS_BOUNDS.getEast()) / 2
  );

  // Finite core regional boundary (Lower Saxony around Osnabrück, Hannover & Lüneburg)
  const CORE_MAX_BOUNDS = L.latLngBounds(
    [51.55, 6.75], // Southwest corner
    [53.70, 11.35] // Northeast corner
  );

  let effectiveMaxBounds = CORE_MAX_BOUNDS;
  const MAX_ZOOM = 15;
  let computedMinZoom = 8;

  const map = L.map("map", {
    zoomControl: false,
    attributionControl: true,
    maxBounds: CORE_MAX_BOUNDS,
    maxBoundsViscosity: 1.0,
    worldCopyJump: false,
    zoomSnap: 1,
    zoomDelta: 1,
    minZoom: 7,
    maxZoom: MAX_ZOOM
  });

  // Full-bleed OpenStreetMap tiles within the bounded region (never wraps infinitely)
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution:
      '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
    noWrap: true,
    maxZoom: MAX_ZOOM,
    maxNativeZoom: 19
  }).addTo(map);

  // Apple Emoji Markers, Popups & Location Pick Flow
  const markerLayer = L.layerGroup().addTo(map);
  const markerRegistry = [];
  const locationById = new Map(locations.map((loc) => [loc.id, loc]));

  let pickedLocationId = null;
  try {
    const savedId = localStorage.getItem(PICKED_KEY);
    if (savedId && locationById.has(savedId)) {
      pickedLocationId = savedId;
    }
  } catch (_) {}

  function createAnimalIcon(animal, isPicked = false) {
    const emoji = ANIMAL_EMOJI[animal];
    return L.divIcon({
      className: "animal-marker",
      html: `
        <div class="emoji-pin emoji-pin-${animal}${isPicked ? " is-picked" : ""}">
          <span class="emoji-pin-picked-star" aria-hidden="true">★</span>
          <span class="emoji-pin-badge" aria-hidden="true">${emoji}</span>
          <span class="emoji-pin-tip" aria-hidden="true"></span>
        </div>
      `,
      iconSize: [44, 52],
      iconAnchor: [22, 50],
      popupAnchor: [0, -48],
      tooltipAnchor: [0, -46]
    });
  }

  function buildPopupHTML(loc) {
    const isAlpaca = loc.animal === "alpaca";
    const animalLabel = isAlpaca ? "Alpaca" : "Donkey";
    const emoji = ANIMAL_EMOJI[loc.animal];
    const websiteUrl = typeof loc.websiteUrl === "string" ? loc.websiteUrl.trim() : "";
    const hasWebsite = Boolean(websiteUrl);
    const targetUrl = hasWebsite ? websiteUrl : loc.mapsUrl;
    const linkLabel = hasWebsite ? "Website" : "Open in Google Maps";
    const isPicked = pickedLocationId === loc.id;

    return `
      <div class="popup-card">
        <div class="popup-header">
          <div class="popup-avatar ${loc.animal}" aria-hidden="true">${emoji}</div>
          <div>
            <div class="popup-meta">
              <span class="popup-tag ${loc.animal}">${animalLabel}</span>
              <span class="popup-tag region">${loc.region}</span>
            </div>
            <h2 class="popup-title">${loc.name}</h2>
          </div>
        </div>
        <div class="popup-ornament" aria-hidden="true">✦</div>
        <p class="popup-address">
          <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
            <path d="M10 17.5s5.5-4.7 5.5-9.25a5.5 5.5 0 1 0-11 0C4.5 12.8 10 17.5 10 17.5Z" stroke="currentColor" stroke-width="1.6"/>
            <circle cx="10" cy="8.25" r="2" stroke="currentColor" stroke-width="1.6"/>
          </svg>
          <span>${loc.address}</span>
        </p>
        <div class="popup-actions">
          <a class="popup-link ${loc.animal}" href="${targetUrl}" target="_blank" rel="noopener noreferrer">
            <span>${linkLabel}</span>
            <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <path d="M7.5 5.5h7v7M14.2 5.8 5.5 14.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </a>
          <button
            type="button"
            class="popup-pick-btn ${loc.animal}${isPicked ? " is-picked" : ""}"
            data-pick-id="${loc.id}"
            ${isPicked ? 'disabled aria-disabled="true"' : ""}
          >
            <span>${isPicked ? "✓ Picked" : "Pick This Place"}</span>
          </button>
        </div>
      </div>
    `;
  }

  function syncPickedVisuals() {
    markerRegistry.forEach(({ location, marker }) => {
      const isPicked = pickedLocationId === location.id;
      marker.setIcon(createAnimalIcon(location.animal, isPicked));
      if (marker.isPopupOpen()) {
        const pinEl = marker.getElement()?.querySelector(".emoji-pin");
        if (pinEl) pinEl.classList.add("is-active");
      }
      marker.setPopupContent(buildPopupHTML(location));
    });
  }

  locations.forEach((loc) => {
    const marker = L.marker([loc.lat, loc.lng], {
      icon: createAnimalIcon(loc.animal, pickedLocationId === loc.id),
      alt: loc.name,
      riseOnHover: true
    });

    marker.bindTooltip(loc.name, {
      direction: "top",
      className: "animal-tooltip",
      opacity: 1
    });

    marker.bindPopup(buildPopupHTML(loc), {
      maxWidth: 310,
      minWidth: 270,
      autoPanPaddingTopLeft: [24, 24],
      autoPanPaddingBottomRight: [24, 36]
    });

    marker.on("popupopen", () => {
      const el = marker.getElement()?.querySelector(".emoji-pin");
      if (el) el.classList.add("is-active");
    });

    marker.on("popupclose", () => {
      const el = marker.getElement()?.querySelector(".emoji-pin");
      if (el) el.classList.remove("is-active");
    });

    marker.addTo(markerLayer);
    markerRegistry.push({ location: loc, marker });
  });

  // Location Pick Confirmation Modal & Web3Forms Email Alert
  const pickOverlay = document.getElementById("pick-overlay");
  const pickCloseBtn = document.getElementById("pick-close-btn");
  const pickCancelBtn = document.getElementById("pick-cancel-btn");
  const pickDoneBtn = document.getElementById("pick-done-btn");
  const pickFormView = document.getElementById("pick-form-view");
  const pickSuccessView = document.getElementById("pick-success-view");
  const pickAvatar = document.getElementById("pick-avatar");
  const pickEyebrow = document.getElementById("pick-eyebrow");
  const pickModalTitle = document.getElementById("pick-modal-title");
  const pickModalAddress = document.getElementById("pick-modal-address");
  const pickChangeNote = document.getElementById("pick-change-note");
  const pickForm = document.getElementById("pick-form");
  const pickDateInput = document.getElementById("pick-date");
  const pickNoteInput = document.getElementById("pick-note");
  const pickError = document.getElementById("pick-error");
  const pickSubmitBtn = document.getElementById("pick-submit-btn");
  const pickSuccessText = document.getElementById("pick-success-text");

  let pendingPickLocation = null;

  function openPickModal(loc) {
    if (!pickOverlay || !loc || pickedLocationId === loc.id) return;
    pendingPickLocation = loc;

    pickAvatar.textContent = ANIMAL_EMOJI[loc.animal];
    pickModalTitle.textContent = loc.name;
    pickModalAddress.textContent = `${loc.region} · ${loc.address}`;
    pickDateInput.value = "";
    pickNoteInput.value = "";
    pickError.textContent = "";
    pickSubmitBtn.disabled = false;
    pickSubmitBtn.querySelector("span").textContent = "Send My Choice";

    const prevLoc = pickedLocationId ? locationById.get(pickedLocationId) : null;
    if (prevLoc) {
      pickEyebrow.textContent = "Change your choice";
      pickChangeNote.textContent = `Changing your previous pick (${prevLoc.name}) to this location.`;
      pickChangeNote.hidden = false;
    } else {
      pickEyebrow.textContent = "Confirm your choice";
      pickChangeNote.hidden = true;
    }

    pickFormView.hidden = false;
    pickSuccessView.hidden = true;
    pickOverlay.classList.add("is-visible");
    pickOverlay.setAttribute("aria-hidden", "false");
    pickDateInput.focus();
  }

  function closePickModal() {
    if (!pickOverlay) return;
    pickOverlay.classList.remove("is-visible");
    pickOverlay.setAttribute("aria-hidden", "true");
    pendingPickLocation = null;
  }

  // Delegate popup "Pick This Place" clicks cleanly across re-rendered popups
  map.getContainer().addEventListener("click", (e) => {
    const btn = e.target.closest(".popup-pick-btn");
    if (!btn || btn.disabled) return;
    const loc = locationById.get(btn.dataset.pickId);
    if (loc) openPickModal(loc);
  });

  if (pickCloseBtn) pickCloseBtn.addEventListener("click", closePickModal);
  if (pickCancelBtn) pickCancelBtn.addEventListener("click", closePickModal);
  if (pickDoneBtn) pickDoneBtn.addEventListener("click", closePickModal);
  if (pickOverlay) {
    pickOverlay.addEventListener("click", (e) => {
      if (e.target === pickOverlay) closePickModal();
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && pickOverlay && pickOverlay.classList.contains("is-visible")) {
      closePickModal();
    }
  });

  if (pickForm) {
    pickForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!pendingPickLocation) return;

      const accessKey = notifyConfig && notifyConfig.web3formsKey ? notifyConfig.web3formsKey.trim() : "";
      if (!accessKey) {
        pickError.textContent =
          "Email notifications aren't configured yet — add your Web3Forms key to notify.private.json and re-run set-password.mjs.";
        return;
      }

      const loc = pendingPickLocation;
      const prevLoc = pickedLocationId ? locationById.get(pickedLocationId) : null;
      const animalLabel = loc.animal === "alpaca" ? "Alpaca" : "Donkey";
      const preferredDate = pickDateInput.value.trim();
      const note = pickNoteInput.value.trim();

      pickSubmitBtn.disabled = true;
      pickSubmitBtn.querySelector("span").textContent = "Sending...";
      pickError.textContent = "";

      const payload = {
        access_key: accessKey,
        subject: prevLoc
          ? `🎄 Updated Hike Choice: ${loc.name} (${animalLabel})`
          : `🎄 Hike Choice: ${loc.name} (${animalLabel})`,
        from_name: "Eselwanderung / Alpakatrekking Map",
        location: loc.name,
        animal: animalLabel,
        region: loc.region,
        address: loc.address,
        website: loc.websiteUrl || "None",
        google_maps: loc.mapsUrl,
        preferred_date: preferredDate || "Not specified",
        note: note || "No note added"
      };

      if (prevLoc) {
        payload.changed_from = prevLoc.name;
      }

      try {
        const res = await fetch(WEB3FORMS_ENDPOINT, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json"
          },
          body: JSON.stringify(payload)
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.success) {
          throw new Error(data.message || "Could not send notification right now.");
        }

        // Update picked location: locks this button, re-enables any previous location's button
        pickedLocationId = loc.id;
        try {
          localStorage.setItem(PICKED_KEY, loc.id);
        } catch (_) {}
        syncPickedVisuals();

        pickSuccessText.textContent = prevLoc
          ? `Vihara has been notified that you switched your choice to ${loc.name}.`
          : `Vihara has been notified that you picked ${loc.name}.`;
        pickFormView.hidden = true;
        pickSuccessView.hidden = false;
        pickDoneBtn.focus();
      } catch (err) {
        pickSubmitBtn.disabled = false;
        pickSubmitBtn.querySelector("span").textContent = "Send My Choice";
        pickError.textContent =
          (err && err.message) || "Couldn't send your choice right now. Please try again.";
      }
    });
  }

  // Filters
  function applyFilter(filter) {
    markerRegistry.forEach(({ location, marker }) => {
      const visible = filter === "all" || location.animal === filter;
      if (visible) {
        if (!markerLayer.hasLayer(marker)) marker.addTo(markerLayer);
      } else {
        marker.closePopup();
        if (markerLayer.hasLayer(marker)) markerLayer.removeLayer(marker);
      }
    });

    document.querySelectorAll(".pill-btn").forEach((btn) => {
      const isMatch = btn.dataset.filter === filter;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-pressed", String(isMatch));
    });
  }

  // City Zoom Controls
  const CITY_VIEWS = {
    Osnabrück: {
      bounds: L.latLngBounds([52.18, 7.90], [52.54, 8.51]),
      center: [52.36, 8.20],
      maxCityZoom: 11
    },
    Hannover: {
      bounds: L.latLngBounds([52.06, 9.54], [52.48, 10.09]),
      center: [52.28, 9.82],
      maxCityZoom: 11
    }
  };

  function fitToRegion(region, animate = true) {
    document.querySelectorAll(".region-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.region === region);
    });

    if (region === "all") {
      map.setView(DEFAULT_CENTER, computedMinZoom, {
        animate,
        duration: 0.45
      });
      return;
    }

    const city = CITY_VIEWS[region];
    if (city) {
      const size = map.getSize();
      const padX = size.x < 600 ? 76 : 88;
      const padY = 110;
      const idealZoom = map.getBoundsZoom(city.bounds, false, L.point(padX, padY));
      const targetZoom = Math.max(
        computedMinZoom,
        Math.min(city.maxCityZoom, Math.floor(idealZoom))
      );
      map.setView(city.center, targetZoom, {
        animate,
        duration: 0.45
      });
    }
  }

  document.querySelectorAll(".pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyFilter(btn.dataset.filter));
  });

  document.querySelectorAll(".region-btn").forEach((btn) => {
    btn.addEventListener("click", () => fitToRegion(btn.dataset.region, true));
  });

  // Bounded Zoom Controls & Edge Indicator
  const btnZoomIn = document.getElementById("btn-zoom-in");
  const btnZoomOut = document.getElementById("btn-zoom-out");
  const btnReset = document.getElementById("btn-reset");
  const zoomMeterFill = document.getElementById("zoom-meter-fill");
  const boundsBadge = document.getElementById("bounds-badge");
  const boundsStatus = document.getElementById("bounds-status");

  function computeEffectiveMaxBounds(minZoom) {
    const size = map.getSize();
    if (!size.x || !size.y) return CORE_MAX_BOUNDS;

    // Ensure maxBounds covers the full viewport at minZoom plus a small finite pan
    // allowance (~12% each side) so the map always fills the frame edge-to-edge.
    const centerPx = map.project(DEFAULT_CENTER, minZoom);
    const halfW = (size.x / 2) * 1.12;
    const halfH = (size.y / 2) * 1.12;

    const sw = map.unproject(L.point(centerPx.x - halfW, centerPx.y + halfH), minZoom);
    const ne = map.unproject(L.point(centerPx.x + halfW, centerPx.y - halfH), minZoom);
    const viewportCoverBounds = L.latLngBounds(sw, ne);

    return L.latLngBounds(
      [
        Math.min(CORE_MAX_BOUNDS.getSouth(), viewportCoverBounds.getSouth()),
        Math.min(CORE_MAX_BOUNDS.getWest(), viewportCoverBounds.getWest())
      ],
      [
        Math.max(CORE_MAX_BOUNDS.getNorth(), viewportCoverBounds.getNorth()),
        Math.max(CORE_MAX_BOUNDS.getEast(), viewportCoverBounds.getEast())
      ]
    );
  }

  function updateMinZoomAndFit(shouldFit = false) {
    const size = map.getSize();
    const padX = Math.min(80, Math.round(size.x * 0.14));
    const padY = Math.min(74, Math.round(size.y * 0.12));

    const fitZoom = map.getBoundsZoom(LOCATIONS_BOUNDS, false, L.point(padX, padY));
    computedMinZoom = Math.max(7, Math.min(10, Math.floor(fitZoom)));
    map.setMinZoom(computedMinZoom);

    effectiveMaxBounds = computeEffectiveMaxBounds(computedMinZoom);
    map.setMaxBounds(effectiveMaxBounds);

    if (shouldFit) {
      map.setView(DEFAULT_CENTER, computedMinZoom, { animate: false });
    } else if (map.getZoom() < computedMinZoom) {
      map.setZoom(computedMinZoom);
    }

    updateZoomUI();
  }

  function updateZoomUI() {
    const z = map.getZoom();
    const minZ = map.getMinZoom();
    const maxZ = map.getMaxZoom();

    btnZoomIn.disabled = z >= maxZ;
    btnZoomOut.disabled = z <= minZ;

    const pct = maxZ > minZ ? ((z - minZ) / (maxZ - minZ)) * 100 : 0;
    zoomMeterFill.style.height = `${Math.max(10, Math.min(100, pct))}%`;
  }

  function updateEdgeIndicator() {
    const view = map.getBounds();
    const nearEdge =
      view.getSouth() <= effectiveMaxBounds.getSouth() + 0.03 ||
      view.getNorth() >= effectiveMaxBounds.getNorth() - 0.03 ||
      view.getWest() <= effectiveMaxBounds.getWest() + 0.05 ||
      view.getEast() >= effectiveMaxBounds.getEast() - 0.05;

    const isFullyZoomedOut = map.getZoom() <= map.getMinZoom();

    if (nearEdge && !isFullyZoomedOut) {
      boundsBadge.classList.add("at-edge");
      boundsStatus.textContent = "Map edge reached";
    } else {
      boundsBadge.classList.remove("at-edge");
      boundsStatus.textContent = "Hannover · Osnabrück";
    }
  }

  btnZoomIn.addEventListener("click", () => map.zoomIn(1));
  btnZoomOut.addEventListener("click", () => map.zoomOut(1));
  btnReset.addEventListener("click", () => fitToRegion("all", true));

  map.on("zoomend zoom", () => {
    updateZoomUI();
    updateEdgeIndicator();
  });
  map.on("move moveend", updateEdgeIndicator);
  window.addEventListener("resize", () => {
    map.invalidateSize();
    updateMinZoomAndFit(false);
  });

  // Ensure Leaflet computes exact viewport dimensions right after reveal
  requestAnimationFrame(() => {
    map.invalidateSize();
    updateMinZoomAndFit(true);
    updateEdgeIndicator();
  });
}

/* ============================================================================
   Bootstrap: Check QR Link or Existing Tab Session
   ============================================================================ */

(async function bootstrap() {
  const urlToken = getAccessTokenFromUrl();
  if (urlToken) {
    const ok = await attemptUnlock(urlToken, { silent: false });
    if (ok) return;
  }

  try {
    const cached = sessionStorage.getItem(SESSION_KEY);
    if (cached) {
      const bundle = normalizeDecryptedPayload(JSON.parse(cached));
      if (bundle.locations.length > 0) {
        revealMap(bundle);
        return;
      }
    }
  } catch (_) {}

  passwordInput.focus();
})();
