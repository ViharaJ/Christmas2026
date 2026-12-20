/* ============================================================================
   Eselwanderung oder Alpakatrekking — Encrypted Bounded Regional Map
   Locations are AES-256-GCM encrypted in encrypted-data.js and decrypted only
   via the QR code link (#access=...) or passphrase on the lock screen.
   ============================================================================ */

const ANIMAL_EMOJI = {
  alpaca: "🦙",
  donkey: "🫏"
};

const SESSION_KEY = "esel-alpaka-unlocked-locations-v1";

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

function revealMap(locations) {
  appShell.classList.remove("app-locked");
  appShell.setAttribute("aria-hidden", "false");
  lockScreen.classList.add("is-unlocked");

  initMap(locations);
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
    const locations = await decryptLocations(passphrase);
    try {
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(locations));
    } catch (_) {}
    cleanSecretFromUrl();
    revealMap(locations);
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

function initMap(locations) {
  if (mapInitialized) return;
  mapInitialized = true;

  // Update header filter counts dynamically from decrypted locations
  const alpacaCount = locations.filter((l) => l.animal === "alpaca").length;
  const donkeyCount = locations.filter((l) => l.animal === "donkey").length;
  document.getElementById("count-all").textContent = String(locations.length);
  document.getElementById("count-alpaca").textContent = String(alpacaCount);
  document.getElementById("count-donkey").textContent = String(donkeyCount);

  const MAP_FRAME_BOUNDS = L.latLngBounds(
    [51.82, 7.35], // Southwest corner
    [53.38, 10.75] // Northeast corner
  );

  const HARD_MAX_BOUNDS = L.latLngBounds(
    [51.72, 7.15],
    [53.48, 10.95]
  );

  const MAX_ZOOM = 15;
  let computedMinZoom = 8;

  const map = L.map("map", {
    zoomControl: false,
    attributionControl: true,
    maxBounds: HARD_MAX_BOUNDS,
    maxBoundsViscosity: 1.0,
    worldCopyJump: false,
    zoomSnap: 1,
    zoomDelta: 1,
    minZoom: 8,
    maxZoom: MAX_ZOOM
  });

  // OpenStreetMap tiles restricted strictly to the finite regional map frame
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution:
      '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
    noWrap: true,
    bounds: MAP_FRAME_BOUNDS,
    maxZoom: MAX_ZOOM,
    maxNativeZoom: 19
  }).addTo(map);

  // Inverted deep-plum mask outside MAP_FRAME_BOUNDS
  const worldRing = [
    [-90, -180],
    [-90, 180],
    [90, 180],
    [90, -180]
  ];

  const frameHole = [
    [MAP_FRAME_BOUNDS.getSouth(), MAP_FRAME_BOUNDS.getWest()],
    [MAP_FRAME_BOUNDS.getNorth(), MAP_FRAME_BOUNDS.getWest()],
    [MAP_FRAME_BOUNDS.getNorth(), MAP_FRAME_BOUNDS.getEast()],
    [MAP_FRAME_BOUNDS.getSouth(), MAP_FRAME_BOUNDS.getEast()]
  ];

  L.polygon([worldRing, frameHole], {
    stroke: false,
    fillColor: "#21151d",
    fillOpacity: 0.88,
    interactive: false
  }).addTo(map);

  // Crisp double-line antique-gold frame around the bounded map
  L.rectangle(MAP_FRAME_BOUNDS, {
    color: "#dfc792",
    weight: 1.8,
    opacity: 0.85,
    fill: false,
    interactive: false
  }).addTo(map);

  const innerInset = L.latLngBounds(
    [MAP_FRAME_BOUNDS.getSouth() + 0.016, MAP_FRAME_BOUNDS.getWest() + 0.026],
    [MAP_FRAME_BOUNDS.getNorth() - 0.016, MAP_FRAME_BOUNDS.getEast() - 0.026]
  );

  L.rectangle(innerInset, {
    color: "#dfc792",
    weight: 0.9,
    opacity: 0.45,
    fill: false,
    interactive: false
  }).addTo(map);

  // Subtle engraved gold cardinal labels on the bounded map border
  const centerLat = (MAP_FRAME_BOUNDS.getSouth() + MAP_FRAME_BOUNDS.getNorth()) / 2;
  const centerLng = (MAP_FRAME_BOUNDS.getWest() + MAP_FRAME_BOUNDS.getEast()) / 2;

  [
    { lat: MAP_FRAME_BOUNDS.getNorth(), lng: centerLng, label: "✦ N ✦" },
    { lat: MAP_FRAME_BOUNDS.getSouth(), lng: centerLng, label: "✦ S ✦" },
    { lat: centerLat, lng: MAP_FRAME_BOUNDS.getWest(), label: "W" },
    { lat: centerLat, lng: MAP_FRAME_BOUNDS.getEast(), label: "E" }
  ].forEach((edge) => {
    L.marker([edge.lat, edge.lng], {
      interactive: false,
      keyboard: false,
      icon: L.divIcon({
        className: "frame-label",
        html: `<span>${edge.label}</span>`,
        iconSize: [90, 20],
        iconAnchor: [45, 10]
      })
    }).addTo(map);
  });

  // Apple Emoji Markers & Popups
  const markerLayer = L.layerGroup().addTo(map);
  const markerRegistry = [];

  function createAnimalIcon(animal) {
    const emoji = ANIMAL_EMOJI[animal];
    return L.divIcon({
      className: "animal-marker",
      html: `
        <div class="emoji-pin emoji-pin-${animal}">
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
          <a class="popup-link ${loc.animal}" href="${loc.mapsUrl}" target="_blank" rel="noopener noreferrer">
            <span>Open in Google Maps</span>
            <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <path d="M7.5 5.5h7v7M14.2 5.8 5.5 14.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </a>
        </div>
      </div>
    `;
  }

  locations.forEach((loc) => {
    const marker = L.marker([loc.lat, loc.lng], {
      icon: createAnimalIcon(loc.animal),
      title: loc.name,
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
      bounds: L.latLngBounds([52.16, 7.86], [52.55, 8.54]),
      center: [52.32, 8.13],
      minCityZoom: 10,
      maxCityZoom: 11
    },
    Hannover: {
      bounds: L.latLngBounds([52.04, 9.50], [52.50, 10.12]),
      center: [52.30, 9.81],
      minCityZoom: 10,
      maxCityZoom: 11
    }
  };

  function fitToRegion(region, animate = true) {
    document.querySelectorAll(".region-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.region === region);
    });

    if (region === "all") {
      map.setView(MAP_FRAME_BOUNDS.getCenter(), computedMinZoom, {
        animate,
        duration: 0.45
      });
      return;
    }

    const city = CITY_VIEWS[region];
    if (city) {
      const idealZoom = map.getBoundsZoom(city.bounds, false, L.point(64, 64));
      const targetZoom = Math.max(
        city.minCityZoom,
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

  function updateMinZoomAndFit(shouldFit = false) {
    const fitZoom = map.getBoundsZoom(MAP_FRAME_BOUNDS, false, L.point(32, 32));
    computedMinZoom = Math.max(7, Math.min(9, Math.floor(fitZoom)));
    map.setMinZoom(computedMinZoom);

    if (shouldFit) {
      map.setView(MAP_FRAME_BOUNDS.getCenter(), computedMinZoom, { animate: false });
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
      view.getSouth() <= HARD_MAX_BOUNDS.getSouth() + 0.03 ||
      view.getNorth() >= HARD_MAX_BOUNDS.getNorth() - 0.03 ||
      view.getWest() <= HARD_MAX_BOUNDS.getWest() + 0.05 ||
      view.getEast() >= HARD_MAX_BOUNDS.getEast() - 0.05;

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
      const locations = JSON.parse(cached);
      if (Array.isArray(locations) && locations.length > 0) {
        revealMap(locations);
        return;
      }
    }
  } catch (_) {}

  passwordInput.focus();
})();
