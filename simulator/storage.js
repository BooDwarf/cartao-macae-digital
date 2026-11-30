/**
 * Cartão Macaé Digital — Persistência Local (IndexedDB + localStorage)
 *
 * - IndexedDB ("cartao_macae_simulator_v1"):
 *   - Store "device_keys": persiste CryptoKey ECDSA P-256 (extractable: false) do Passageiro.
 *   - Store "offline_queue": persiste a fila Store-and-Forward do Validador Prodata sem 4G.
 * - localStorage ("macae_sim_state_v1"):
 *   - Sessão de demonstração (JWTs, validador ativo, linhas, moradores criados na sessão,
 *     hotlist em cache, chave pública municipal e anti-passback local offline por card_id).
 */

const DB_NAME = "cartao_macae_simulator_v1";
const DB_VERSION = 1;
const STORE_DEVICE_KEYS = "device_keys";
const STORE_OFFLINE_QUEUE = "offline_queue";
const LOCAL_STORAGE_KEY = "macae_sim_state_v1";

let dbPromise = null;

function openDatabase() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const request = window.indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      if (!db.objectStoreNames.contains(STORE_DEVICE_KEYS)) {
        db.createObjectStore(STORE_DEVICE_KEYS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_OFFLINE_QUEUE)) {
        db.createObjectStore(STORE_OFFLINE_QUEUE, { keyPath: "idempotency_key" });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Erro ao abrir IndexedDB."));
  });
  return dbPromise;
}

function runTx(storeName, mode, operation) {
  return openDatabase().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, mode);
        const store = tx.objectStore(storeName);
        const request = operation(store);

        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      })
  );
}

// ---------------------------------------------------------------------------
// IndexedDB: Chaves Privadas Não-Exportáveis (ECDSA P-256)
// ---------------------------------------------------------------------------

export async function saveDeviceKey(cardId, { privateKey, publicKey, publicKeyPem, cardPublicId }) {
  return runTx(STORE_DEVICE_KEYS, "readwrite", (store) =>
    store.put({
      id: cardId,
      cardPublicId: cardPublicId || null,
      privateKey,
      publicKey,
      publicKeyPem,
      extractable: privateKey.extractable,
      createdAt: new Date().toISOString(),
    })
  );
}

export async function getDeviceKey(cardId) {
  if (!cardId) return null;
  return runTx(STORE_DEVICE_KEYS, "readonly", (store) => store.get(cardId));
}

export async function deleteDeviceKey(cardId) {
  if (!cardId) return;
  return runTx(STORE_DEVICE_KEYS, "readwrite", (store) => store.delete(cardId));
}

export async function clearAllDeviceKeys() {
  return runTx(STORE_DEVICE_KEYS, "readwrite", (store) => store.clear());
}

// ---------------------------------------------------------------------------
// IndexedDB: Fila Store-and-Forward do Validador Prodata
// ---------------------------------------------------------------------------

export async function enqueueOfflineValidation(item) {
  return runTx(STORE_OFFLINE_QUEUE, "readwrite", (store) => store.put(item));
}

export async function getOfflineQueue() {
  const items = await runTx(STORE_OFFLINE_QUEUE, "readonly", (store) => store.getAll());
  return (items || []).sort((a, b) => new Date(a.tapped_at) - new Date(b.tapped_at));
}

export async function removeOfflineQueueItems(idempotencyKeys) {
  if (!idempotencyKeys || idempotencyKeys.length === 0) return;
  const db = await openDatabase();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_OFFLINE_QUEUE, "readwrite");
    const store = tx.objectStore(STORE_OFFLINE_QUEUE);
    for (const key of idempotencyKeys) {
      store.delete(key);
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function clearOfflineQueue() {
  return runTx(STORE_OFFLINE_QUEUE, "readwrite", (store) => store.clear());
}

// ---------------------------------------------------------------------------
// localStorage: Estado da Sessão do Simulador
// ---------------------------------------------------------------------------

export function createDefaultState() {
  return {
    auth: {
      adminToken: null,
      operatorToken: null,
      residentTokens: {},
    },
    busLines: [],
    selectedBusLineCode: "T11",
    validator: null, // { id, device_code, hardware_model, fleet_vehicle_code, api_key, status }
    validatorOnline: true,
    passengerAirplaneMode: false,
    validatorCache: {
      municipalPublicKeyPem: null,
      hotlistCardIds: [],
      hotlistEntries: [],
      lastHotlistSyncAt: null,
      // Anti-passback local offline por card_id (card_public_id + bus_line_code -> timestamp ms)
      localAntipassback: [],
      // Nonces já vistos localmente pelo validador para evitar replay offline
      usedNonces: [],
      // Último lote sincronizado (permite testar reenvio idempotente com 1 clique)
      lastSyncedBatch: [],
      lastSyncSummary: null,
    },
    residents: [],
    selectedResidentId: null,
  };
}

export function loadState() {
  const defaults = createDefaultState();
  try {
    const raw = window.localStorage.getItem(LOCAL_STORAGE_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw);
    return {
      ...defaults,
      ...parsed,
      auth: { ...defaults.auth, ...(parsed.auth || {}) },
      validatorCache: {
        ...defaults.validatorCache,
        ...(parsed.validatorCache || {}),
      },
    };
  } catch {
    return defaults;
  }
}

export function saveState(state) {
  try {
    window.localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(state));
  } catch (err) {
    console.warn("Não foi possível salvar estado no localStorage:", err);
  }
}

export async function resetSimulatorStorage() {
  window.localStorage.removeItem(LOCAL_STORAGE_KEY);
  await clearAllDeviceKeys();
  await clearOfflineQueue();
}
