// Función serverless para generar licencias compatible con licencia.py y generar_licencia.py
const crypto = require("crypto");

function responder(res, estado, cuerpo) {
  res.setHeader("Cache-Control", "no-store");
  return res.status(estado).json(cuerpo);
}

async function usuarioDelToken(idToken, apiKey) {
  const r = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(apiKey),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken }),
    }
  );
  if (!r.ok) return null;
  const data = await r.json();
  return (data.users && data.users[0]) || null;
}

function formatoFecha(d) {
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  return dd + "/" + mm + "/" + d.getUTCFullYear();
}

function toBase64Url(str) {
  return Buffer.from(str, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return responder(res, 405, { error: "Método no permitido." });
  }

  const secret =
    process.env.LICENSE_SECRET || "GC_POS_UNIVERSAL_2026_TUCUMAN_SECRET_KEY_#9981";
  const apiKey =
    process.env.FIREBASE_API_KEY || "AIzaSyDih3egk9LegaaiY3hAZvYYA7Omvbx05qk";
  const permitidos = (process.env.ALLOWED_EMAILS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  // 1) Verificar sesión de Firebase Authentication
  const authHeader = req.headers.authorization || req.headers.Authorization || "";
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) {
    return responder(res, 401, { error: "Sesión no válida. Volvé a ingresar." });
  }

  let usuario = null;
  try {
    usuario = await usuarioDelToken(match[1].trim(), apiKey);
  } catch (_) {
    usuario = null;
  }

  if (!usuario || usuario.disabled) {
    return responder(res, 401, { error: "Sesión no válida o usuario deshabilitado." });
  }

  const email = (usuario.email || "").toLowerCase();
  if (permitidos.length > 0 && !permitidos.includes(email)) {
    return responder(res, 403, { error: "Este usuario no tiene permiso para generar licencias." });
  }

  // 2) Leer y validar datos enviados
  let body = req.body || {};
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch (_) {
      body = {};
    }
  }

  const cliente = String(body.cliente || "").trim();
  if (cliente.length < 2) {
    return responder(res, 400, { error: "Ingresá el nombre del cliente." });
  }

  const hwid = String(body.hwid || "").trim().toUpperCase();
  if (!/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(hwid)) {
    return responder(res, 400, { error: "El HWID debe tener el formato XXXX-XXXX-XXXX." });
  }

  const tipo = String(body.tipo || "").trim().toUpperCase();
  if (tipo !== "PRUEBA" && tipo !== "INFINITA") {
    return responder(res, 400, { error: "Elegí un tipo de licencia válido." });
  }

  // 3) Construir payload igual que generar_licencia.py (hwid, tipo, vence)
  const payload = { hwid, tipo };
  let venceTexto = "NUNCA";
  let venceMs = null;
  let diasGuardados = null;

  if (tipo === "PRUEBA") {
    const dias = parseInt(body.dias, 10);
    if (!Number.isInteger(dias) || dias < 1 || dias > 3650) {
      return responder(res, 400, { error: "Los días deben estar entre 1 y 3650." });
    }

    const ahoraAR = new Date(Date.now() - 3 * 3600 * 1000);
    const venceAR = new Date(ahoraAR.getTime() + dias * 86400000);
    payload.vence = venceAR.toISOString().slice(0, -1) + "000";
    venceTexto = formatoFecha(venceAR);
    venceMs = Date.now() + dias * 86400000;
    diasGuardados = dias;
  } else {
    payload.vence = "INFINITA";
  }

  // 4) Firmar con HMAC-SHA256 (16 caracteres en mayúsculas)
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = toBase64Url(payloadJson);

  const firma = crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("hex")
    .slice(0, 16)
    .toUpperCase();

  return responder(res, 200, {
    licencia: `${payloadB64}.${firma}`,
    cliente,
    tipo,
    dias: diasGuardados,
    vence: venceTexto,
    venceMs,
  });
};
```[cite: 3]

---

### 2. `index.html`

```html
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>GC · Generador de licencias</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E🔑%3C/text%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@600;700&family=Manrope:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{
  color-scheme: dark;
  --bg:#0f0d0a; --panel:#17140f; --panel2:#1d1912; --line:#3a3122;
  --gold:#d9b45a; --gold-hi:#f4de9f; --gold-lo:#9c7a2e;
  --text:#efe6d2; --muted:#a39878; --ok:#9fd8a4; --err:#f0988a;
  --danger:#ff6b6b; --danger-bg:rgba(255,82,82,.12); --danger-line:rgba(255,82,82,.45);
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{
  background:
    radial-gradient(900px 480px at 50% -10%, rgba(217,180,90,.16), transparent 70%),
    radial-gradient(600px 400px at 90% 110%, rgba(217,180,90,.07), transparent 70%),
    var(--bg);
  color:var(--text);
  font-family:"Manrope",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  font-size:16px; line-height:1.5;
  padding:env(safe-area-inset-top,0) 0 env(safe-area-inset-bottom,0);
}
.wrap{max-width:560px;margin:0 auto;padding:40px 20px 56px}
.hidden{display:none !important}

/* Marca */
.brand{text-align:center;margin-bottom:28px}
.gc{
  font-family:"Cormorant Garamond",Georgia,serif;
  font-weight:700; font-size:clamp(76px,22vw,112px); line-height:.9;
  letter-spacing:.06em; margin:0; padding-left:.06em;
  background:linear-gradient(180deg,var(--gold-hi) 0%,var(--gold) 45%,var(--gold-lo) 100%);
  -webkit-background-clip:text; background-clip:text;
  -webkit-text-fill-color:transparent; color:var(--gold);
  filter:drop-shadow(0 6px 24px rgba(217,180,90,.25));
}
.rule{display:flex;align-items:center;gap:12px;justify-content:center;margin:14px auto 10px;max-width:260px}
.rule i{flex:1;height:1px;background:linear-gradient(90deg,transparent,var(--gold-lo))}
.rule i:last-child{transform:scaleX(-1)}
.rule b{width:7px;height:7px;transform:rotate(45deg);background:var(--gold)}
.sub{margin:0;color:var(--muted);font-size:15px;letter-spacing:.02em}

/* Tarjeta */
.card{
  background:linear-gradient(180deg,var(--panel2),var(--panel));
  border:1px solid var(--line); border-radius:18px; padding:26px 22px;
  box-shadow:0 30px 60px -30px rgba(0,0,0,.8), inset 0 1px 0 rgba(244,222,159,.06);
}
label,.lab{display:block;font-size:14px;font-weight:600;color:var(--text);margin:0 0 8px}
.field{margin-bottom:20px}
input[type=text],input[type=email],input[type=password],input[type=number]{
  width:100%; background:#0c0a07; color:var(--text);
  border:1px solid var(--line); border-radius:12px; padding:14px 16px;
  font:inherit; outline:none; transition:border-color .15s, box-shadow .15s;
}
input::placeholder{color:#6f6650}
input:focus-visible{border-color:var(--gold);box-shadow:0 0 0 3px rgba(217,180,90,.2)}
.mono{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;letter-spacing:.08em}
.hint{margin:7px 0 0;font-size:13px;color:var(--muted)}

/* Selector de tipo */
.seg{display:grid;grid-template-columns:1fr 1fr;gap:6px;background:#0c0a07;border:1px solid var(--line);border-radius:14px;padding:5px}
.seg input{position:absolute;opacity:0;pointer-events:none}
.seg label{margin:0;text-align:center;padding:12px 8px;border-radius:10px;cursor:pointer;color:var(--muted);font-weight:600;transition:background .15s,color .15s}
.seg input:checked + label{background:linear-gradient(180deg,var(--gold-hi),var(--gold));color:#1b1407}
.seg input:focus-visible + label{outline:2px solid var(--gold-hi);outline-offset:2px}

.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.chip{background:transparent;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer;transition:all .15s}
.chip:hover{color:var(--gold-hi);border-color:var(--gold-lo)}
.chip:focus-visible{outline:2px solid var(--gold);outline-offset:2px}

/* Botones */
.btn{
  width:100%; border:0; border-radius:12px; padding:15px 18px; cursor:pointer;
  font:inherit; font-weight:700; font-size:16px; color:#1b1407;
  background:linear-gradient(180deg,var(--gold-hi),var(--gold) 55%,#bf9640);
  box-shadow:0 10px 24px -10px rgba(217,180,90,.55);
  transition:transform .12s, filter .15s;
}
.btn:hover{filter:brightness(1.06)}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.6;cursor:wait}
.btn:focus-visible{outline:2px solid var(--gold-hi);outline-offset:3px}
.btn.ghost{background:transparent;color:var(--gold-hi);border:1px solid var(--gold-lo);box-shadow:none}

/* Resultado */
.result{margin-top:22px;border-top:1px solid var(--line);padding-top:22px;animation:rise .35s ease}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.meta{display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:13px;color:var(--muted);margin-bottom:10px}
.meta strong{color:var(--gold-hi);font-weight:600}
.key{
  background:#0c0a07;border:1px dashed var(--gold-lo);border-radius:12px;
  padding:14px 16px;font-size:13px;color:var(--gold-hi);
  word-break:break-all;user-select:all;max-height:170px;overflow:auto;margin-bottom:12px;
}

/* Mensajes */
.msg{margin:14px 0 0;font-size:14px;min-height:1.2em}
.msg.err{color:var(--err)} .msg.ok{color:var(--ok)}

/* Barra de sesión */
.bar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px;font-size:13px;color:var(--muted)}
.bar span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar button{background:none;border:0;color:var(--gold);font:inherit;font-size:13px;font-weight:600;cursor:pointer;padding:6px 2px}
.bar button:hover{color:var(--gold-hi)}
.bar button:focus-visible{outline:2px solid var(--gold);outline-offset:2px;border-radius:4px}

/* Aviso vencimientos */
.aviso-venc{
  background:var(--danger-bg);
  border:1px solid var(--danger-line);
  color:#ffd6d6;
  border-radius:14px;
  padding:12px 15px;
  margin-bottom:18px;
  font-size:13.5px;
  display:flex;
  align-items:flex-start;
  gap:10px;
}
.aviso-venc strong{color:var(--danger)}

/* Historial */
.hist-wrap{margin-top:22px}
.hist-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
.hist-title{margin:0;font-size:16px;font-weight:700;color:var(--gold-hi)}
.hist-count{font-size:12px;color:var(--muted)}
.group-block{margin-bottom:20px}
.group-block:last-child{margin-bottom:0}
.group-email{
  font-size:12.5px;font-weight:700;color:var(--gold);
  background:#0c0a07;border:1px solid var(--line);border-radius:10px;
  padding:8px 12px;margin-bottom:10px;
  display:flex;justify-content:space-between;align-items:center;gap:8px;
}
.reg-list{display:flex;flex-direction:column;gap:10px}
.reg-item{background:#0c0a07;border:1px solid var(--line);border-radius:13px;padding:13px 14px}
.reg-item.vencida{
  border-color:var(--danger-line);
  background:linear-gradient(180deg, rgba(255,82,82,.09), #0c0a07);
}
.reg-top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px}
.reg-cliente{font-weight:700;font-size:15px;color:var(--text)}
.badge{
  font-size:11px;font-weight:700;padding:3px 9px;border-radius:999px;
  letter-spacing:.03em;text-transform:uppercase;white-space:nowrap;
}
.badge.inf{background:rgba(217,180,90,.15);color:var(--gold-hi);border:1px solid var(--gold-lo)}
.badge.ok{background:rgba(159,216,164,.14);color:var(--ok);border:1px solid rgba(159,216,164,.35)}
.badge.red{background:var(--danger-bg);color:var(--danger);border:1px solid var(--danger-line)}
.reg-grid{display:grid;grid-template-columns:1fr 1fr;gap:4px 12px;font-size:12.5px;color:var(--muted)}
.reg-grid span strong{color:var(--text);font-weight:600}
.reg-grid .txt-red{color:var(--danger);font-weight:700}
.reg-actions{
  margin-top:9px;padding-top:8px;border-top:1px solid rgba(58,49,34,.55);
  display:flex;justify-content:space-between;align-items:center;gap:8px;
}
.reg-hwid{font-size:12px;color:var(--muted)}
.btn-mini{
  background:transparent;color:var(--gold-hi);border:1px solid var(--gold-lo);
  border-radius:8px;padding:4px 10px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;
}
.btn-mini:hover{border-color:var(--gold);background:rgba(217,180,90,.08)}
.empty-hist{font-size:13.5px;color:var(--muted);text-align:center;padding:16px 8px;margin:0}

@media (prefers-reduced-motion:reduce){*{animation:none !important;transition:none !important}}
</style>
</head>
<body>
<div class="wrap">

  <header class="brand">
    <h1 class="gc">GC</h1>
    <div class="rule"><i></i><b></b><i></i></div>
    <p class="sub">Generador de licencias</p>
  </header>

  <!-- INGRESO -->
  <main id="vistaLogin" class="card hidden">
    <div class="field">
      <label for="email">Correo</label>
      <input id="email" type="email" autocomplete="username" placeholder="tu@correo.com">
    </div>
    <div class="field">
      <label for="clave">Contraseña</label>
      <input id="clave" type="password" autocomplete="current-password" placeholder="••••••••">
    </div>
    <button id="btnIngresar" class="btn" type="button">Ingresar</button>
    <p id="msgLogin" class="msg" role="alert"></p>
  </main>

  <!-- GENERADOR -->
  <main id="vistaApp" class="hidden">
    <div class="bar">
      <span id="quien"></span>
      <button id="btnSalir" type="button">Cerrar sesión</button>
    </div>

    <div id="avisoVencimientos" class="aviso-venc hidden" role="status">
      <span>⚠️</span>
      <div id="textoAvisoVenc"></div>
    </div>

    <section class="card">
      <div class="field">
        <label for="cliente">Nombre del cliente</label>
        <input id="cliente" type="text" autocomplete="off" placeholder="Ej. Juan Pérez / Comercio Centro" maxlength="80">
      </div>

      <div class="field">
        <label for="hwid">HWID de la computadora</label>
        <input id="hwid" class="mono" type="text" inputmode="text" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX-XXXX" maxlength="14">
        <p class="hint">Es el código que muestra el programa del cliente al iniciar.</p>
      </div>

      <div class="field">
        <span class="lab" id="labTipo">Tipo de licencia</span>
        <div class="seg" role="radiogroup" aria-labelledby="labTipo">
          <input type="radio" name="tipo" id="tPrueba" value="PRUEBA" checked>
          <label for="tPrueba">Prueba</label>
          <input type="radio" name="tipo" id="tInfinita" value="INFINITA">
          <label for="tInfinita">Infinita</label>
        </div>
      </div>

      <div class="field" id="campoDias">
        <label for="dias">Días de prueba</label>
        <input id="dias" type="number" min="1" max="3650" step="1" value="15" inputmode="numeric">
        <div class="chips" id="chips">
          <button class="chip" type="button" data-d="7">7 días</button>
          <button class="chip" type="button" data-d="15">15 días</button>
          <button class="chip" type="button" data-d="30">30 días</button>
          <button class="chip" type="button" data-d="90">90 días</button>
          <button class="chip" type="button" data-d="365">1 año</button>
        </div>
      </div>

      <button id="btnGenerar" class="btn" type="button">Generar licencia</button>
      <p id="msgApp" class="msg" role="alert"></p>

      <div id="resultado" class="result hidden">
        <div class="meta">
          <span id="metaCliente"></span>
          <span id="metaTipo"></span>
          <span id="metaVence"></span>
        </div>
        <div id="licencia" class="key mono"></div>
        <button id="btnCopiar" class="btn ghost" type="button">Copiar licencia</button>
      </div>
    </section>

    <!-- REGISTRO DE ACTIVACIONES -->
    <section class="card hist-wrap">
      <div class="hist-head">
        <h2 class="hist-title">Activaciones registradas</h2>
        <span id="histCount" class="hist-count"></span>
      </div>
      <div id="listaRegistros">
        <p class="empty-hist">Cargando registros…</p>
      </div>
    </section>
  </main>

</div>

<script type="module">
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-app.js";
import {
  getAuth, signInWithEmailAndPassword, onAuthStateChanged, signOut
} from "https://www.gstatic.com/firebasejs/13.4.0/firebase-auth.js";
import {
  getFirestore, collection, addDoc, query, where, onSnapshot
} from "https://www.gstatic.com/firebasejs/13.4.0/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyDih3egk9LegaaiY3hAZvYYA7Omvbx05qk",
  authDomain: "camaras-1d9c8.firebaseapp.com",
  projectId: "camaras-1d9c8",
  storageBucket: "camaras-1d9c8.firebasestorage.app",
  messagingSenderId: "554283714612",
  appId: "1:554283714612:web:f859958da551f5a4cae261"
};

const MASTER_ADMIN_EMAIL = "gaby46054cruz@gmail.com";
const SECRET_MASTER_KEY = "GC_POS_UNIVERSAL_2026_TUCUMAN_SECRET_KEY_#9981";

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);
const $ = (id) => document.getElementById(id);

const vistaLogin = $("vistaLogin"), vistaApp = $("vistaApp");
let unsubRegistros = null;

function esCorreoMaster(email) {
  return String(email || "").trim().toLowerCase() === MASTER_ADMIN_EMAIL;
}

onAuthStateChanged(auth, (user) => {
  if (unsubRegistros) {
    unsubRegistros();
    unsubRegistros = null;
  }

  if (user) {
    $("quien").textContent = user.email;
    vistaLogin.classList.add("hidden");
    vistaApp.classList.remove("hidden");
    suscribirRegistros(user);
  } else {
    vistaApp.classList.add("hidden");
    vistaLogin.classList.remove("hidden");
    $("resultado").classList.add("hidden");
    $("avisoVencimientos").classList.add("hidden");
  }
});

function mensaje(el, texto, tipo) {
  el.textContent = texto || "";
  el.className = "msg" + (tipo ? " " + tipo : "");
}

function errorAuth(code) {
  switch (code) {
    case "auth/invalid-credential":
    case "auth/wrong-password":
    case "auth/user-not-found": return "Correo o contraseña incorrectos.";
    case "auth/user-disabled": return "Este usuario está deshabilitado.";
    case "auth/too-many-requests": return "Demasiados intentos. Esperá unos minutos e intentá de nuevo.";
    case "auth/invalid-email": return "El correo no tiene un formato válido.";
    case "auth/network-request-failed": return "No hay conexión. Revisá tu internet.";
    default: return "No se pudo ingresar. Intentá de nuevo.";
  }
}

async function ingresar() {
  const email = $("email").value.trim();
  const clave = $("clave").value;
  if (!email || !clave) { mensaje($("msgLogin"), "Completá el correo y la contraseña.", "err"); return; }
  $("btnIngresar").disabled = true;
  mensaje($("msgLogin"), "");
  try {
    await signInWithEmailAndPassword(auth, email, clave);
    $("clave").value = "";
  } catch (e) {
    mensaje($("msgLogin"), errorAuth(e.code), "err");
  } finally {
    $("btnIngresar").disabled = false;
  }
}
$("btnIngresar").addEventListener("click", ingresar);
$("clave").addEventListener("keydown", (e) => { if (e.key === "Enter") ingresar(); });
$("email").addEventListener("keydown", (e) => { if (e.key === "Enter") $("clave").focus(); });
$("btnSalir").addEventListener("click", () => signOut(auth));

const hwid = $("hwid");
hwid.addEventListener("input", () => {
  const hex = hwid.value.toUpperCase().replace(/[^0-9A-F]/g, "").slice(0, 12);
  hwid.value = hex.match(/.{1,4}/g)?.join("-") || "";
});

function actualizarTipo() {
  const prueba = document.querySelector('input[name="tipo"]:checked').value === "PRUEBA";
  $("campoDias").classList.toggle("hidden", !prueba);
}
document.querySelectorAll('input[name="tipo"]').forEach((r) => r.addEventListener("change", actualizarTipo));
$("chips").addEventListener("click", (e) => {
  const b = e.target.closest(".chip");
  if (b) $("dias").value = b.dataset.d;
});

function utf8ToBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_");
}

function formatoFechaUTC(d) {
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  return `${dd}/${mm}/${d.getUTCFullYear()}`;
}

async function construirLicencia(clienteVal, hwidVal, tipoVal, diasVal) {
  const payload = { hwid: hwidVal, tipo: tipoVal };
  let venceTexto = "NUNCA";
  let venceMs = null;
  let diasGuardados = null;

  if (tipoVal === "PRUEBA") {
    const ahoraAR = new Date(Date.now() - 3 * 3600 * 1000);
    const venceAR = new Date(ahoraAR.getTime() + diasVal * 86400000);
    payload.vence = venceAR.toISOString().slice(0, -1) + "000";
    venceTexto = formatoFechaUTC(venceAR);
    venceMs = Date.now() + diasVal * 86400000;
    diasGuardados = diasVal;
  } else {
    payload.vence = "INFINITA";
  }

  const payloadJson = JSON.stringify(payload);
  const payloadB64 = utf8ToBase64Url(payloadJson);

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(SECRET_MASTER_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, enc.encode(payloadB64));
  const firma = Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 16)
    .toUpperCase();

  return {
    licencia: `${payloadB64}.${firma}`,
    cliente: clienteVal,
    tipo: tipoVal,
    dias: diasGuardados,
    vence: venceTexto,
    venceMs,
  };
}

$("btnGenerar").addEventListener("click", async () => {
  const msg = $("msgApp");
  const cliente = $("cliente").value.trim();
  const tipo = document.querySelector('input[name="tipo"]:checked').value;
  const dias = parseInt($("dias").value, 10);
  const hwidLimpio = hwid.value.trim().toUpperCase();

  if (cliente.length < 2) {
    mensaje(msg, "Ingresá el nombre del cliente.", "err");
    $("cliente").focus();
    return;
  }
  if (!/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(hwidLimpio)) {
    mensaje(msg, "Ingresá el HWID completo (12 caracteres, formato XXXX-XXXX-XXXX).", "err");
    return;
  }
  if (tipo === "PRUEBA" && !(dias >= 1 && dias <= 3650)) {
    mensaje(msg, "Los días deben estar entre 1 y 3650.", "err");
    return;
  }

  const btn = $("btnGenerar");
  btn.disabled = true;
  btn.textContent = "Generando…";
  mensaje(msg, "");
  $("resultado").classList.add("hidden");

  try {
    const user = auth.currentUser;
    if (!user) {
      throw new Error("Iniciá sesión para generar una licencia.");
    }

    const data = await construirLicencia(cliente, hwidLimpio, tipo, dias);

    const ahora = new Date();
    const fechaEmision =
      String(ahora.getDate()).padStart(2, "0") + "/" +
      String(ahora.getMonth() + 1).padStart(2, "0") + "/" +
      ahora.getFullYear() + " " +
      String(ahora.getHours()).padStart(2, "0") + ":" +
      String(ahora.getMinutes()).padStart(2, "0");

    try {
      await addDoc(collection(db, "licencias_gc"), {
        cliente,
        hwid: hwidLimpio,
        tipo: data.tipo,
        dias: data.tipo === "PRUEBA" ? dias : null,
        vence: data.vence,
        venceMs: data.venceMs,
        licencia: data.licencia,
        creadoPor: (user.email || "").toLowerCase(),
        creadoUid: user.uid,
        fechaEmision,
        creadoEnMs: Date.now()
      });
    } catch (fsErr) {
      console.error("Firestore no guardó el registro:", fsErr);
      mensaje(msg, "Licencia generada. Revisá las reglas de Firestore si no aparece en el historial.", "err");
    }

    $("metaCliente").innerHTML = "Cliente: <strong>" + escaparHtml(cliente) + "</strong>";
    $("metaTipo").innerHTML = "Tipo: <strong>" + (data.tipo === "PRUEBA" ? "Prueba (" + dias + " días)" : "Permanente") + "</strong>";
    $("metaVence").innerHTML = "Vence: <strong>" + (data.vence === "NUNCA" ? "nunca" : data.vence) + "</strong>";
    $("licencia").textContent = data.licencia;
    $("btnCopiar").textContent = "Copiar licencia";
    $("resultado").classList.remove("hidden");
    $("resultado").scrollIntoView({ behavior: "smooth", block: "nearest" });
    $("cliente").value = "";
  } catch (e) {
    mensaje(msg, (e && e.message) ? e.message : "No se pudo generar la licencia.", "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Generar licencia";
  }
});

async function copiarTexto(texto, btnEl, textoOriginal) {
  try {
    await navigator.clipboard.writeText(texto);
  } catch (_) {
    const t = document.createElement("textarea");
    t.value = texto;
    document.body.appendChild(t);
    t.select();
    document.execCommand("copy");
    document.body.removeChild(t);
  }
  btnEl.textContent = "Copiada ✓";
  setTimeout(() => { btnEl.textContent = textoOriginal; }, 2000);
}

$("btnCopiar").addEventListener("click", () => {
  copiarTexto($("licencia").textContent, $("btnCopiar"), "Copiar licencia");
});

function escaparHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function evaluarEstado(reg) {
  if (reg.tipo !== "PRUEBA" || !reg.venceMs) {
    return { clase: "inf", texto: "Permanente", alerta: false };
  }
  const ahora = Date.now();
  const diffMs = reg.venceMs - ahora;
  const diasRestantes = Math.ceil(diffMs / 86400000);

  if (diffMs <= 0) {
    return { clase: "red", texto: "Vencida", alerta: true };
  }
  if (diasRestantes <= 3) {
    return {
      clase: "red",
      texto: diasRestantes === 1 ? "Vence mañana" : "Vence en " + diasRestantes + " días",
      alerta: true
    };
  }
  return { clase: "ok", texto: "Activa (" + diasRestantes + "d)", alerta: false };
}

function renderTarjetaRegistro(reg) {
  const est = evaluarEstado(reg);
  const diasTexto = reg.tipo === "PRUEBA" ? (reg.dias + " días") : "Ilimitado";
  const venceTexto = reg.tipo === "PRUEBA" ? escaparHtml(reg.vence) : "Nunca";

  return `
    <article class="reg-item ${est.alerta ? "vencida" : ""}">
      <div class="reg-top">
        <span class="reg-cliente">${escaparHtml(reg.cliente || "Sin nombre")}</span>
        <span class="badge ${est.clase}">${est.texto}</span>
      </div>
      <div class="reg-grid">
        <span>Fecha: <strong>${escaparHtml(reg.fechaEmision || "-")}</strong></span>
        <span>Duración: <strong>${diasTexto}</strong></span>
        <span>Tipo: <strong>${reg.tipo === "PRUEBA" ? "Prueba" : "Permanente"}</strong></span>
        <span>Vence: <strong class="${est.alerta ? "txt-red" : ""}">${venceTexto}</strong></span>
      </div>
      <div class="reg-actions">
        <span class="reg-hwid mono">HWID: ${escaparHtml(reg.hwid)}</span>
        <button class="btn-mini" type="button" data-lic="${escaparHtml(reg.licencia)}">Copiar clave</button>
      </div>
    </article>
  `;
}

function suscribirRegistros(user) {
  const esMaster = esCorreoMaster(user.email);
  const colRef = collection(db, "licencias_gc");

  const q = esMaster
    ? colRef
    : query(colRef, where("creadoUid", "==", user.uid));

  unsubRegistros = onSnapshot(q, (snap) => {
    const registros = [];
    snap.forEach((doc) => registros.push({ id: doc.id, ...doc.data() }));
    registros.sort((a, b) => (b.creadoEnMs || 0) - (a.creadoEnMs || 0));

    $("histCount").textContent = registros.length + (registros.length === 1 ? " registro" : " registros");

    const vencidas = registros.filter((r) => r.tipo === "PRUEBA" && r.venceMs && r.venceMs <= Date.now());
    const porVencer = registros.filter((r) => {
      if (r.tipo !== "PRUEBA" || !r.venceMs) return false;
      const diff = r.venceMs - Date.now();
      return diff > 0 && diff <= 3 * 86400000;
    });

    if (vencidas.length > 0 || porVencer.length > 0) {
      const partes = [];
      if (vencidas.length > 0) {
        partes.push(`<strong>${vencidas.length} ${vencidas.length === 1 ? "licencia vencida" : "licencias vencidas"}</strong>`);
      }
      if (porVencer.length > 0) {
        partes.push(`<strong>${porVencer.length} por vencer pronto</strong>`);
      }
      $("textoAvisoVenc").innerHTML = "Atención: tenés " + partes.join(" y ") + " en el registro.";
      $("avisoVencimientos").classList.remove("hidden");
    } else {
      $("avisoVencimientos").classList.add("hidden");
    }

    const contenedor = $("listaRegistros");
    if (registros.length === 0) {
      contenedor.innerHTML = `<p class="empty-hist">Todavía no hay licencias registradas.</p>`;
      return;
    }

    if (esMaster) {
      const grupos = new Map();
      for (const reg of registros) {
        const correo = reg.creadoPor || "desconocido";
        if (!grupos.has(correo)) grupos.set(correo, []);
        grupos.get(correo).push(reg);
      }

      let html = "";
      grupos.forEach((items, correo) => {
        html += `
          <div class="group-block">
            <div class="group-email">
              <span>${escaparHtml(correo)}</span>
              <span>${items.length}</span>
            </div>
            <div class="reg-list">
              ${items.map(renderTarjetaRegistro).join("")}
            </div>
          </div>
        `;
      });
      contenedor.innerHTML = html;
    } else {
      contenedor.innerHTML = `<div class="reg-list">${registros.map(renderTarjetaRegistro).join("")}</div>`;
    }
  }, (err) => {
    $("listaRegistros").innerHTML = `<p class="empty-hist">No se pudo cargar el historial (${escaparHtml(err.message)}).</p>`;
  });
}

$("listaRegistros").addEventListener("click", (e) => {
  const btn = e.target.closest(".btn-mini");
  if (btn && btn.dataset.lic) {
    copiarTexto(btn.dataset.lic, btn, "Copiar clave");
  }
});
</script>
</body>
</html>
```[cite: 4]

---

### Reglas de Firestore (sin afectar tus otras apps)

En **Firestore Database → Reglas**, poné este bloque dentro de `match /databases/{database}/documents` para proteger `licencias_gc` (solo `gaby46054cruz@gmail.com` lee todos los registros; cada usuario lee solo los suyos) y dejar abiertas las demás colecciones para usuarios autenticados de tus otras apps:

```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /licencias_gc/{docId} {
      allow create: if request.auth != null
                    && request.resource.data.creadoUid == request.auth.uid;
      allow read: if request.auth != null
                  && (resource.data.creadoUid == request.auth.uid
                      || request.auth.token.email == "gaby46054cruz@gmail.com");
      allow update, delete: if false;
    }

    match /{document=**} {
      allow read, write: if request.auth != null;
    }
  }
}
