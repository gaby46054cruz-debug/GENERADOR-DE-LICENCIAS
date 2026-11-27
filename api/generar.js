// Vercel Serverless Function: /api/generar
// Genera licencias con la MISMA fórmula que generar_licencia.py.
// La clave secreta vive solo en las variables de entorno de Vercel.
//
// Variables de entorno necesarias:
//   LICENSE_SECRET    -> el valor de SECRET_MASTER_KEY (texto exacto)
//   FIREBASE_API_KEY  -> el apiKey de la config web de Firebase
//   ALLOWED_EMAILS    -> correos autorizados, separados por coma

const crypto = require("crypto");

function responder(res, estado, cuerpo) {
  res.setHeader("Cache-Control", "no-store");
  return res.status(estado).json(cuerpo);
}

async function usuarioDelToken(idToken, apiKey) {
  const r = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + apiKey,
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

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return responder(res, 405, { error: "Método no permitido." });
  }

  const secret = process.env.LICENSE_SECRET;
  const apiKey = process.env.FIREBASE_API_KEY;
  const permitidos = (process.env.ALLOWED_EMAILS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (!secret || !apiKey || permitidos.length === 0) {
    return responder(res, 500, { error: "Falta configurar las variables de entorno en Vercel." });
  }

  // 1) Verificar sesión de Firebase
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  if (!m) return responder(res, 401, { error: "Sesión no válida. Volvé a ingresar." });

  let usuario = null;
  try {
    usuario = await usuarioDelToken(m[1], apiKey);
  } catch (e) {
    usuario = null;
  }
  if (!usuario || usuario.disabled) {
    return responder(res, 401, { error: "Sesión no válida o usuario deshabilitado." });
  }
  const email = (usuario.email || "").toLowerCase();
  if (!permitidos.includes(email)) {
    return responder(res, 403, { error: "Este usuario no tiene permiso para generar licencias." });
  }

  // 2) Validar datos
  let body = req.body || {};
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }

  const hwid = String(body.hwid || "").trim().toUpperCase();
  if (!/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(hwid)) {
    return responder(res, 400, { error: "El HWID debe tener el formato XXXX-XXXX-XXXX." });
  }

  const tipo = String(body.tipo || "").trim().toUpperCase();
  if (tipo !== "PRUEBA" && tipo !== "INFINITA") {
    return responder(res, 400, { error: "Elegí un tipo de licencia válido." });
  }

  // 3) Armar el payload (mismo orden de claves que en Python: hwid, tipo, vence)
  const payload = { hwid, tipo };
  let venceTexto = "NUNCA";

  if (tipo === "PRUEBA") {
    const dias = parseInt(body.dias, 10);
    if (!Number.isInteger(dias) || dias < 1 || dias > 3650) {
      return responder(res, 400, { error: "Los días deben estar entre 1 y 3650." });
    }
    // Hora de Argentina (UTC-3), igual que datetime.now() en la PC del generador
    const ahoraAR = new Date(Date.now() - 3 * 3600 * 1000);
    const venceAR = new Date(ahoraAR.getTime() + dias * 86400000);
    // Formato isoformat de Python con microsegundos: 2026-12-12T14:03:22.123000
    payload.vence = venceAR.toISOString().slice(0, -1) + "000";
    venceTexto = formatoFecha(venceAR);
  } else {
    payload.vence = "INFINITA";
  }

  // 4) Codificar y firmar (igual que crear_clave)
  const payloadJson = JSON.stringify(payload); // compacto, sin espacios
  const payloadB64 = Buffer.from(payloadJson, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_"); // urlsafe, conserva el relleno "="

  const firma = crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("hex")
    .slice(0, 16)
    .toUpperCase();

  // Queda en los logs de Vercel: quién generó qué
  console.log(JSON.stringify({ evento: "licencia", email, hwid, tipo, vence: venceTexto }));

  return responder(res, 200, {
    licencia: payloadB64 + "." + firma,
    tipo,
    vence: venceTexto,
  });
};
