// Serverless Function: /api/generar
// La clave secreta vive solo en las variables de entorno de Vercel (nunca en el frontend).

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

  const secret = process.env.LICENSE_SECRET;
  const apiKey = process.env.FIREBASE_API_KEY;
  const permitidos = (process.env.ALLOWED_EMAILS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (!secret || !apiKey || permitidos.length === 0) {
    return responder(res, 500, {
      error: "Falta configurar las variables de entorno en Vercel.",
    });
  }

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
  if (!permitidos.includes(email)) {
    return responder(res, 403, {
      error: "Este usuario no tiene permiso para generar licencias.",
    });
  }

  let body = req.body || {};
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch (_) {
      body = {};
    }
  }

  const hwid = String(body.hwid || "").trim().toUpperCase();
  if (!/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(hwid)) {
    return responder(res, 400, {
      error: "El HWID debe tener el formato XXXX-XXXX-XXXX.",
    });
  }

  const tipo = String(body.tipo || "").trim().toUpperCase();
  if (tipo !== "PRUEBA" && tipo !== "INFINITA") {
    return responder(res, 400, { error: "Elegí un tipo de licencia válido." });
  }

  const payload = { hwid, tipo };
  let venceTexto = "NUNCA";

  if (tipo === "PRUEBA") {
    const dias = parseInt(body.dias, 10);
    if (!Number.isInteger(dias) || dias < 1 || dias > 3650) {
      return responder(res, 400, { error: "Los días deben estar entre 1 y 3650." });
    }

    const ahoraAR = new Date(Date.now() - 3 * 3600 * 1000);
    const venceAR = new Date(ahoraAR.getTime() + dias * 86400000);
    payload.vence = venceAR.toISOString().slice(0, -1) + "000";
    venceTexto = formatoFecha(venceAR);
  } else {
    payload.vence = "INFINITA";
  }

  const payloadJson = JSON.stringify(payload);
  const payloadB64 = toBase64Url(payloadJson);

  const firma = crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("hex")
    .slice(0, 16)
    .toUpperCase();

  console.log(
    JSON.stringify({ evento: "licencia", email, hwid, tipo, vence: venceTexto })
  );

  return responder(res, 200, {
    licencia: `${payloadB64}.${firma}`,
    tipo,
    vence: venceTexto,
  });
};
