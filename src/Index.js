// PythonSL DNS IFM - Cloudflare Worker + D1 (100% Binário no /dns-ifm)
//
// Quadro de consulta binária (POST /dns-ifm):
// [0..1]   MAGIC     : 'I','F' (0x49, 0x46)
// [2]      VER_TYPE  : (ver << 4) | type -> type 0x3 = Consulta DNS-IFM
// [3]      FLAGS     : uint8
// [4..7]   SEQ       : uint32 big-endian
// [8..9]   LEN       : uint16 big-endian (payload >= 4)
// [10..11] FREQ_X10  : uint16 big-endian (ex: 985 => 98.5)
// [12..13] REGION    : 2 bytes ASCII (ex: 'B','R')
//
// Quadro de resposta binária (POST /dns-ifm):
// [0..1]   MAGIC           : 'I','F' (0x49, 0x46)
// [2]      VER_TYPE        : 0x14 (versão 1, tipo 0x4 resposta DNS-IFM)
// [3]      STATUS          : 0x00 OK | 0x01 Não encontrada | 0x02 Pacote inválido
// [4..7]   SEQ             : uint32 big-endian
// [8..9]   LEN             : uint16 big-endian
// Quando STATUS == 0x00 (OK):
// [10..11] FREQ_X10        : uint16 big-endian
// [12..15] IPV4            : 4 bytes (0.0.0.0 se usar domínio/HTTPS)
// [16..17] PORT            : uint16 big-endian
// [18]     CODEC_ID        : uint8 (1 = Opus)
// [19]     BITRATE_KBPS    : uint8 (ex: 64)
// [20]     TRANSPORT_FLAGS : uint8 (bit 0 = 0x01 => possui stream_https_url)
// [21]     NAME_LEN        : uint8
// [22..]   STATION_NAME    : NAME_LEN bytes UTF-8
// Se TRANSPORT_FLAGS & 0x01:
//   [+0..+1] URL_LEN         : uint16 big-endian
//   [+2..]   STREAM_HTTPS_URL: URL_LEN bytes UTF-8

const MAGIC_0 = 0x49; // 'I'
const MAGIC_1 = 0x46; // 'F'

const TYPE_DNS_QUERY = 0x03;
const TYPE_DNS_REPLY = 0x04;

const STATUS_OK = 0x00;
const STATUS_NOT_FOUND = 0x01;
const STATUS_BAD_PACKET = 0x02;

const TRANSPORT_FLAG_HTTPS_URL = 0x01;

function formatFreqXX_X(freqX10) {
  const intPart = Math.floor(freqX10 / 10);
  const decPart = freqX10 % 10;
  return `${intPart}.${decPart}`;
}

function parseFreqToX10(input) {
  if (input === undefined || input === null || String(input).trim() === "") {
    return null;
  }
  const num = typeof input === "number" ? input : Number(String(input).trim());
  if (!Number.isFinite(num) || num < 50.0 || num > 300.0) {
    return null;
  }
  const freqX10 = Math.round(num * 10);
  if (freqX10 < 500 || freqX10 > 3000) {
    return null;
  }
  return freqX10;
}

function ipv4ToBytes(host) {
  const parts = String(host || "").trim().split(".");
  if (parts.length !== 4) {
    return [0, 0, 0, 0];
  }
  const bytes = parts.map((p) => Number(p));
  if (bytes.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) {
    return [0, 0, 0, 0];
  }
  return bytes;
}

function buildBinaryReply(seq, status, station = null) {
  const encoder = new TextEncoder();

  if (!station) {
    const out = new Uint8Array(10);
    const view = new DataView(out.buffer);
    out[0] = MAGIC_0;
    out[1] = MAGIC_1;
    out[2] = (1 << 4) | TYPE_DNS_REPLY;
    out[3] = status;
    view.setUint32(4, seq >>> 0, false);
    view.setUint16(8, 0, false);
    return out;
  }

  const nameBytes = encoder.encode(String(station.station_name || "")).slice(0, 64);
  const httpsUrlStr = station.stream_https_url ? String(station.stream_https_url).trim() : "";
  const hasHttpsUrl = httpsUrlStr.startsWith("https://");
  const urlBytes = hasHttpsUrl
    ? encoder.encode(httpsUrlStr).slice(0, 512)
    : new Uint8Array(0);

  const transportFlags = hasHttpsUrl ? TRANSPORT_FLAG_HTTPS_URL : 0x00;

  // FREQ_X10 (2) + IPV4 (4) + PORT (2) + CODEC_ID (1) + BITRATE (1)
  // + TRANSPORT_FLAGS (1) + NAME_LEN (1) + NAME_BYTES (N)
  // + opcionalmente URL_LEN (2) + URL_BYTES (U)
  const payloadLen =
    12 + nameBytes.length + (hasHttpsUrl ? 2 + urlBytes.length : 0);

  const out = new Uint8Array(10 + payloadLen);
  const view = new DataView(out.buffer);

  out[0] = MAGIC_0;
  out[1] = MAGIC_1;
  out[2] = (1 << 4) | TYPE_DNS_REPLY;
  out[3] = status;
  view.setUint32(4, seq >>> 0, false);
  view.setUint16(8, payloadLen, false);

  const ipBytes = ipv4ToBytes(station.stream_host);
  view.setUint16(10, Number(station.freq_x10), false);
  out[12] = ipBytes[0];
  out[13] = ipBytes[1];
  out[14] = ipBytes[2];
  out[15] = ipBytes[3];
  view.setUint16(16, Number(station.stream_port || (hasHttpsUrl ? 443 : 0)), false);
  out[18] = Number(station.codec_id || 1) & 0xff;
  out[19] = Math.min(255, Math.max(8, Number(station.bitrate_kbps || 64)));
  out[20] = transportFlags;
  out[21] = nameBytes.length;

  let offset = 22;
  out.set(nameBytes, offset);
  offset += nameBytes.length;

  if (hasHttpsUrl) {
    view.setUint16(offset, urlBytes.length, false);
    offset += 2;
    out.set(urlBytes, offset);
  }

  return out;
}

function parseBinaryQuery(buffer) {
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 14) {
    return { error: "Quadro menor que 14 bytes" };
  }
  if (bytes[0] !== MAGIC_0 || bytes[1] !== MAGIC_1) {
    return { error: "MAGIC inválido" };
  }

  const msgType = bytes[2] & 0x0f;
  if (msgType !== TYPE_DNS_QUERY) {
    return { error: "Tipo de quadro não é consulta DNS-IFM" };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seq = view.getUint32(4, false);
  const payloadLen = view.getUint16(8, false);
  if (payloadLen < 4 || bytes.length < 10 + payloadLen) {
    return { error: "Payload inválido" };
  }

  const freqX10 = view.getUint16(10, false);
  const decoder = new TextDecoder();
  const region = decoder
    .decode(bytes.slice(12, 14))
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");

  if (freqX10 < 500 || freqX10 > 3000 || region.length < 2) {
    return { error: "Frequência ou região inválida" };
  }

  return { seq, freqX10, region };
}

async function allocateFreeFreqX10(env, region) {
  const { results } = await env.DB.prepare(
    `SELECT freq_x10 FROM ifm_stations WHERE region = ? AND freq_x10 BETWEEN 875 AND 1080`
  )
    .bind(region)
    .all();

  const used = new Set((results || []).map((r) => Number(r.freq_x10)));
  for (let f = 875; f <= 1080; f++) {
    if (!used.has(f)) {
      return f;
    }
  }
  return null;
}

async function handleBinaryDns(request, env) {
  const buf = await request.arrayBuffer();
  const parsed = parseBinaryQuery(buf);

  if (parsed.error) {
    const errPacket = buildBinaryReply(0, STATUS_BAD_PACKET, null);
    return new Response(errPacket, {
      status: 400,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-IFM-Provider": "PythonSL-DNS-IFM",
        "X-IFM-Error": parsed.error,
      },
    });
  }

  const station = await env.DB.prepare(
    `SELECT region, freq_x10, freq_xx_x, station_name, stream_host, stream_port, stream_https_url, codec_id, bitrate_kbps
     FROM ifm_stations
     WHERE region = ? AND freq_x10 = ? AND active = 1
     LIMIT 1`
  )
    .bind(parsed.region, parsed.freqX10)
    .first();

  if (!station) {
    const notFoundPacket = buildBinaryReply(parsed.seq, STATUS_NOT_FOUND, null);
    return new Response(notFoundPacket, {
      status: 404,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-IFM-Provider": "PythonSL-DNS-IFM",
      },
    });
  }

  const okPacket = buildBinaryReply(parsed.seq, STATUS_OK, station);
  return new Response(okPacket, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "X-IFM-Provider": "PythonSL-DNS-IFM",
      "X-IFM-Freq": station.freq_xx_x,
    },
  });
}

async function handleRegisterStation(request, env) {
  if (env.ADMIN_TOKEN) {
    const auth = request.headers.get("Authorization") || "";
    if (auth !== `Bearer ${env.ADMIN_TOKEN}`) {
      return Response.json({ ok: false, error: "Não autorizado" }, { status: 401 });
    }
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: "JSON inválido" }, { status: 400 });
  }

  const rawHttpsUrl = String(body.https_url || body.stream_https_url || "").trim();
  let parsedHttpsUrl = null;
  let streamHttpsUrl = null;

  if (rawHttpsUrl) {
    try {
      parsedHttpsUrl = new URL(rawHttpsUrl);
    } catch {
      return Response.json({ ok: false, error: "URL HTTPS inválida" }, { status: 400 });
    }
    if (parsedHttpsUrl.protocol !== "https:") {
      return Response.json(
        { ok: false, error: "A emissora precisa usar uma URL https://" },
        { status: 400 }
      );
    }
    streamHttpsUrl = parsedHttpsUrl.toString();
  }

  const region = String(body.region || "BR")
    .trim()
    .toUpperCase()
    .slice(0, 2);

  const hasManualFreq =
    body.freq !== undefined && body.freq !== null && String(body.freq).trim() !== "";
  const freqX10 = hasManualFreq
    ? parseFreqToX10(body.freq)
    : await allocateFreeFreqX10(env, region);

  if (region.length !== 2 || freqX10 === null) {
    return Response.json(
      {
        ok: false,
        error: "Região inválida ou frequência XX.X indisponível/inválida",
      },
      { status: 400 }
    );
  }

  const streamHost = String(
    body.stream_host || (parsedHttpsUrl ? parsedHttpsUrl.hostname : "")
  ).trim();

  const rawPort =
    body.stream_port !== undefined && body.stream_port !== null
      ? Number(body.stream_port)
      : parsedHttpsUrl
        ? parsedHttpsUrl.port
          ? Number(parsedHttpsUrl.port)
          : 443
        : NaN;

  const stationName = String(
    body.station_name || (parsedHttpsUrl ? parsedHttpsUrl.hostname : "")
  ).trim();

  const codecId = Number(body.codec_id ?? 1); // 1 = Opus
  const bitrateKbps = Number(body.bitrate_kbps ?? 64);

  if (
    !stationName ||
    !streamHost ||
    !Number.isInteger(rawPort) ||
    rawPort < 1 ||
    rawPort > 65535
  ) {
    return Response.json(
      {
        ok: false,
        error:
          "Informe https_url (ou stream_host, stream_port e station_name) corretamente",
      },
      { status: 400 }
    );
  }

  const freqXX_X = formatFreqXX_X(freqX10);

  await env.DB.prepare(
    `INSERT INTO ifm_stations
       (region, freq_x10, freq_xx_x, station_name, stream_host, stream_port, stream_https_url, codec_id, bitrate_kbps, active, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'))
     ON CONFLICT(region, freq_x10) DO UPDATE SET
       freq_xx_x = excluded.freq_xx_x,
       station_name = excluded.station_name,
       stream_host = excluded.stream_host,
       stream_port = excluded.stream_port,
       stream_https_url = excluded.stream_https_url,
       codec_id = excluded.codec_id,
       bitrate_kbps = excluded.bitrate_kbps,
       active = 1,
       updated_at = datetime('now')`
  )
    .bind(
      region,
      freqX10,
      freqXX_X,
      stationName,
      streamHost,
      rawPort,
      streamHttpsUrl,
      codecId,
      bitrateKbps
    )
    .run();

  return Response.json({
    ok: true,
    provider: "PythonSL DNS IFM",
    station: {
      region,
      freq: freqXX_X,
      freq_x10: freqX10,
      station_name: stationName,
      stream_host: streamHost,
      stream_port: rawPort,
      stream_https_url: streamHttpsUrl,
      codec_id: codecId,
      bitrate_kbps: bitrateKbps,
    },
  });
}

async function handleListStations(request, env) {
  const url = new URL(request.url);
  const regionParam = url.searchParams.get("region");

  let rows;
  if (regionParam) {
    const region = regionParam.trim().toUpperCase().slice(0, 2);
    const res = await env.DB.prepare(
      `SELECT id, region, freq_x10, freq_xx_x, station_name, stream_host, stream_port, stream_https_url, codec_id, bitrate_kbps, updated_at
       FROM ifm_stations
       WHERE region = ? AND active = 1
       ORDER BY freq_x10 ASC`
    )
      .bind(region)
      .all();
    rows = res.results || [];
  } else {
    const res = await env.DB.prepare(
      `SELECT id, region, freq_x10, freq_xx_x, station_name, stream_host, stream_port, stream_https_url, codec_id, bitrate_kbps, updated_at
       FROM ifm_stations
       WHERE active = 1
       ORDER BY region ASC, freq_x10 ASC`
    ).all();
    rows = res.results || [];
  }

  return Response.json({
    ok: true,
    provider: "PythonSL DNS IFM",
    count: rows.length,
    stations: rows,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "POST" && path === "/dns-ifm") {
      return handleBinaryDns(request, env);
    }

    if (request.method === "POST" && path === "/stations") {
      return handleRegisterStation(request, env);
    }

    if (request.method === "GET" && path === "/stations") {
      return handleListStations(request, env);
    }

    return new Response(
      "PythonSL DNS IFM ativo. Endpoints: POST /dns-ifm (binário), POST /stations, GET /stations.",
      { status: 200 }
      const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function withCors(headers = {}, status = 200) {
  return {
    status,
    headers: {
      ...CORS_HEADERS,
      ...headers,
    },
  };
}
    
    );
  },
};
