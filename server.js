require("dotenv").config();
const express = require("express");
const session = require("cookie-session");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const CLIENT_ID = process.env.DISCORD_CLIENT_ID || "";
const CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || "";
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN || "";
const REDIRECT_URI = process.env.REDIRECT_URI || `http://localhost:${PORT}/auth/callback`;
const SESSION_SECRET = process.env.SESSION_SECRET || "hisn-hoxervr-session-secret";
const CONFIG_PATH = path.resolve(__dirname, process.env.CONFIG_PATH || "./security_config.json");

app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(
  session({
    name: "hisn_dash_session",
    secret: SESSION_SECRET,
    maxAge: 7 * 24 * 60 * 60 * 1000,
    sameSite: "lax",
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
  })
);

const DEFAULT_FEATURES = {
  mass_mention: true, anti_link: true, anti_phishing: true, anti_invite: true,
  anti_spam: true, bad_words: true, advertisement: true, anti_nuke: true,
  channel_delete: true, channel_create: true, role_delete: true, role_give: true,
  anti_permission: true, anti_bot: true, anti_webhook: true, mass_ban: true,
  mass_kick: true, mass_timeout: true, server_settings: true, server_edit: true,
  vanity: true, backup: true, anti_raid: true,
};

function readConfig() {
  try {
    if (!fs.existsSync(CONFIG_PATH)) {
      fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
      fs.writeFileSync(CONFIG_PATH, JSON.stringify({ guilds: {} }, null, 2), "utf8");
    }
    const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
    if (!raw || typeof raw !== "object") return { guilds: {} };
    if (!raw.guilds || typeof raw.guilds !== "object") raw.guilds = {};
    return raw;
  } catch (err) {
    console.error("Error reading config:", err.message);
    return { guilds: {} };
  }
}

function writeConfig(data) {
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  const tmp = CONFIG_PATH + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmp, CONFIG_PATH);
}

function ensureGuild(config, guildId) {
  const gid = String(guildId);
  if (!config.guilds[gid] || typeof config.guilds[gid] !== "object") {
    config.guilds[gid] = {};
  }
  const g = config.guilds[gid];
  g.features = { ...DEFAULT_FEATURES, ...(g.features || {}) };
  g.lang = g.lang === "en" ? "en" : "ar";
  g.welcome_enabled = Boolean(g.welcome_enabled);
  g.welcome_channel = g.welcome_channel ? String(g.welcome_channel) : null;
  g.azkar_channel = g.azkar_channel ? String(g.azkar_channel) : null;
  g.azkar_interval_minutes = Number(g.azkar_interval_minutes || 60);
  g.azkar_mention_everyone = g.azkar_mention_everyone !== false;
  g.azkar_dm_users = Boolean(g.azkar_dm_users);
  g.quran_channel = g.quran_channel ? String(g.quran_channel) : null;
  g.quran_paused = Boolean(g.quran_paused);
  g.quran_dm_users = Boolean(g.quran_dm_users);
  g.raid = {
    threshold: Number(g.raid?.threshold || 6),
    window: Number(g.raid?.window || 10),
  };
  g.verify = {
    enabled: Boolean(g.verify?.enabled),
    channel_id: g.verify?.channel_id ? String(g.verify.channel_id) : null,
    role_id: g.verify?.role_id ? String(g.verify.role_id) : null,
    verified_role_id: g.verify?.verified_role_id ? String(g.verify.verified_role_id) : null,
    min_age_days: Number(g.verify?.min_age_days || 0),
    log_channel_id: g.verify?.log_channel_id ? String(g.verify.log_channel_id) : null,
  };
  g.shop = {
    enabled: g.shop?.enabled !== false,
    receiver_id: g.shop?.receiver_id ? String(g.shop.receiver_id) : null,
    log_channel_id: g.shop?.log_channel_id ? String(g.shop.log_channel_id) : null,
    currency_name: g.shop?.currency_name || "Hisn Coin",
    currency_symbol: g.shop?.currency_symbol || "🛡️",
    rate: Number(g.shop?.rate || 1),
    items: Array.isArray(g.shop?.items) ? g.shop.items : [],
  };
  return g;
}

function hasManageGuild(permsStr) {
  try {
    const perms = BigInt(permsStr || "0");
    const ADMINISTRATOR = 1n << 3n;
    const MANAGE_GUILD = 1n << 5n;
    return (perms & ADMINISTRATOR) !== 0n || (perms & MANAGE_GUILD) !== 0n;
  } catch {
    return false;
  }
}

async function fetchBotGuildIds() {
  if (!BOT_TOKEN) return new Set();
  try {
    const res = await fetch("https://discord.com/api/v10/users/@me/guilds", {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) return new Set();
    const list = await res.json();
    return new Set(Array.isArray(list) ? list.map((g) => String(g.id)) : []);
  } catch {
    return new Set();
  }
}

async function fetchDiscordGuildChannels(guildId) {
  if (!BOT_TOKEN) return [];
  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${guildId}/channels`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) return [];
    const list = await res.json();
    return Array.isArray(list)
      ? list.filter((c) => c.type === 0 || c.type === 5).map((c) => ({ id: String(c.id), name: c.name }))
      : [];
  } catch {
    return [];
  }
}

async function fetchDiscordGuildRoles(guildId) {
  if (!BOT_TOKEN) return [];
  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${guildId}/roles`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) return [];
    const list = await res.json();
    return Array.isArray(list)
      ? list.filter((r) => r.name !== "@everyone").map((r) => ({ id: String(r.id), name: r.name }))
      : [];
  } catch {
    return [];
  }
}

app.get("/auth/login", (req, res) => {
  if (!CLIENT_ID) {
    return res.status(400).send("DISCORD_CLIENT_ID is missing in .env");
  }
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    scope: "identify guilds",
  });
  res.redirect(`https://discord.com/api/oauth2/authorize?${params.toString()}`);
});

app.get("/auth/callback", async (req, res) => {
  const code = req.query.code;
  if (!code) return res.redirect("/?error=no_code");
  try {
    const tokenRes = await fetch("https://discord.com/api/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        grant_type: "authorization_code",
        code: String(code),
        redirect_uri: REDIRECT_URI,
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) {
      return res.redirect("/?error=token_failed");
    }

    const [userRes, guildsRes] = await Promise.all([
      fetch("https://discord.com/api/v10/users/@me", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      }),
      fetch("https://discord.com/api/v10/users/@me/guilds", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      }),
    ]);
    const user = await userRes.json();
    const guilds = await guildsRes.json();

    req.session.user = {
      id: String(user.id),
      username: user.global_name || user.username,
      avatar: user.avatar
        ? `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png`
        : "https://cdn.discordapp.com/embed/avatars/0.png",
    };
    req.session.guilds = Array.isArray(guilds)
      ? guilds.filter((g) => hasManageGuild(g.permissions)).map((g) => ({
          id: String(g.id),
          name: g.name,
          icon: g.icon
            ? `https://cdn.discordapp.com/icons/${g.id}/${g.icon}.png`
            : null,
        }))
      : [];

    res.redirect("/");
  } catch (err) {
    console.error("OAuth callback error:", err);
    res.redirect("/?error=oauth_exception");
  }
});

app.post("/auth/logout", (req, res) => {
  req.session = null;
  res.json({ ok: true });
});

app.get("/api/session", async (req, res) => {
  if (!req.session || !req.session.user) {
    return res.json({ authenticated: false, clientId: CLIENT_ID });
  }
  const botGuilds = await fetchBotGuildIds();
  const managedGuilds = (req.session.guilds || []).map((g) => ({
    ...g,
    botJoined: botGuilds.has(g.id),
  }));
  res.json({
    authenticated: true,
    clientId: CLIENT_ID,
    user: req.session.user,
    guilds: managedGuilds,
  });
});

app.get("/api/guilds/:guildId", async (req, res) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  const guildId = String(req.params.guildId);
  const allowed = (req.session.guilds || []).some((g) => g.id === guildId);
  if (!allowed) {
    return res.status(403).json({ error: "Forbidden for this guild" });
  }

  const cfg = readConfig();
  const guildSettings = ensureGuild(cfg, guildId);
  writeConfig(cfg);

  const [channels, roles] = await Promise.all([
    fetchDiscordGuildChannels(guildId),
    fetchDiscordGuildRoles(guildId),
  ]);

  res.json({
    guildId,
    settings: guildSettings,
    channels,
    roles,
  });
});

app.post("/api/guilds/:guildId/settings", (req, res) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  const guildId = String(req.params.guildId);
  const allowed = (req.session.guilds || []).some((g) => g.id === guildId);
  if (!allowed) {
    return res.status(403).json({ error: "Forbidden for this guild" });
  }

  const incoming = req.body || {};
  const cfg = readConfig();
  const g = ensureGuild(cfg, guildId);

  if (incoming.lang === "ar" || incoming.lang === "en") g.lang = incoming.lang;
  if (typeof incoming.welcome_enabled === "boolean") g.welcome_enabled = incoming.welcome_enabled;
  if ("welcome_channel" in incoming) g.welcome_channel = incoming.welcome_channel || null;

  if ("azkar_channel" in incoming) g.azkar_channel = incoming.azkar_channel || null;
  if (incoming.azkar_interval_minutes !== undefined) {
    g.azkar_interval_minutes = Math.max(5, Math.min(1440, Number(incoming.azkar_interval_minutes) || 60));
  }
  if (typeof incoming.azkar_mention_everyone === "boolean") {
    g.azkar_mention_everyone = incoming.azkar_mention_everyone;
  }
  if (typeof incoming.azkar_dm_users === "boolean") {
    g.azkar_dm_users = incoming.azkar_dm_users;
  }

  if ("quran_channel" in incoming) g.quran_channel = incoming.quran_channel || null;
  if (typeof incoming.quran_paused === "boolean") g.quran_paused = incoming.quran_paused;
  if (typeof incoming.quran_dm_users === "boolean") g.quran_dm_users = incoming.quran_dm_users;

  if (incoming.raid && typeof incoming.raid === "object") {
    g.raid = {
      threshold: Math.max(2, Math.min(50, Number(incoming.raid.threshold) || 6)),
      window: Math.max(3, Math.min(120, Number(incoming.raid.window) || 10)),
    };
  }

  if (incoming.features && typeof incoming.features === "object") {
    for (const [k, val] of Object.entries(incoming.features)) {
      if (k in DEFAULT_FEATURES) {
        g.features[k] = Boolean(val);
      }
    }
  }

  if (incoming.verify && typeof incoming.verify === "object") {
    g.verify = {
      enabled: Boolean(incoming.verify.enabled),
      channel_id: incoming.verify.channel_id || null,
      role_id: incoming.verify.role_id || null,
      verified_role_id: incoming.verify.verified_role_id || null,
      min_age_days: Math.max(0, Math.min(365, Number(incoming.verify.min_age_days) || 0)),
      log_channel_id: incoming.verify.log_channel_id || null,
    };
  }

  if (incoming.shop && typeof incoming.shop === "object") {
    g.shop = {
      ...g.shop,
      enabled: Boolean(incoming.shop.enabled),
      receiver_id: incoming.shop.receiver_id || null,
      log_channel_id: incoming.shop.log_channel_id || null,
      currency_name: String(incoming.shop.currency_name || "Hisn Coin").slice(0, 40),
      currency_symbol: String(incoming.shop.currency_symbol || "🛡️").slice(0, 10),
      rate: Math.max(0.01, Number(incoming.shop.rate) || 1),
    };
  }

  writeConfig(cfg);
  res.json({ ok: true, settings: g });
});

app.listen(PORT, () => {
  console.log(`Hisn / HOXERVR Dashboard server running at http://localhost:${PORT}`);
});
