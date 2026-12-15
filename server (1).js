const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns').promises;
const net = require('node:net');
const { Readable } = require('node:stream');

const PORT = Number(process.env.PORT || 3456);
const HOST = process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1');
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_FEED_BYTES = 2 * 1024 * 1024; // 2 MB cap for text/XML/JSON feeds
const FETCH_TIMEOUT_MS = 10000;
const USER_AGENT = 'EriePulseDashboard/1.0 (+https://example.local)';

const liveCache = new Map();

function getCached(key, ttlMs) {
  const entry = liveCache.get(key);
  if (entry && Date.now() - entry.ts < ttlMs) return entry.data;
  return null;
}

function setCached(key, data) {
  liveCache.set(key, { ts: Date.now(), data });
  return data;
}

/* =========================================================================
   SSRF Protection for Proxy Endpoints
   ========================================================================= */
function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd')) return true;
  const v4 = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  if (!net.isIPv4(v4)) return false;
  const [a, b] = v4.split('.').map(Number);
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

async function assertSafePublicUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are permitted');
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('Local hostnames are not permitted');
  }
  if (net.isIP(hostname) && isPrivateIp(hostname)) {
    throw new Error('Private IP addresses are not permitted');
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records.length || records.some(r => isPrivateIp(r.address))) {
    throw new Error('Target resolves to a private or loopback address');
  }
  return parsed;
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...opts,
      signal: controller.signal,
      headers: {
        'User-Agent': USER_AGENT,
        ...(opts.headers || {})
      }
    });
  } finally {
    clearTimeout(timer);
  }
}

/* =========================================================================
   Lightweight XML/RSS Parser (Zero External Dependencies)
   ========================================================================= */
function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseRssItems(xml, defaultSource) {
  const items = [];
  const itemMatches = xml.match(/<item\b[\s\S]*?<\/item>/gi) || [];
  for (const block of itemMatches.slice(0, 20)) {
    const pick = tag => {
      const m = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i'));
      return m ? decodeXmlEntities(m[1]) : '';
    };
    const title = pick('title');
    if (!title) continue;
    const link = pick('link');
    const pubDate = pick('pubDate');
    const description = pick('description');
    const source = pick('source') || defaultSource;
    const category = pick('category').toLowerCase();
    items.push({
      title,
      link,
      pubDate,
      description,
      source,
      category
    });
  }
  return items;
}

/* =========================================================================
   Live Erie, PA Weather (Open-Meteo + Open-Meteo AQI + NWS Cleveland/KERI)
   ========================================================================= */
function wmoToCondition(code) {
  if (code === 0) return { label: 'Clear Sky', icon: 'sun' };
  if (code === 1 || code === 2) return { label: 'Partly Cloudy', icon: 'partly' };
  if (code === 3) return { label: 'Overcast', icon: 'cloud' };
  if (code === 45 || code === 48) return { label: 'Fog & Mist', icon: 'cloud' };
  if (code >= 51 && code <= 57) return { label: 'Drizzle', icon: 'rain' };
  if (code >= 61 && code <= 67) return { label: 'Rain', icon: 'rain' };
  if (code >= 71 && code <= 77) return { label: 'Snow Showers', icon: 'rain' };
  if (code >= 80 && code <= 82) return { label: 'Rain Showers', icon: 'rain' };
  if (code === 85 || code === 86) return { label: 'Lake-Effect Snow', icon: 'rain' };
  if (code >= 95) return { label: 'Thunderstorms', icon: 'rain' };
  return { label: 'Cloudy', icon: 'cloud' };
}

function degToCompass(deg) {
  const dirs = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'];
  return dirs[Math.round((((Number(deg) || 0) % 360) / 22.5)) % 16];
}

function aqiLabel(aqi) {
  if (aqi <= 50) return 'Good';
  if (aqi <= 100) return 'Moderate';
  if (aqi <= 150) return 'USG';
  return 'Unhealthy';
}

async function fetchLiveWeather(lat, lng, isErie) {
  const cacheKey = `wx:${lat.toFixed(3)},${lng.toFixed(3)}`;
  const hit = getCached(cacheKey, 5 * 60 * 1000);
  if (hit) return hit;

  const omUrl = `https://api.open-meteo.com/v1/forecast?latitude=${lat}&longitude=${lng}&current=temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m,wind_direction_10m,surface_pressure&hourly=temperature_2m,precipitation_probability,weather_code&daily=weather_code,temperature_2m_max,temperature_2m_min&temperature_unit=fahrenheit&wind_speed_unit=mph&timezone=auto&forecast_days=5`;
  const aqiUrl = `https://air-quality-api.open-meteo.com/v1/air-quality?latitude=${lat}&longitude=${lng}&current=us_aqi,uv_index`;
  const nwsAlertsUrl = `https://api.weather.gov/alerts/active?point=${lat.toFixed(4)},${lng.toFixed(4)}`;
  const keriObsUrl = `https://api.weather.gov/stations/KERI/observations/latest`;

  const [omRes, aqiRes, alertRes, obsRes] = await Promise.allSettled([
    fetchWithTimeout(omUrl, {}, 7000).then(r => r.ok ? r.json() : null),
    fetchWithTimeout(aqiUrl, {}, 6000).then(r => r.ok ? r.json() : null),
    fetchWithTimeout(nwsAlertsUrl, { headers: { Accept: 'application/geo+json' } }, 6000).then(r => r.ok ? r.json() : null),
    isErie ? fetchWithTimeout(keriObsUrl, { headers: { Accept: 'application/geo+json' } }, 6000).then(r => r.ok ? r.json() : null) : Promise.resolve(null)
  ]);

  const om = omRes.status === 'fulfilled' ? omRes.value : null;
  const aq = aqiRes.status === 'fulfilled' ? aqiRes.value : null;
  const al = alertRes.status === 'fulfilled' ? alertRes.value : null;
  const obs = obsRes.status === 'fulfilled' ? obsRes.value : null;

  if (!om || !om.current) throw new Error('Open-Meteo unavailable');

  const cur = om.current;
  const cond = wmoToCondition(cur.weather_code);
  const currentTime = cur.time || '';
  const hourlyTimes = om.hourly?.time || [];
  let startIdx = hourlyTimes.findIndex(t => t >= currentTime);
  if (startIdx < 0) startIdx = 0;

  const hourly = [];
  for (let step = 0; step <= 12; step += 2) {
    const idx = Math.min(startIdx + step, hourlyTimes.length - 1);
    hourly.push({
      h: step === 0 ? 'Now' : `+${step}h`,
      f: Math.round(om.hourly.temperature_2m[idx] ?? cur.temperature_2m),
      p: Math.round(om.hourly.precipitation_probability[idx] ?? 0)
    });
  }

  const dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const daily = (om.daily?.time || []).slice(0, 5).map((dateStr, idx) => {
    const d = new Date(`${dateStr}T12:00:00`);
    const dc = wmoToCondition(om.daily.weather_code[idx]);
    return {
      day: idx === 0 ? 'Today' : dayNames[d.getDay()],
      cond: dc.label,
      hi: Math.round(om.daily.temperature_2m_max[idx]),
      lo: Math.round(om.daily.temperature_2m_min[idx]),
      icon: dc.icon
    };
  });

  // Convert hPa to inHg
  const pressureIn = cur.surface_pressure ? (cur.surface_pressure * 0.02953).toFixed(2) : '30.00';
  const visMeters = obs?.properties?.visibility?.value;
  const visibilityMi = typeof visMeters === 'number' ? Number((visMeters / 1609.34).toFixed(1)) : 10.0;
  const usAqi = Math.round(aq?.current?.us_aqi ?? 25);
  const uv = Math.round(aq?.current?.uv_index ?? 1);

  const alerts = (al?.features || []).slice(0, 4).map((f, idx) => ({
    id: f.id || `nws-live-${idx}`,
    severity: ['Extreme', 'Severe'].includes(f.properties?.severity) ? 'warning' : 'advisory',
    title: f.properties?.event || 'NWS Weather Advisory',
    summary: f.properties?.headline || (f.properties?.description || '').slice(0, 220),
    source: f.properties?.senderName || 'NWS'
  }));

  return setCached(cacheKey, {
    live: true,
    fetchedAt: new Date().toISOString(),
    source: isErie ? 'Open-Meteo + NWS KERI / Cleveland' : 'Open-Meteo + NWS',
    weather: {
      tempF: Math.round(cur.temperature_2m),
      feelsF: Math.round(cur.apparent_temperature ?? cur.temperature_2m),
      highF: daily[0]?.hi ?? Math.round(cur.temperature_2m + 3),
      lowF: daily[0]?.lo ?? Math.round(cur.temperature_2m - 5),
      condition: obs?.properties?.textDescription || cond.label,
      icon: cond.icon,
      windMph: Math.round(cur.wind_speed_10m ?? 0),
      windDir: degToCompass(cur.wind_direction_10m ?? 0),
      humidity: Math.round(cur.relative_humidity_2m ?? 0),
      aqi: usAqi,
      aqiLabel: aqiLabel(usAqi),
      visibilityMi,
      pressureIn,
      uv,
      hourly,
      daily,
      alerts
    }
  });
}

/* =========================================================================
   Live Erie, PA News (YourErie WJET/WFXP RSS + Google News Erie RSS)
   ========================================================================= */
function classifyNewsCategory(title, cat) {
  const hay = `${title} ${cat}`.toLowerCase();
  if (/crash|fire|shooting|alert|warning|storm|snow|squall|emergency|police/.test(hay)) return 'breaking';
  if (/traffic|penndot|bayfront|i-90|i-79|road|bridge|emta|transit|airport/.test(hay)) return 'transit';
  if (/council|mayor|county|school|city|state|budget|election|court/.test(hay)) return 'civic';
  return 'community';
}

async function fetchLiveNews(cityName) {
  const isErie = /erie/i.test(cityName);
  const cacheKey = `news:${cityName.toLowerCase()}`;
  const hit = getCached(cacheKey, 5 * 60 * 1000);
  if (hit) return hit;

  const feeds = isErie
    ? [
        { url: 'https://www.yourerie.com/news/local-news/feed/', source: 'YourErie (WJET/WFXP)' },
        { url: 'https://news.google.com/rss/search?q=%22Erie+PA%22+OR+%22Erie+County+PA%22+when:4d&hl=en-US&gl=US&ceid=US:en', source: 'Erie News Wire' }
      ]
    : [
        { url: `https://news.google.com/rss/search?q=${encodeURIComponent('"' + cityName + '" when:3d')}&hl=en-US&gl=US&ceid=US:en`, source: `${cityName} News Wire` }
      ];

  const results = await Promise.allSettled(
    feeds.map(f => fetchWithTimeout(f.url, {}, 7000).then(r => r.ok ? r.text() : '').then(xml => parseRssItems(xml, f.source)))
  );

  const seenTitles = new Set();
  const stories = [];
  results.forEach((res, fIdx) => {
    if (res.status !== 'fulfilled') return;
    res.value.forEach((it, idx) => {
      const cleanTitle = it.title.replace(/\s+-\s+[^-]+$/, '').trim();
      const key = cleanTitle.toLowerCase().slice(0, 60);
      if (seenTitles.has(key)) return;
      seenTitles.add(key);
      stories.push({
        id: `live-nw-${fIdx}-${idx}-${Date.now()}`,
        category: classifyNewsCategory(cleanTitle, it.category),
        title: cleanTitle,
        source: it.source || feeds[fIdx].source,
        pubDate: it.pubDate || new Date().toISOString(),
        summary: (it.description && it.description.length > 20 ? it.description : cleanTitle).slice(0, 210),
        body: it.description || cleanTitle,
        url: it.link || '#'
      });
    });
  });

  return setCached(cacheKey, {
    live: stories.length > 0,
    fetchedAt: new Date().toISOString(),
    stories: stories.slice(0, 16)
  });
}

/* =========================================================================
   Live Erie, PA Traffic Advisories (Erie Corridor Geocoder + Live RSS)
   ========================================================================= */
const ERIE_CORRIDORS_GEO = [
  { re: /bayfront|holland|sassafras|waterfront/i, road: 'Bayfront Parkway Corridor', lat: 42.1365, lng: -80.0835 },
  { re: /i-?90|interstate 90|exit 24|exit 22|exit 27/i, road: 'Interstate 90 (Erie County)', lat: 42.0640, lng: -80.0950 },
  { re: /i-?79|interstate 79|kearsarge/i, road: 'Interstate 79 Corridor', lat: 42.0885, lng: -80.1190 },
  { re: /peach\s*st|us-?19|millcreek mall|interchange/i, road: 'US-19 Peach St Corridor', lat: 42.0730, lng: -80.0940 },
  { re: /26th|us-?20|west 26|east 26/i, road: 'US-20 (26th St Corridor)', lat: 42.1065, lng: -80.1150 },
  { re: /12th|pa-?5|west 12|east 12/i, road: 'PA-5 (12th St Corridor)', lat: 42.1215, lng: -80.1040 },
  { re: /peninsula|presque isle|832/i, road: 'PA-832 Peninsula Dr', lat: 42.1110, lng: -80.1490 },
  { re: /state\s*st|perry square|downtown/i, road: 'State St · Downtown Erie', lat: 42.1285, lng: -80.0850 }
];

async function fetchLiveTraffic(cityName, lat, lng) {
  const isErie = /erie/i.test(cityName);
  const cacheKey = `traffic:${cityName.toLowerCase()}`;
  const hit = getCached(cacheKey, 6 * 60 * 1000);
  if (hit) return hit;

  const q = isErie
    ? '"Erie PA" (PennDOT OR traffic OR "Bayfront Parkway" OR "I-90" OR "I-79" OR crash OR closure OR detour) when:7d'
    : `"${cityName}" (traffic OR crash OR highway OR closure OR construction) when:5d`;
  const url = `https://news.google.com/rss/search?q=${encodeURIComponent(q)}&hl=en-US&gl=US&ceid=US:en`;

  try {
    const res = await fetchWithTimeout(url, {}, 7000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const items = parseRssItems(await res.text(), isErie ? 'Erie Traffic Wire' : 'Traffic Wire');
    const trafficRe = /traffic|penndot|511|crash|accident|collision|closure|closed|detour|construction|roundabout|paving|bridge|lane|i-?90|i-?79|bayfront|highway|roadway|plow|delays?|wreck|turnpike|interstate/i;
    const filtered = items.filter(it => trafficRe.test(it.title));
    const incidents = filtered.slice(0, 5).map((it, idx) => {
      const cleanTitle = it.title.replace(/\s+-\s+[^-]+$/, '').trim();
      const hay = `${cleanTitle} ${it.description}`;
      const match = isErie ? ERIE_CORRIDORS_GEO.find(c => c.re.test(hay)) : null;
      const type = /clos|detour|shut|block/i.test(hay) ? 'closure'
        : /construct|penndot|project|roundabout|paving|work/i.test(hay) ? 'construction'
        : 'accident';
      const severity = /fatal|closed|shutdown|severe|major|crash|pileup/i.test(hay) ? 'high' : 'medium';
      const jitterLat = (idx % 3 - 1) * 0.005;
      const jitterLng = (Math.floor(idx / 3) - 0.5) * 0.007;
      return {
        id: `live-tr-${idx}-${Date.now()}`,
        type,
        severity,
        title: cleanTitle,
        road: match ? match.road : (isErie ? 'Erie Metro Corridor' : `${cityName} Corridor`),
        delay: severity === 'high' ? 'Alert' : 'Advisory',
        pubDate: it.pubDate || new Date().toISOString(),
        lat: match ? match.lat + jitterLat * 0.4 : lat + jitterLat,
        lng: match ? match.lng + jitterLng * 0.4 : lng + jitterLng,
        source: it.source || 'Live Traffic Feed',
        details: (it.description || cleanTitle).slice(0, 220),
        url: it.link || ''
      };
    });
    return setCached(cacheKey, { live: incidents.length > 0, fetchedAt: new Date().toISOString(), incidents });
  } catch {
    return { live: false, fetchedAt: new Date().toISOString(), incidents: [] };
  }
}

/* =========================================================================
   Live Erie, PA Events (Venue Geocoder + Live Community/Events RSS)
   ========================================================================= */
const ERIE_VENUES_GEO = [
  { re: /warner\s*theat/i, venue: 'Warner Theatre', address: '811 State St, Erie', cat: 'music', lat: 42.1271, lng: -80.0846 },
  { re: /erie insurance arena|otters|hockey|arena/i, venue: 'Erie Insurance Arena', address: '809 French St, Erie', cat: 'outdoors', lat: 42.1277, lng: -80.0819 },
  { re: /perry square|downtown/i, venue: 'Perry Square Park', address: '6th & State St, Erie', cat: 'food', lat: 42.1292, lng: -80.0851 },
  { re: /presque isle|tom ridge|lighthouse/i, venue: 'Presque Isle / Tom Ridge Center', address: '301 Peninsula Dr, Erie', cat: 'outdoors', lat: 42.1095, lng: -80.1518 },
  { re: /bayfront convention|maritime|niagara|dobbin/i, venue: 'Erie Bayfront / Maritime Museum', address: '150 E Front St, Erie', cat: 'civic', lat: 42.1368, lng: -80.0872 },
  { re: /art museum/i, venue: 'Erie Art Museum', address: '20 E 5th St, Erie', cat: 'music', lat: 42.1304, lng: -80.0842 },
  { re: /zoo|glenwood/i, venue: 'Erie Zoo & Glenwood Park', address: '423 W 38th St, Erie', cat: 'outdoors', lat: 42.0942, lng: -80.0890 },
  { re: /gannon|schuster/i, venue: 'Gannon University / Schuster Theatre', address: '620 Sassafras St, Erie', cat: 'civic', lat: 42.1274, lng: -80.0894 },
  { re: /behrend|penn state/i, venue: 'Penn State Behrend', address: '4701 College Dr, Erie', cat: 'civic', lat: 42.1195, lng: -79.9850 },
  { re: /mercyhurst/i, venue: 'Mercyhurst University PAC', address: '501 E 38th St, Erie', cat: 'music', lat: 42.1045, lng: -80.0568 }
];

async function fetchLiveEvents(cityName, lat, lng) {
  const isErie = /erie/i.test(cityName);
  const cacheKey = `events:${cityName.toLowerCase()}`;
  const hit = getCached(cacheKey, 10 * 60 * 1000);
  if (hit) return hit;

  const feeds = isErie
    ? [
        { url: 'https://www.yourerie.com/community/feed/', source: 'YourErie Community' },
        { url: 'https://news.google.com/rss/search?q=%22Erie+PA%22+(concert+OR+festival+OR+market+OR+show+OR+%22Warner+Theatre%22+OR+%22Presque+Isle%22+OR+%22Perry+Square%22)+when:7d&hl=en-US&gl=US&ceid=US:en', source: 'Erie Events Wire' }
      ]
    : [
        { url: `https://news.google.com/rss/search?q=${encodeURIComponent('"' + cityName + '" (concert OR festival OR market OR event) when:7d')}&hl=en-US&gl=US&ceid=US:en`, source: `${cityName} Events Wire` }
      ];

  const results = await Promise.allSettled(
    feeds.map(f => fetchWithTimeout(f.url, {}, 7000).then(r => r.ok ? r.text() : '').then(xml => parseRssItems(xml, f.source)))
  );

  const seen = new Set();
  const events = [];
  results.forEach((res, fIdx) => {
    if (res.status !== 'fulfilled') return;
    res.value.slice(0, 6).forEach((it, idx) => {
      const cleanTitle = it.title.replace(/\s+-\s+[^-]+$/, '').trim();
      const key = cleanTitle.toLowerCase().slice(0, 50);
      if (seen.has(key)) return;
      seen.add(key);
      const hay = `${cleanTitle} ${it.description}`;
      const vMatch = isErie ? ERIE_VENUES_GEO.find(v => v.re.test(hay)) : null;
      const cat = vMatch ? vMatch.cat
        : /music|concert|band|symphony|jazz|theatre|art/i.test(hay) ? 'music'
        : /food|market|brew|wine|dinner|holiday|cocoa/i.test(hay) ? 'food'
        : /park|walk|run|hockey|skate|zoo|lake|outdoor/i.test(hay) ? 'outdoors'
        : 'civic';
      const offsetLat = ((events.length % 4) - 1.5) * 0.006;
      const offsetLng = ((Math.floor(events.length / 4) % 3) - 1) * 0.008;
      events.push({
        id: `live-ev-${fIdx}-${idx}-${Date.now()}`,
        title: cleanTitle,
        venue: vMatch ? vMatch.venue : (isErie ? 'Erie Community Venue' : `${cityName} Venue`),
        address: vMatch ? vMatch.address : cityName,
        category: cat,
        timeBucket: events.length % 2 === 0 ? 'today' : 'weekend',
        dateLabel: 'Live Listing',
        price: 'See details',
        lat: vMatch ? vMatch.lat : lat + offsetLat,
        lng: vMatch ? vMatch.lng : lng + offsetLng,
        source: it.source || feeds[fIdx].source,
        desc: (it.description || cleanTitle).slice(0, 220),
        url: it.link || ''
      });
    });
  });

  return setCached(cacheKey, {
    live: events.length > 0,
    fetchedAt: new Date().toISOString(),
    events: events.slice(0, 8)
  });
}

/* =========================================================================
   Generic Feed Proxy, Audio Stream Proxy & Radio-Browser Discovery
   ========================================================================= */
async function handleFeedProxy(reqUrl, res) {
  const target = reqUrl.searchParams.get('url');
  if (!target) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Missing ?url= parameter' }));
    return;
  }
  try {
    const safeUrl = await assertSafePublicUrl(target);
    const upstream = await fetchWithTimeout(safeUrl.href, {
      redirect: 'follow',
      headers: {
        Accept: 'application/json, application/geo+json, application/rss+xml, application/atom+xml, application/xml, text/xml, text/calendar, text/plain, */*'
      }
    });
    if (!upstream.ok) {
      res.writeHead(upstream.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Upstream returned HTTP ${upstream.status}` }));
      return;
    }

    const reader = upstream.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_FEED_BYTES) {
        reader.cancel();
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Feed payload exceeds 2 MB limit' }));
        return;
      }
      chunks.push(Buffer.from(value));
    }

    const body = Buffer.concat(chunks);
    const contentType = upstream.headers.get('content-type') || 'text/plain; charset=utf-8';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': 'no-store'
    });
    res.end(body);
  } catch (err) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err.message || 'Upstream fetch failed' }));
  }
}

async function handleAudioProxy(reqUrl, res) {
  const target = reqUrl.searchParams.get('url');
  if (!target) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Missing ?url= parameter' }));
    return;
  }
  const controller = new AbortController();
  res.on('close', () => controller.abort());
  try {
    const safeUrl = await assertSafePublicUrl(target);
    const upstream = await fetch(safeUrl.href, {
      signal: controller.signal,
      redirect: 'follow',
      headers: {
        'User-Agent': USER_AGENT,
        'Icy-MetaData': '0'
      }
    });
    if (!upstream.ok || !upstream.body) {
      res.writeHead(upstream.status || 502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Audio stream returned HTTP ${upstream.status}` }));
      return;
    }
    const contentType = upstream.headers.get('content-type') || 'audio/mpeg';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    const nodeStream = Readable.fromWeb(upstream.body);
    nodeStream.on('error', () => { try { res.end(); } catch {} });
    nodeStream.pipe(res);
  } catch (err) {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message || 'Audio stream connection failed' }));
    }
  }
}

async function handleRadioDirectory(res) {
  const hit = getCached('radio-dir:erie', 15 * 60 * 1000);
  if (hit) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ cached: true, stations: hit }));
    return;
  }
  const calls = ['WQLN', 'WERG', 'WMCE', 'WXKC', 'WRKT', 'WJET', 'WRTS', 'WQHZ', 'WXTA', 'WCTL', 'WPSE', 'WXBB', 'WZTE', 'WBTB'];
  try {
    const upstream = await fetchWithTimeout('https://de1.api.radio-browser.info/json/stations/search?countrycode=US&state=Pennsylvania&limit=250&hidebroken=true', {}, 8000);
    if (!upstream.ok) throw new Error(`HTTP ${upstream.status}`);
    const list = await upstream.json();
    const matched = list.filter(s => {
      const hay = `${s.name || ''} ${s.tags || ''}`.toUpperCase();
      return hay.includes('ERIE') || calls.some(c => hay.includes(c));
    }).map(s => ({
      name: s.name,
      url_resolved: s.url_resolved || s.url,
      codec: s.codec,
      bitrate: s.bitrate,
      tags: s.tags
    }));
    setCached('radio-dir:erie', matched);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ cached: false, stations: matched }));
  } catch (err) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ cached: false, stations: [], notice: err.message }));
  }
}

async function handleLiveAll(reqUrl, res) {
  const lat = Number(reqUrl.searchParams.get('lat')) || 42.1292;
  const lng = Number(reqUrl.searchParams.get('lng')) || -80.0851;
  const city = reqUrl.searchParams.get('city') || 'Erie, PA';
  const isErie = /erie/i.test(city);

  const [wx, nw, tr, ev] = await Promise.allSettled([
    fetchLiveWeather(lat, lng, isErie),
    fetchLiveNews(city),
    fetchLiveTraffic(city, lat, lng),
    fetchLiveEvents(city, lat, lng)
  ]);

  res.writeHead(200, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify({
    city,
    lat,
    lng,
    fetchedAt: new Date().toISOString(),
    weather: wx.status === 'fulfilled' ? wx.value : { live: false },
    news: nw.status === 'fulfilled' ? nw.value : { live: false, stories: [] },
    traffic: tr.status === 'fulfilled' ? tr.value : { live: false, incidents: [] },
    events: ev.status === 'fulfilled' ? ev.value : { live: false, events: [] }
  }));
}

/* =========================================================================
   Static File Server & HTTP Router
   ========================================================================= */
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function serveStatic(reqPath, res) {
  const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, rel);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  fs.readFile(fullPath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  if (req.method === 'GET' && reqUrl.pathname === '/api/live/all') {
    await handleLiveAll(reqUrl, res);
    return;
  }
  if (req.method === 'GET' && reqUrl.pathname === '/api/proxy') {
    await handleFeedProxy(reqUrl, res);
    return;
  }
  if (req.method === 'GET' && reqUrl.pathname === '/api/audio-proxy') {
    await handleAudioProxy(reqUrl, res);
    return;
  }
  if (req.method === 'GET' && reqUrl.pathname === '/api/radio/erie') {
    await handleRadioDirectory(res);
    return;
  }
  if (req.method === 'GET' && reqUrl.pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'ok',
      city: 'Erie, PA',
      endpoints: ['/api/live/all', '/api/proxy?url=', '/api/audio-proxy?url=', '/api/radio/erie']
    }));
    return;
  }
  if (req.method === 'GET' && reqUrl.pathname === '/favicon.ico') {
    res.writeHead(204);
    res.end();
    return;
  }
  if (req.method === 'GET') {
    serveStatic(reqUrl.pathname, res);
    return;
  }
  res.writeHead(405);
  res.end('Method not allowed');
});

server.listen(PORT, HOST, () => {
  console.log(`Erie Pulse Dashboard listening on http://${HOST}:${PORT}`);
});
